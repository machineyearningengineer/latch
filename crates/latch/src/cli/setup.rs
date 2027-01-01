//! `latch up --setup`: the one command a new machine needs. It starts the daemon as a service,
//! gives each coding agent one MCP entry, publishes the approval inbox on the tailnet and
//! pairs a phone. Running it again changes nothing that is already in place. What it cannot do
//! it names, and `latch doctor` names the same things later.

use std::io::IsTerminal as _;
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use latch_kernel::brand;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::hub::flag_value;
use super::{agents, inbox::send, relay};
use crate::compat::current_version;
use crate::config::StatePaths;
use crate::daemon::inbox::{PORT, Settings};
use crate::daemon::ipc::{CtlRequest, is_daemon_alive, ping_daemon};
use crate::daemon::service::{caller_path, comes_up, installed_service_manager, without_path};
use crate::daemon::{render_launch_agent_plist, render_systemd_user_unit, wait_daemon_exit};
use crate::hub::inbox::InboxCtl;
use crate::process::{ensure_not_inside_lease, scrubbed_command};
use crate::store::Store;
use crate::store::inbox::Cursor;
use crate::store::presence::{self, Enrollment};
use crate::tailscale::{Route, Tailnet, Tailscale};

const AGAIN: &str = "then run: latch up --setup";

pub(super) async fn command(args: &[String]) -> ExitCode {
    if let Err(e) = ensure_not_inside_lease() {
        eprintln!("error: {e}");
        return ExitCode::from(2);
    }
    let own = flag_value(args, "--inbox-url");
    let known = args.len() == if own.is_some() { 3 } else { 1 };
    if !known {
        eprintln!(
            "usage: {} up --setup [--inbox-url <https address>]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    }
    let missing = match set_up(own.as_deref()).await {
        Ok(missing) => missing,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    ExitCode::from(u8::from(missing > 0))
}

/// Prints one line per part and returns how many are missing. `Err` when latch cannot run.
async fn set_up(own: Option<&str>) -> Result<usize, String> {
    let paths = StatePaths::resolve().map_err(|e| e.to_string())?;
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    let home = PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?);
    let exe = std::env::current_exe().map_err(|_| "cannot locate current binary path")?;
    let latch = crate::daemon::update::install_path(&exe);
    let mut missing = 0usize;
    let mut say = |part: &str, line: Result<String, String>| {
        let (Ok(text) | Err(text)) = &line;
        println!("{part:<9}{text}");
        missing += usize::from(line.is_err());
        line.is_ok()
    };

    // The service and the agents' entries carry no variables, so they fit the usual home only.
    let own_key = paths.master_key_override.is_some();
    let usual = paths.root == home.join(brand::CONFIG_DIR) && !own_key;
    let service = if usual {
        serve_always(&paths, &home, &latch).await
    } else if own_key {
        Err(
            "not installed, as LATCH_MASTER_KEY_FILE is set and a service would not see it"
                .to_owned(),
        )
    } else {
        Err("not installed, as LATCH_HOME names another home".to_owned())
    };
    if !say("service:", service) {
        start_daemon(&paths).await?;
    } else if stops_at_logout(&home) {
        let uid = uid(&home);
        let _ = loginctl(&["--no-ask-password", "enable-linger", &uid]);
        let line = if stops_at_logout(&home) {
            Err(format!("stops when you log out. {LINGER}"))
        } else {
            Ok("keeps running after you log out".to_owned())
        };
        say("service:", line);
    }
    if usual {
        for line in agents::set_up(&latch, &home) {
            say("agent:", line);
        }
    }
    let reachable = say("inbox:", publish(&paths, own).await);
    let browser = usual.then(|| relay::set_up(&paths, &home)).flatten();
    let browser = browser.unwrap_or_default();
    let changed = !browser.lines.is_empty();
    for line in browser.lines {
        say("browser:", line);
    }
    if changed {
        // Its route and the viewer's address.
        if let Err(e) = send(&paths, CtlRequest::Reload).await {
            let line = format!("the daemon did not take this up: {e}. Run: latch up --restart");
            say("browser:", Err(line));
        }
    }
    if reachable {
        let phones = paired(&paths)?;
        if phones > 0 {
            say("phones:", Ok(format!("{phones} paired")));
            if browser.pair.is_some() {
                let line = "no phone is paired with the viewer. Run: browser-relay pair";
                say("browser:", Err(line.to_owned()));
            }
        } else {
            let request = InboxCtl::Pair {
                label: "phone".to_owned(),
                viewer: browser.pair,
            };
            let code = send(&paths, CtlRequest::Inbox { request }).await?;
            println!("\n{code}");
        }
    }
    Ok(missing)
}

const LINGER: &str = "To keep it running, run: sudo loginctl enable-linger $USER";

fn uid(home: &Path) -> String {
    std::fs::metadata(home).map_or_else(|_| String::new(), |m| m.uid().to_string())
}

fn loginctl(args: &[&str]) -> Option<String> {
    let out = scrubbed_command("loginctl", Vec::<(&str, &str)>::new())
        .ok()?
        .args(args)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    out.status.success().then_some(text)
}

/// Whether this is a Linux machine without a desktop, such as a server over SSH, where systemd
/// ends the person's services with their last session.
fn stops_at_logout(home: &Path) -> bool {
    let desktop = ["DISPLAY", "WAYLAND_DISPLAY"]
        .iter()
        .any(|key| std::env::var_os(key).is_some_and(|v| !v.is_empty()));
    let ask = ["show-user", &uid(home), "--property=Linger"];
    cfg!(target_os = "linux") && !desktop && loginctl(&ask).as_deref() == Some("Linger=no")
}

fn paired(paths: &StatePaths) -> Result<usize, String> {
    Store::open(&paths.db_file)
        .and_then(|s| s.list_inbox_devices(&Cursor::START, 1_000))
        .map(|devices| devices.len())
        .map_err(|e| e.to_string())
}

/// Starts the daemon in the background unless one runs, and says which.
pub(super) async fn start_daemon(paths: &StatePaths) -> Result<&'static str, String> {
    if is_daemon_alive(&paths.data_sock).await {
        return Ok("daemon running");
    }
    let exe = std::env::current_exe().map_err(|_| "cannot locate current binary path")?;
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    let err_log_path = paths.root.join("daemon.err.log");
    let err_stdio =
        std::fs::File::create(&err_log_path).map_or_else(|_| Stdio::null(), Stdio::from);
    let mut cmd = crate::daemon::update::daemon_command(&exe).map_err(|e| e.to_string())?;
    let mut daemon = cmd
        .args(["up", "--foreground"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(err_stdio)
        .spawn()
        .map_err(|e| format!("failed starting daemon: {e}"))?;
    if comes_up(&mut daemon, &paths.data_sock).await {
        return Ok("daemon started");
    }
    match std::fs::read_to_string(&err_log_path) {
        Ok(detail) if !detail.trim().is_empty() => {
            Err(format!("daemon failed to start: {}", detail.trim()))
        }
        _ => Err("daemon did not become ready in time".to_owned()),
    }
}

/// The LaunchAgent or systemd user unit that runs the daemon.
struct Service {
    path: PathBuf,
    text: String,
    mac: bool,
}

impl Service {
    fn new(home: &Path, latch: &Path, root: &Path) -> Self {
        let app = brand::APP_NAME;
        if cfg!(target_os = "macos") {
            Self {
                path: home.join(format!("Library/LaunchAgents/dev.{app}.daemon.plist")),
                text: render_launch_agent_plist(latch, root, &caller_path()),
                mac: true,
            }
        } else {
            Self {
                path: home.join(format!(".config/systemd/user/{app}.service")),
                text: render_systemd_user_unit(latch, &caller_path()),
                mac: false,
            }
        }
    }

    fn is_written(&self) -> bool {
        std::fs::read_to_string(&self.path)
            .is_ok_and(|t| without_path(&t) == without_path(&self.text))
    }

    fn write(&self) -> Result<(), String> {
        let dir = self.path.parent().ok_or("no service directory")?;
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        std::fs::write(&self.path, &self.text).map_err(|e| e.to_string())
    }

    fn manager(&self, args: &[&str]) -> bool {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(|dir| ("XDG_RUNTIME_DIR", dir));
        let program = if self.mac { "launchctl" } else { "systemctl" };
        let quiet = |c: &mut Command| {
            c.args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        scrubbed_command(program, runtime).is_ok_and(|mut c| quiet(&mut c))
    }

    fn name(&self) -> String {
        let app = brand::APP_NAME;
        if self.mac {
            format!("dev.{app}.daemon")
        } else {
            format!("{app}.service")
        }
    }

    fn is_active(&self) -> bool {
        if self.mac {
            self.manager(&["list", &self.name()])
        } else {
            self.manager(&["--user", "is-active", "--quiet", &self.name()])
        }
    }

    fn start(&self) -> bool {
        if self.mac {
            let path = self.path.to_string_lossy();
            return self.manager(&["load", "-w", &path]);
        }
        self.manager(&["--user", "daemon-reload"])
            && self.manager(&["--user", "enable", "--now", &self.name()])
    }

    /// Ends the running service. systemd gives it the time the unit has now. launchd keeps what it
    /// loaded, so a changed file counts only after this.
    fn stop(&self) -> bool {
        if self.mac {
            self.manager(&["unload", &self.path.to_string_lossy()])
        } else {
            self.manager(&["--user", "daemon-reload"]);
            self.manager(&["--user", "stop", &self.name()])
        }
    }

    fn by_hand(&self) -> String {
        if self.mac {
            format!("launchctl load -w {}", self.path.display())
        } else {
            format!("systemctl --user enable --now {}", self.name())
        }
    }
}

/// `latch up --install-agent`: only the service, written again every time.
pub(super) async fn install_agent(paths: &StatePaths) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|_| "cannot locate current binary path")?;
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    let latch = crate::daemon::update::install_path(&exe);
    let service = Service::new(Path::new(&home), &latch, &paths.root);
    let changed = !service.is_written();
    service.write()?;
    if changed && service.mac && service.is_active() {
        service.stop();
        // A new one can't start beside it. If this one never ends, launchd tries until it does.
        wait_daemon_exit(&paths.root).await;
    }
    println!("wrote {}", service.path.display());
    match (service.start(), service.mac) {
        (true, true) => println!("loaded and started launch agent"),
        (true, false) => println!("enabled and started {}", service.name()),
        (false, true) => println!("load with: {}", service.by_hand()),
        (false, false) => println!("enable with: {}", service.by_hand()),
    }
    Ok(())
}

/// Runs the daemon as a service from now on, in place of one started by hand.
async fn serve_always(paths: &StatePaths, home: &Path, latch: &Path) -> Result<String, String> {
    let service = Service::new(home, latch, &paths.root);
    let running = ping_daemon(&paths.data_sock).await;
    // A daemon from before an upgrade may have no inbox. It would switch by itself, but later.
    let current = running
        .as_ref()
        .is_some_and(|(_, version, _)| version.as_deref() == Some(current_version()));
    if service.is_written() && current && service.is_active() {
        return Ok(format!("{} running", service.name()));
    }
    // Checked first, so a machine without a user session keeps the daemon it has.
    if !service.mac && !service.manager(&["--user", "show-environment"]) {
        return Err(format!(
            "no systemd user session, so latch will not start by itself. On a server run: \
             sudo loginctl enable-linger $USER, log in again, {AGAIN}"
        ));
    }
    service.write()?;
    // One daemon at a time, and the service as it is written now.
    if service.is_active() {
        service.stop();
    }
    // One that is stopping may answer the ping and not this, so its exit decides.
    let asked = if is_daemon_alive(&paths.data_sock).await {
        send(paths, CtlRequest::Shutdown).await.err()
    } else {
        None
    };
    if !wait_daemon_exit(&paths.root).await {
        let still = "the daemon started earlier is still stopping. Run this again";
        return Err(asked.unwrap_or_else(|| still.to_owned()));
    }
    let active = service.start();
    for _ in 0..300 {
        if !active {
            break;
        }
        if is_daemon_alive(&paths.data_sock).await {
            return Ok(format!("{} running", service.name()));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!(
        "{} did not start. Try: {}",
        service.name(),
        service.by_hand()
    ))
}

/// Gives the inbox its address and returns that, or says what it needs first.
async fn publish(paths: &StatePaths, own: Option<&str>) -> Result<String, String> {
    let old = Settings::load(&paths.root)?;
    let mut next = old.clone().unwrap_or_default();
    if next.port == 0 {
        next.port = free_port().ok_or("no free loopback port from 4732 to 4741")?;
    }
    let kept = (!next.origin.is_empty() && !next.served).then(|| next.origin.clone());
    let own = own.map(|o| o.trim_end_matches('/').to_owned()).or(kept);
    let mut published = None;
    let tailscale = Tailscale::find();
    if let Some(origin) = own {
        next.origin = origin;
        next.left |= next.served;
        next.served = false;
    } else {
        let dns = connected(&tailscale).await?;
        next.origin = format!("https://{dns}:{PORT}");
        next.served = true;
        next.left = false;
        let route = tailscale.route(&dns, PORT, next.port).await?;
        if route == Route::Free {
            tailscale.publish(PORT, next.port).await?;
            published = Some(dns);
        } else {
            check_route(route, &next.origin)?;
        }
    }
    // Relay's viewer moves with the machine's name; the browser's part of setup finds it again.
    if let Some(viewer) = &next.viewer
        && names_a_machine(viewer, old.as_ref())
        && !still_named(&tailscale, viewer).await
    {
        next.viewer = None;
    }
    let taken_up = async {
        if let Some(dns) = &published {
            check_route(tailscale.route(dns, PORT, next.port).await?, &next.origin)?;
        }
        if old.as_ref() != Some(&next) {
            next.save(&paths.root)?;
            Settings::load(&paths.root)?;
        }
        send(paths, CtlRequest::Reload).await?;
        answers(next.port).await
    };
    if let Err(e) = taken_up.await {
        // Nothing half done: no route to a page that is not there, and the settings as before.
        if old.as_ref() != Some(&next) {
            match &old {
                Some(old) => old.save(&paths.root)?,
                None => Settings::remove(&paths.root)?,
            }
        }
        if published.is_some() {
            let _ = tailscale.withdraw(PORT).await;
        }
        return Err(e);
    }
    // The address moved off Tailscale, so the route latch made there ends too.
    if next.left {
        take_back(&tailscale, &next).await.map_err(|e| {
            format!(
                "{} works, but the Tailscale address is still published. {e}",
                next.origin
            )
        })?;
        next.left = false;
        next.save(&paths.root)?;
    }
    Ok(if next.served {
        next.origin
    } else {
        format!(
            "{}. Forward it to http://127.0.0.1:{}",
            next.origin, next.port
        )
    })
}

fn host(address: &str) -> Option<String> {
    let url = url::Url::parse(address).ok()?;
    url.host_str().map(str::to_owned)
}

/// Whether the viewer's address is a Tailscale name: by its ending, or, for a tailnet with a domain
/// of its own, as it is the one the inbox had there. Any other address is the person's.
fn names_a_machine(viewer: &str, old: Option<&Settings>) -> bool {
    let inbox = old.and_then(|old| old.origin.strip_suffix(&format!(":{PORT}")));
    inbox == Some(viewer) || host(viewer).is_some_and(|host| host.ends_with(".ts.net"))
}

/// Whether Tailscale gives this machine the name in `viewer`. While it is not connected it does not
/// say, and the name is taken to be the same.
async fn still_named(tailscale: &Tailscale, viewer: &str) -> bool {
    match tailscale.tailnet().await {
        Tailnet::Connected(dns) => host(viewer).is_some_and(|host| host.eq_ignore_ascii_case(&dns)),
        Tailnet::Disconnected => true,
        Tailnet::Missing => false,
    }
}

/// Takes back the route latch made for `settings`, and no other.
pub(super) async fn take_back(tailscale: &Tailscale, settings: &Settings) -> Result<(), String> {
    let by_hand = format!("Run: tailscale serve --https={PORT} off");
    match tailscale.tailnet().await {
        Tailnet::Missing => Ok(()),
        Tailnet::Disconnected => Err(format!(
            "Tailscale is not connected, so its route cannot be taken back. Run: tailscale up. {by_hand}"
        )),
        Tailnet::Connected(dns) => match tailscale.route(&dns, PORT, settings.port).await? {
            Route::Ours | Route::Public => tailscale
                .withdraw(PORT)
                .await
                .map_err(|e| format!("{e}. {by_hand}")),
            Route::Free | Route::Other => Ok(()),
        },
    }
}

fn free_port() -> Option<u16> {
    (PORT..PORT + 10).find(|&port| TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok())
}

async fn connected(tailscale: &Tailscale) -> Result<String, String> {
    match tailscale.tailnet().await {
        Tailnet::Connected(dns) => Ok(dns),
        Tailnet::Missing => Err(format!(
            "Tailscale is not installed. Install it here and on your phone \
             (https://tailscale.com/download), {AGAIN}"
        )),
        Tailnet::Disconnected => Err(format!(
            "Tailscale is not connected. Run: tailscale up, {AGAIN}"
        )),
    }
}

fn check_route(route: Route, origin: &str) -> Result<(), String> {
    match route {
        Route::Ours => Ok(()),
        Route::Free => Err(format!(
            "Tailscale Serve does not publish {origin}. Check: tailscale serve status, {AGAIN}"
        )),
        Route::Public => Err(format!(
            "Tailscale Funnel opens {origin} to the internet. Run: tailscale funnel --https={PORT} off, {AGAIN}"
        )),
        Route::Other => Err(format!(
            "Tailscale Serve publishes something else at {origin}. Take that down, {AGAIN}. \
             Or use another address: latch up --setup --inbox-url <https address>"
        )),
    }
}

/// Whether latch's own inbox answers on loopback port `port`.
async fn answers(port: u16) -> Result<(), String> {
    let get = async {
        let mut stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        let ask = "GET /v1/inbox/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        stream.write_all(ask.as_bytes()).await?;
        let mut page = Vec::new();
        stream.take(64 * 1024).read_to_end(&mut page).await?;
        Ok::<_, std::io::Error>(page)
    };
    let page = tokio::time::timeout(Duration::from_secs(5), get).await;
    let ours = b"<title>Latch inbox</title>";
    match page {
        Ok(Ok(page)) if page.windows(ours.len()).any(|w| w == ours) => Ok(()),
        _ => Err(format!(
            "the inbox does not answer on 127.0.0.1:{port}. Run: latch up --restart, {AGAIN}"
        )),
    }
}

/// `latch up` in a terminal says once a phone can approve, until it can.
pub(super) fn hint(paths: &StatePaths) {
    if std::io::stdout().is_terminal() && matches!(Settings::load(&paths.root), Ok(None)) {
        println!("To approve from your phone, run: latch up --setup");
    }
}

/// The inbox's part of `latch doctor`. Returns the number of things to fix.
pub(super) async fn doctor(paths: &StatePaths) -> usize {
    let settings = match Settings::load(&paths.root) {
        Ok(Some(settings)) => settings,
        Ok(None) => {
            println!("inbox:   not set up (run: latch up --setup)");
            return 0;
        }
        Err(e) => {
            println!("inbox:   {e}");
            return 1;
        }
    };
    println!("inbox:   {}", settings.origin);
    let mut wrong = Vec::new();
    let mut notes = Vec::new();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && paths.root == home.join(brand::CONFIG_DIR)
    {
        let service = Service::new(&home, Path::new(""), &paths.root);
        if installed_service_manager(std::env::consts::OS, &home, 0, brand::APP_NAME).is_none()
            || !service.is_active()
        {
            wrong.push(
                "latch does not start by itself, so after a restart nothing answers (run: latch up --setup)"
                    .to_owned(),
            );
        } else if stops_at_logout(&home) {
            notes.push(format!("latch stops when you log out. {LINGER}"));
        }
        notes.extend(agents::without(&home));
        match relay::missing(paths) {
            Some(Err(line)) => wrong.push(line),
            Some(Ok(line)) => notes.push(line),
            None => {}
        }
    }
    wrong.extend(answers(settings.port).await.err());
    if settings.left {
        wrong.push(
            "latch's old Tailscale address is still published (run: latch up --setup)".to_owned(),
        );
    }
    if settings.served {
        wrong.extend(served(&settings).await.err());
    }
    match people(paths, &settings) {
        Ok(more) => wrong.extend(more),
        Err(e) => wrong.push(e),
    }
    for line in &wrong {
        println!("  {line}");
    }
    for line in &notes {
        println!("  note: {line}");
    }
    wrong.len()
}

async fn served(settings: &Settings) -> Result<(), String> {
    let tailscale = Tailscale::find();
    let dns = connected(&tailscale).await?;
    let now = format!("https://{dns}:{PORT}");
    if now != settings.origin {
        return Err(format!("this machine is now {now} (run: latch up --setup)"));
    }
    let route = tailscale.route(&dns, PORT, settings.port).await?;
    check_route(route, &settings.origin)
}

/// What the person still has to do on a phone.
fn people(paths: &StatePaths, settings: &Settings) -> Result<Vec<String>, String> {
    let store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
    let mut wrong = Vec::new();
    let phones = paired(paths)?;
    if phones == 0 {
        wrong.push("no phone is paired (run: latch inbox pair)".to_owned());
    }
    match presence::load(&paths.db_file).map_err(|e| e.to_string())? {
        Some(Enrollment::Mac { .. }) => wrong.push(
            "this Mac's Touch ID is the only approval, so a phone cannot approve (run: latch gate --unenroll, then create a passkey in the inbox)"
                .to_owned(),
        ),
        Some(Enrollment::Hub { origin, .. }) if origin != settings.origin => wrong.push(format!(
            "the passkey belongs to {origin}, so it cannot approve here (use your recovery code in the inbox, then create a passkey)"
        )),
        Some(Enrollment::Hub { .. }) => {}
        None if phones > 0 => {
            wrong.push("no passkey yet (open the inbox and tap Create passkey)".to_owned());
        }
        None => {}
    }
    let subscribed = store.list_push_subscriptions().map_err(|e| e.to_string())?;
    if phones > 0 && subscribed.is_empty() {
        println!(
            "  note: no phone gets notifications (open the inbox and tap Turn on notifications)"
        );
    }
    Ok(wrong)
}
