//! Service-manager integration: the LaunchAgent or systemd user unit that `latch up --install-agent` writes.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::Duration;

use latch_kernel::brand;
use tokio::time::Instant;

use crate::daemon::ipc::{DataRequest, DataResponse, is_daemon_alive, send_data};
use crate::process::{lives, scrubbed_command};

/// How long a service manager lets latch stop before it kills it. The daemon and a Hub may take
/// `REFRESH_DRAIN` to store a login the provider has already replaced. launchd's own limit is
/// shorter, and so is systemd's on some systems.
pub(crate) const STOP_TIMEOUT: Duration = Duration::from_secs(60);

/// A service manager that `latch up --install-agent` set up for the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceManager {
    /// macOS LaunchAgent, addressed as `gui/<uid>/<label>`.
    Launchd { target: String },
    /// Linux systemd user unit.
    Systemd { unit: String },
}

impl ServiceManager {
    /// The command that restarts the daemon through this manager.
    #[must_use]
    pub fn restart_command(&self) -> (&'static str, Vec<String>) {
        match self {
            Self::Launchd { target } => (
                "launchctl",
                vec!["kickstart".into(), "-k".into(), target.clone()],
            ),
            Self::Systemd { unit } => (
                "systemctl",
                vec!["--user".into(), "restart".into(), unit.clone()],
            ),
        }
    }
}

/// Detects the LaunchAgent (macOS) or systemd user unit (Linux) that `--install-agent` wrote under `home`.
#[must_use]
pub fn installed_service_manager(
    os: &str,
    home: &Path,
    uid: u32,
    app: &str,
) -> Option<ServiceManager> {
    if os == "macos" {
        let label = format!("dev.{app}.daemon");
        home.join("Library/LaunchAgents")
            .join(format!("{label}.plist"))
            .is_file()
            .then(|| ServiceManager::Launchd {
                target: format!("gui/{uid}/{label}"),
            })
    } else if os == "linux" {
        let unit = format!("{app}.service");
        home.join(".config/systemd/user")
            .join(&unit)
            .is_file()
            .then_some(ServiceManager::Systemd { unit })
    } else {
        None
    }
}

/// Restarts a managed daemon through its service manager, so the manager does not also start a second one.
/// `None` when the daemon is not managed; otherwise the outcome, with a message for the operator.
pub async fn restart_via_manager(data_sock: &Path) -> Option<Result<String, String>> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    // The generated service runs against the default home only.
    if data_sock != home.join(brand::CONFIG_DIR).join(brand::DATA_SOCKET) {
        return None;
    }
    let uid = std::fs::metadata(&home).ok()?.uid();
    let manager = installed_service_manager(std::env::consts::OS, &home, uid, brand::APP_NAME)?;
    let previous = tokio::time::timeout(
        Duration::from_secs(1),
        crate::daemon::ipc::ping_daemon(data_sock),
    )
    .await
    .ok()
    .flatten()
    .map(|p| p.0);
    let (program, args) = manager.restart_command();
    let extra_env: Vec<(&str, String)> = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .map(|dir| ("XDG_RUNTIME_DIR", dir))
        .into_iter()
        .collect();
    let status = scrubbed_command(program, extra_env).ok().and_then(|mut c| {
        c.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .ok()
    });
    if !status.is_some_and(|s| s.success()) {
        return Some(Err(format!("{program} {} failed", args.join(" "))));
    }
    Some(replaced(data_sock, previous, program).await)
}

/// Waits for the daemon that `program` starts in place of `previous`.
async fn replaced(
    data_sock: &Path,
    previous: Option<u32>,
    program: &str,
) -> Result<String, String> {
    // The manager may return while the old daemon still stores a login. This asks for its process
    // and does not try the daemon's lock, which could stop the new one that is just taking it.
    let end = Instant::now() + STOP_TIMEOUT;
    while previous.is_some_and(lives) && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for _ in 0..300 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let Ok(Ok(DataResponse::Pong {
            pid,
            schema,
            ipc_protocol,
            ..
        })) = tokio::time::timeout(
            Duration::from_secs(1),
            send_data(data_sock, &DataRequest::Ping),
        )
        .await
        {
            if Some(pid) == previous {
                continue;
            }
            if schema != Some(crate::store::schema::SCHEMA_VERSION)
                || ipc_protocol.unwrap_or(1) != crate::compat::IPC_PROTOCOL_VERSION
            {
                return Err(format!(
                    "{program} started a different or legacy daemon. Check its executable path and run 'latch doctor'."
                ));
            }
            return Ok(format!("daemon restarted via {program}"));
        }
    }
    Err(format!(
        "daemon did not become ready after {program} restart"
    ))
}

/// Whether a daemon answers, after `latch up` started one as `child`. A busy machine gets 15 s
/// while `child` runs. Once it has ended, only another `latch up` that was first can answer.
pub(crate) async fn comes_up(child: &mut Child, data_sock: &Path) -> bool {
    let start = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if is_daemon_alive(data_sock).await {
            return true;
        }
        let runs = child.try_wait().is_ok_and(|ended| ended.is_none());
        if start.elapsed() >= Duration::from_secs(if runs { 15 } else { 2 }) {
            return false;
        }
    }
}

/// The `PATH` the service gets: the caller's, so MCP servers such as `npx` start as they do from
/// the person's shell. A service manager's own has only the system directories.
pub(crate) fn caller_path() -> String {
    let path = std::env::var("PATH").unwrap_or_default();
    let usable = |dir: &&str| dir.starts_with('/') && !dir.contains(char::is_control);
    path.split(':').filter(usable).collect::<Vec<_>>().join(":")
}

/// `text` with its `PATH` left out: a shell with another `PATH` does not change the service, but
/// a service written before latch kept the `PATH` is written again.
pub(crate) fn without_path(text: &str) -> String {
    text.lines()
        .map(|l| {
            let path = l.contains("<key>PATH</key>") || l.starts_with("Environment=\"PATH=");
            if path { "PATH" } else { l }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Renders a macOS `LaunchAgent` plist for explicit opt-in daemon persistence.
#[must_use]
pub fn render_launch_agent_plist(binary_path: &Path, state_root: &Path, path: &str) -> String {
    let path = path
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let label = format!("dev.{}.daemon", brand::APP_NAME);
    let bin = binary_path.display();
    let log_dir = state_root.display();
    let stop = STOP_TIMEOUT.as_secs();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{bin}</string>
    <string>up</string>
    <string>--foreground</string>
  </array>
  <key>EnvironmentVariables</key><dict><key>PATH</key><string>{path}</string></dict>
  <key>WorkingDirectory</key>
  <string>{log_dir}</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ExitTimeOut</key>
  <integer>{stop}</integer>
  <key>StandardOutPath</key>
  <string>{log_dir}/daemon.out.log</string>
  <key>StandardErrorPath</key>
  <string>{log_dir}/daemon.err.log</string>
</dict>
</plist>
"#
    )
}

/// Renders a Linux `systemd --user` unit file for explicit opt-in local daemon persistence.
#[must_use]
pub fn render_systemd_user_unit(binary_path: &Path, path: &str) -> String {
    let path = path
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    let app = brand::APP_NAME;
    let bin = binary_path.display();
    let stop = STOP_TIMEOUT.as_secs();
    format!(
        "[Unit]\n\
         Description={app} local credential and MCP boundary daemon\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         Environment=\"PATH={path}\"\n\
         ExecStart={bin} up --foreground\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         TimeoutStopSec={stop}\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// Renders a hardened Linux `systemd` system unit for headless `latch hub serve`.
#[must_use]
pub fn render_hub_systemd_unit(binary_path: &Path, state_dir: &Path, config_path: &Path) -> String {
    let app = brand::APP_NAME;
    let bin = binary_path.display();
    let stop = STOP_TIMEOUT.as_secs();
    let state = state_dir.display();
    let cfg = config_path.display();
    format!(
        "[Unit]\n\
         Description={app} remote team Hub\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={bin} hub serve --state-dir {state} --config {cfg}\n\
         Restart=always\n\
         RestartSec=3\n\
         TimeoutStopSec={stop}\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\
         ProtectSystem=strict\n\
         ProtectHome=yes\n\
         PrivateTmp=yes\n\
         ReadWritePaths={state}\n\
         # Optional systemd-creds master wrapping key:\n\
         # LoadCredentialEncrypted={app}-master-key:/etc/{app}/master-key.cred\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("latch-service-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detects_only_the_service_manager_latch_installed() {
        let home = temp_dir("detect");
        let agents = home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&agents).unwrap();
        let units = home.join(".config/systemd/user");
        std::fs::create_dir_all(&units).unwrap();

        assert_eq!(
            installed_service_manager("macos", &home, 501, "latch"),
            None
        );
        std::fs::write(agents.join("dev.latch.daemon.plist"), "").unwrap();
        assert_eq!(
            installed_service_manager("macos", &home, 501, "latch"),
            Some(ServiceManager::Launchd {
                target: "gui/501/dev.latch.daemon".into()
            })
        );
        assert_eq!(
            installed_service_manager("linux", &home, 501, "latch"),
            None
        );

        std::fs::write(units.join("latch.service"), "").unwrap();
        assert_eq!(
            installed_service_manager("linux", &home, 501, "latch"),
            Some(ServiceManager::Systemd {
                unit: "latch.service".into()
            })
        );
        assert_eq!(
            installed_service_manager("windows", &home, 501, "latch"),
            None
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn a_service_keeps_the_path_it_was_made_with() {
        let bin = Path::new("/opt/latch");
        let unit = |path: &str| render_systemd_user_unit(bin, path);
        let odd = unit("/a%b:/c\"d");
        assert!(
            odd.contains("Environment=\"PATH=/a%%b:/c\\\"d\"\n"),
            "{odd}"
        );
        assert_eq!(without_path(&odd), without_path(&unit("/usr/bin")));
        let plist = |path: &str| render_launch_agent_plist(bin, Path::new("/s"), path);
        assert!(plist("/a&b").contains("<string>/a&amp;b</string>"));
        assert_eq!(
            without_path(&plist("/a&b")),
            without_path(&plist("/usr/bin"))
        );
        assert_ne!(plist("/a"), without_path(&plist("/a")));
        // A service written before latch kept the path gets one.
        let bare = unit("").replace("Environment=\"PATH=\"\n", "");
        assert_ne!(without_path(&bare), without_path(&unit("/usr/bin")));
    }

    /// Whatever stops the service must wait longer than it may take to store a refreshed login.
    #[test]
    fn a_service_manager_waits_for_a_refresh_to_be_stored() {
        let dir = Path::new("/s");
        let bin = Path::new("/opt/latch");
        let between = |text: &str, start: &str, end: &str| -> u64 {
            let (_, rest) = text.split_once(start).expect("a stop timeout");
            rest.split_once(end).unwrap().0.parse().unwrap()
        };
        let agent = render_launch_agent_plist(bin, dir, "/usr/bin");
        let key = "<key>ExitTimeOut</key>\n  <integer>";
        let mut waits = vec![between(&agent, key, "</integer>")];
        for unit in [
            render_systemd_user_unit(bin, "/usr/bin"),
            render_hub_systemd_unit(bin, dir, dir),
        ] {
            waits.push(between(&unit, "\nTimeoutStopSec=", "\n"));
        }
        let drain = crate::custody::refresh::REFRESH_DRAIN.as_secs();
        assert!(waits.iter().all(|w| *w >= drain + 10), "{waits:?}");
    }

    /// launchd may be back at once. The old daemon stores a login for longer than a new one takes
    /// to start, and answers pings meanwhile.
    #[tokio::test(start_paused = true)]
    async fn a_restart_waits_for_a_daemon_that_is_storing_a_login() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let dir = temp_dir("restart");
        let sock = dir.join("d.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let mut old = std::process::Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let old_pid = old.id();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(40)).await;
            old.kill().unwrap();
            old.wait().unwrap();
        });
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut line = String::new();
                let mut reader = BufReader::new(&mut stream);
                reader.read_line(&mut line).await.unwrap();
                let pong = serde_json::to_string(&DataResponse::Pong {
                    schema: Some(crate::store::schema::SCHEMA_VERSION),
                    pid: if lives(old_pid) { old_pid } else { 1 },
                    version: None,
                    ipc_protocol: Some(crate::compat::IPC_PROTOCOL_VERSION),
                    home: true,
                });
                let pong = format!("{}\n", pong.unwrap());
                let _ = stream.write_all(pong.as_bytes()).await;
            }
        });
        let start = Instant::now();
        let said = replaced(&sock, Some(old_pid), "launchctl").await;
        assert_eq!(said.unwrap(), "daemon restarted via launchctl");
        assert!(start.elapsed() >= Duration::from_secs(40));
        assert!(start.elapsed() < STOP_TIMEOUT);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restart_goes_through_the_manager() {
        let launchd = ServiceManager::Launchd {
            target: "gui/501/dev.latch.daemon".into(),
        };
        assert_eq!(
            launchd.restart_command(),
            (
                "launchctl",
                vec![
                    "kickstart".into(),
                    "-k".into(),
                    "gui/501/dev.latch.daemon".into()
                ]
            )
        );
        let systemd = ServiceManager::Systemd {
            unit: "latch.service".into(),
        };
        assert_eq!(
            systemd.restart_command(),
            (
                "systemctl",
                vec!["--user".into(), "restart".into(), "latch.service".into()]
            )
        );
    }
}
