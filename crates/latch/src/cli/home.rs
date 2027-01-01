//! `latch home`: which machine holds the logins, and moving them to another.

use std::process::ExitCode;

use latch_kernel::brand::APP_NAME;

use crate::config::{StatePaths, UserConfig};
use crate::custody::oauth::now_unix_ms;
use crate::daemon::ipc::{CtlRequest, CtlResponse, IpcError};
use crate::daemon::remote;
use crate::home::plan::Options;
use crate::home::ssh::{self, By, Role};
use crate::home::{end, moving, serve};
use crate::store::home::{self, Changing, Home, how_to_enroll, load, shared};
use crate::store::home_move::Record;
use crate::store::{Store, presence};

fn usage() -> String {
    format!(
        "usage: {APP_NAME} home [<user@host> | off | move <user@host|here> [--dry-run] [--without <a,b>] [--replace] [--no-approver]]"
    )
}

pub(super) async fn command(args: &[String]) -> ExitCode {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let paths = match StatePaths::resolve() {
        Ok(paths) => paths,
        Err(e) => return failed(&e.to_string()),
    };
    // An agent may ask where home is, and uses it, but changes nothing about it.
    if !matches!(args.as_slice(), [] | ["serve"])
        && let Err(e) = crate::process::ensure_not_inside_lease()
    {
        eprintln!("error: {e}");
        return ExitCode::from(2);
    }
    let done = match args.as_slice() {
        [] => show(&paths),
        ["serve"] => serve::run(&paths).await,
        ["end"] => end::run(paths).await,
        ["off"] => off(&paths).await,
        ["move", to, rest @ ..] => match options(rest) {
            Some(options) if !to.starts_with('-') => {
                let to = (*to != "here").then_some(*to);
                moving::run(&paths, to, &options).await
            }
            _ => return misused(),
        },
        [dest] if !dest.starts_with('-') && *dest != "move" => set(&paths, dest).await,
        _ => return misused(),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => failed(&why),
    }
}

fn misused() -> ExitCode {
    eprintln!("{}", usage());
    ExitCode::from(2)
}

fn failed(why: &str) -> ExitCode {
    eprintln!("error: {why}");
    ExitCode::from(1)
}

fn options(args: &[&str]) -> Option<Options> {
    let mut options = Options::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match *arg {
            "--dry-run" => options.dry_run = true,
            "--replace" => options.replace = true,
            "--no-approver" => options.no_approver = true,
            "--without" => {
                let names = args.next()?.split(',').map(str::trim);
                let names = names.filter(|name| !name.is_empty()).map(str::to_owned);
                options.without.extend(names);
            }
            _ => return None,
        }
    }
    Some(options)
}

fn show(paths: &StatePaths) -> Result<(), String> {
    match load(&paths.root)? {
        Some(Home::At { ssh, .. }) => {
            println!("home is {ssh}");
            own(paths).iter().for_each(|line| println!("{line}"));
        }
        Some(Home::Moved { to, .. }) => {
            println!("home moved to {to}. To use it from here: {APP_NAME} home <user@host>");
            own(paths).iter().for_each(|line| println!("{line}"));
        }
        None => {
            let used = if shared(&paths.root) {
                ", and other machines use it"
            } else {
                ""
            };
            println!("home is this machine{used}");
            let enrolled = presence::load(&paths.db_file).map_err(|e| e.to_string())?;
            if enrolled.is_none() {
                println!(
                    "no key that approves is enrolled. Before another machine connects, run: {}",
                    how_to_enroll()
                );
            }
            println!(
                "\nto let another machine use it, and do nothing else here, put its public key after this in ~/.ssh/authorized_keys:\n{}",
                authorized_key(paths)?
            );
        }
    }
    let store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
    let record = store.home_move().map_err(|e| e.to_string())?;
    if let Some(record) = record.filter(Record::under_way) {
        let me = store.machine_id().map_err(|e| e.to_string())?;
        println!("{}", record.busy(&me));
    }
    Ok(())
}

/// What agents here use of this machine's own, though its home is another one.
pub(super) fn own(paths: &StatePaths) -> Vec<String> {
    let own = UserConfig::load(&paths.config_file)
        .map_err(|e| e.to_string())
        .and_then(|c| {
            c.own(&paths.root, &paths.db_file)
                .map_err(|e| e.to_string())
        });
    let own = match own {
        Ok(own) => own,
        Err(why) => return vec![format!("this machine's own routes can't be used: {why}")],
    };
    let mut lines = Vec::new();
    if !own.routes.is_empty() {
        let routes = Vec::from_iter(own.routes).join(", ");
        lines.push(format!("agents here also use this machine's own: {routes}"));
    }
    lines.extend(own.taken.iter().map(|route| home::taken(route)));
    lines
}

/// The start of an `authorized_keys` line for a key that can run `latch home serve` alone.
fn authorized_key(paths: &StatePaths) -> Result<String, String> {
    let exe = std::env::current_exe()
        .and_then(|exe| exe.canonicalize())
        .map_err(|e| e.to_string())?;
    let exe = crate::daemon::update::install_path(&exe);
    let root = std::path::absolute(&paths.root).map_err(|e| e.to_string())?;
    let usual = std::env::var_os("HOME")
        .map(|home| std::path::PathBuf::from(home).join(latch_kernel::brand::CONFIG_DIR));
    let mut command = String::new();
    if usual.as_deref() != Some(root.as_path()) {
        let name = APP_NAME.to_ascii_uppercase();
        command = format!("env {name}_HOME={} ", quoted(&root)?);
    }
    command.push_str(&format!("{} home serve", quoted(&exe)?));
    Ok(format!("restrict,command=\"{command}\""))
}

/// `path` as one shell word inside the double quotes of `authorized_keys`.
fn quoted(path: &std::path::Path) -> Result<String, String> {
    let text = path.to_str().unwrap_or_default();
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+@".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        return Ok(text.to_owned());
    }
    if text.is_empty() || text.contains(['\'', '"', '\\', '\n']) {
        return Err(format!(
            "{} can't be written in authorized_keys",
            path.display()
        ));
    }
    Ok(format!("'{text}'"))
}

/// Fails for a process beneath an agent, which a running daemon knows.
async fn operator(paths: &StatePaths) -> Result<(), String> {
    match remote::ask(paths, &CtlRequest::CheckOperator).await? {
        Ok(CtlResponse::Error { message, .. }) => Err(message),
        Ok(_) | Err(IpcError::DaemonUnavailable) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

async fn set(paths: &StatePaths, dest: &str) -> Result<(), String> {
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    operator(paths).await?;
    let store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
    let me = store.machine_id().map_err(|e| e.to_string())?;
    idle(&store, &me)?;
    // A person can accept the host key or type a passphrase. An agent can't, so it is tried too.
    let person = ssh::connect(dest, Role::Serve, By::Person).await?;
    let hello = ssh::connect(dest, Role::Serve, By::Agent)
        .await
        .map_err(|why| format!("agents can't connect by themselves. {why}"))?
        .hello;
    if let Some(why) = hello.refused {
        return Err(format!(
            "{dest}: {}",
            crate::action_card::escape_controls(&why)
        ));
    }
    if me == hello.machine_id {
        return Err(format!("{dest} is this machine"));
    }
    if person.hello.machine_id != hello.machine_id {
        return Err(format!(
            "{dest} is one machine for you and another one for agents"
        ));
    }
    let home = Home::At {
        ssh: dest.to_owned(),
        machine_id: hello.machine_id,
    };
    {
        let changing = Changing::take(&paths.root)?;
        idle(&store, &me)?;
        changing.save(Some(&home))?;
    }
    println!("home is {dest}. Restart agents that were running");
    if !hello.enrolled {
        println!(
            "no key that approves is enrolled there. Until one is, calls that need approval are refused"
        );
    }
    let owner = store
        .ensure_local_owner(now_unix_ms())
        .and_then(|owner| store.list_accounts(owner))
        .map_err(|e| e.to_string())?;
    let own: Vec<_> = owner
        .iter()
        .filter(|account| matches!(store.get_secret(account.id), Ok(Some(_))))
        .map(|account| account.route_key.as_str())
        .collect();
    if !own.is_empty() {
        println!(
            "this machine has its own credentials for {}, which agents no longer use. To move them there: {APP_NAME} home move {dest}",
            own.join(", ")
        );
    }
    Ok(())
}

/// Fails while home is being moved: this would leave logins on their way.
fn idle(store: &Store, me: &str) -> Result<(), String> {
    let record = store.home_move().map_err(|e| e.to_string())?;
    let record = record.filter(Record::under_way);
    record.map_or(Ok(()), |record| Err(record.busy(me)))
}

/// The daemon does it, as it has the connections of other machines.
async fn off(paths: &StatePaths) -> Result<(), String> {
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    let asked = remote::ask(paths, &CtlRequest::HomeOff).await;
    let said = match asked.map_err(|why| format!("nothing was changed yet: {why}"))? {
        Ok(CtlResponse::Ok { message }) => message,
        Ok(CtlResponse::Error { message, .. }) => return Err(message),
        Ok(_) => return Err("unexpected daemon response".to_owned()),
        Err(IpcError::DaemonUnavailable) => {
            home::off(&Changing::take(&paths.root)?, &paths.db_file, now_unix_ms())?
        }
        Err(e) => return Err(e.to_string()),
    };
    println!("{said}");
    Ok(())
}

/// Whether `args` would add a login or key here, or list the routes here, while home is elsewhere,
/// and says so.
pub(super) fn refuses(args: &[String]) -> bool {
    let why = StatePaths::resolve()
        .ok()
        .and_then(|paths| home::elsewhere(&paths.root));
    let why = why.filter(|_| !args.iter().any(|arg| arg == "--hub"));
    if let Some(why) = &why {
        eprintln!("error: {why}. Run this command on that machine");
    }
    why.is_some()
}
