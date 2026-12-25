//! `latch inbox`: pairs phones with this machine's approval inbox and removes them. The same
//! commands manage a Hub's as `latch hub inbox`.

use std::process::ExitCode;

use latch_kernel::brand;

use super::hub::flag_value;
use crate::config::StatePaths;
use crate::daemon::inbox::{PORT, Settings};
use crate::daemon::ipc::{CtlRequest, CtlResponse, send_ctl};
use crate::hub::inbox::InboxCtl;
use crate::process::ensure_not_inside_lease;
use crate::tailscale::{Route, Tailnet, Tailscale};

pub(super) const ACTIONS: &str = "pair [--label <name>] | devices | unpair <kid> | recovery";

/// The request `args` make, or `None` if they are not one.
pub(super) fn parse(args: &[String]) -> Option<InboxCtl> {
    let (action, rest) = args.split_first()?;
    // A device ID is base64url and may start with `-`, so only the known flags and their
    // values are skipped; whatever else is given is the operand.
    let mut operands = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        if matches!(rest[i].as_str(), "--state-dir" | "--config" | "--label") {
            i += 2;
        } else {
            operands.push(rest[i].clone());
            i += 1;
        }
    }
    match (action.as_str(), operands.as_slice()) {
        ("pair", []) => Some(InboxCtl::Pair {
            label: flag_value(rest, "--label").unwrap_or_else(|| "phone".to_owned()),
        }),
        ("devices", []) => Some(InboxCtl::Devices),
        ("unpair", [kid]) => Some(InboxCtl::Unpair { kid: kid.clone() }),
        ("recovery", []) => Some(InboxCtl::Recovery),
        _ => None,
    }
}

pub(super) async fn command(args: &[String]) -> ExitCode {
    let result = match (args, parse(args)) {
        ([only], _) if only == "off" => off().await,
        (_, Some(request)) => ask(request).await,
        _ => {
            eprintln!("usage: {} inbox {ACTIONS} | off", brand::APP_NAME);
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
    }
}

async fn ask(request: InboxCtl) -> Result<String, String> {
    ensure_not_inside_lease().map_err(|e| e.to_string())?;
    let paths = StatePaths::resolve().map_err(|e| e.to_string())?;
    send(&paths, CtlRequest::Inbox { request }).await
}

/// Sends `request` to the daemon and returns what it says.
pub(super) async fn send(paths: &StatePaths, request: CtlRequest) -> Result<String, String> {
    match send_ctl(&paths.ctl_sock, &request).await {
        Ok(CtlResponse::Ok { message }) => Ok(message),
        Ok(CtlResponse::Error { message, .. }) => Err(message),
        Ok(_) => Err("the daemon gave an unexpected answer".to_owned()),
        Err(e) => Err(e.to_string()),
    }
}

/// Stops the inbox and takes back the Tailscale route `latch up --setup` made. Paired devices
/// and the passkey stay, for the next `latch up --setup`.
async fn off() -> Result<String, String> {
    ensure_not_inside_lease().map_err(|e| e.to_string())?;
    let paths = StatePaths::resolve().map_err(|e| e.to_string())?;
    let Some(settings) = Settings::load(&paths.root)? else {
        return Ok("inbox already off".to_owned());
    };
    if settings.served {
        let tailscale = Tailscale::find();
        match tailscale.tailnet().await {
            Tailnet::Missing => {}
            Tailnet::Disconnected => {
                return Err("Tailscale is not connected, so its route cannot be taken back. Run: tailscale up".into());
            }
            Tailnet::Connected(dns) => {
                let route = tailscale.route(&dns, PORT, settings.port).await?;
                if matches!(route, Route::Ours | Route::Public) {
                    tailscale.withdraw(PORT).await?;
                }
            }
        }
    }
    Settings::remove(&paths.root)?;
    if crate::daemon::ipc::is_daemon_alive(&paths.data_sock).await {
        send(&paths, CtlRequest::Reload).await?;
    }
    Ok("inbox off".to_owned())
}
