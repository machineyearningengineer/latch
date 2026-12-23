//! Service-manager integration: the LaunchAgent or systemd user unit that `latch up --install-agent` writes.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use latch_kernel::brand;

use crate::daemon::ipc::{DataRequest, DataResponse, is_daemon_alive, send_data};
use crate::process::scrubbed_command;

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
                return Some(Err(format!(
                    "{program} started a different or legacy daemon. Check its executable path and run 'latch doctor'."
                )));
            }
            return Some(Ok(format!("daemon restarted via {program}")));
        }
    }
    Some(Err(format!(
        "daemon did not become ready after {program} restart"
    )))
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
