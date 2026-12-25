//! What latch needs of Tailscale: this machine's tailnet name, and one HTTPS port of
//! `tailscale serve` that forwards to a loopback port. latch never replaces a route someone else
//! made, and never publishes with Funnel.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::process::scrubbed_command;

/// Where the Mac app keeps its command when it is not on `PATH`.
const MAC_APP: &str = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";
/// `tailscale serve` waits for ever when the tailnet has no HTTPS yet.
const LIMIT: Duration = Duration::from_secs(20);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Tailnet {
    Missing,
    Disconnected,
    /// This machine's name on the tailnet, without the final dot.
    Connected(String),
}

/// What one HTTPS port of this machine's tailnet name does.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Route {
    Free,
    Ours,
    /// Ours, but Funnel opens it to the whole internet.
    Public,
    Other,
}

pub(crate) struct Tailscale(Option<PathBuf>);

struct Said {
    ok: bool,
    out: String,
    /// Kept apart: a warning, as when client and server versions differ, must not spoil JSON.
    err: String,
}

impl Said {
    fn all(&self) -> String {
        format!("{} {}", self.err, self.out).trim().to_owned()
    }
}

impl Tailscale {
    pub(crate) fn find() -> Self {
        let mac = Path::new(MAC_APP);
        let app = || (cfg!(target_os = "macos") && mac.is_file()).then(|| mac.to_owned());
        Self(crate::process::find_on_path("tailscale").or_else(app))
    }

    async fn run(&self, args: &[&str]) -> Said {
        let failed = |err: String| Said {
            ok: false,
            out: String::new(),
            err,
        };
        let Some(program) = &self.0 else {
            return failed(String::new());
        };
        let command = match scrubbed_command(program, Vec::<(&str, &str)>::new()) {
            Ok(command) => command,
            Err(e) => return failed(e.to_string()),
        };
        let child = tokio::process::Command::from(command)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn();
        let mut child = match child {
            Ok(child) => child,
            Err(e) => return failed(e.to_string()),
        };
        // What it said so far is kept when it does not finish: that names what to turn on.
        let said = [(); 2].map(|()| Arc::new(Mutex::new(Vec::new())));
        let out = child
            .stdout
            .take()
            .map(|s| collect(s, Arc::clone(&said[0])));
        let err = child
            .stderr
            .take()
            .map(|s| collect(s, Arc::clone(&said[1])));
        let finished = tokio::time::timeout(LIMIT, async {
            if let Some(out) = out {
                let _ = tokio::join!(out, async {
                    if let Some(err) = err {
                        err.await;
                    }
                });
            }
            child.wait().await
        })
        .await;
        let [out, err] = said.map(|part| {
            String::from_utf8_lossy(&part.lock().unwrap_or_else(PoisonError::into_inner))
                .trim()
                .to_owned()
        });
        Said {
            ok: matches!(finished, Ok(Ok(status)) if status.success()),
            out,
            err,
        }
    }

    pub(crate) async fn tailnet(&self) -> Tailnet {
        if self.0.is_none() {
            return Tailnet::Missing;
        }
        name(&self.run(&["status", "--json"]).await.out)
            .map_or(Tailnet::Disconnected, Tailnet::Connected)
    }

    /// What `https://<dns>:<port>/` does now. `local` is the loopback port latch would use.
    pub(crate) async fn route(&self, dns: &str, port: u16, local: u16) -> Result<Route, String> {
        let said = self.run(&["serve", "status", "--json"]).await;
        if !said.ok {
            return Err(format!(
                "cannot read tailscale serve status. {}",
                said.all()
            ));
        }
        read(&said.out, dns, port, local)
            .ok_or_else(|| "cannot read tailscale serve status".to_owned())
    }

    /// Publishes loopback port `local` at `https://<dns>:<port>/`, on the tailnet only.
    pub(crate) async fn publish(&self, port: u16, local: u16) -> Result<(), String> {
        let (https, proxy) = (
            format!("--https={port}"),
            format!("http://127.0.0.1:{local}"),
        );
        let said = self.run(&["serve", "--bg", &https, &proxy]).await;
        if said.ok {
            return Ok(());
        }
        if let Some(denied) = denied(&said) {
            return Err(denied);
        }
        Err(format!(
            "tailscale serve did not work. Turn on HTTPS certificates for your tailnet \
             (https://login.tailscale.com/admin/dns), then run this again. It said: {}",
            said.all()
        ))
    }

    /// Takes the route at `port` back.
    pub(crate) async fn withdraw(&self, port: u16) -> Result<(), String> {
        let said = self
            .run(&["serve", &format!("--https={port}"), "off"])
            .await;
        if said.ok {
            Ok(())
        } else {
            Err(denied(&said).unwrap_or_else(|| said.all()))
        }
    }
}

/// On Linux only root may publish until the person names their user as operator.
fn denied(said: &Said) -> Option<String> {
    let all = said.all().to_lowercase();
    (all.contains("access denied") || all.contains("--operator")).then(|| {
        "Tailscale lets only root publish. Run: sudo tailscale set --operator=$USER, then run this again"
            .to_owned()
    })
}

async fn collect(mut from: impl AsyncRead + Unpin, into: Arc<Mutex<Vec<u8>>>) {
    let mut part = [0u8; 4096];
    while let Ok(n @ 1..) = from.read(&mut part).await {
        into.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(&part[..n]);
    }
}

fn name(status: &str) -> Option<String> {
    let status: Value = serde_json::from_str(status).ok()?;
    let dns = status["Self"]["DNSName"].as_str()?.trim_end_matches('.');
    (status["BackendState"] == "Running" && !dns.is_empty()).then(|| dns.to_owned())
}

/// Reads `tailscale serve status --json`: `TCP` by port, `Web` and `AllowFunnel` by `host:port`.
fn read(status: &str, dns: &str, port: u16, local: u16) -> Option<Route> {
    let status: Value = serde_json::from_str(if status.is_empty() { "{}" } else { status }).ok()?;
    let site = format!("{dns}:{port}");
    let empty = serde_json::Map::new();
    let handlers = match &status["Web"][&site]["Handlers"] {
        Value::Null => &empty,
        Value::Object(handlers) => handlers,
        _ => return None,
    };
    let proxy = format!("http://127.0.0.1:{local}");
    let only_ours = |handlers: &serde_json::Map<String, Value>| {
        handlers.len() == 1
            && handlers.get("/").is_some_and(|h| {
                h["Proxy"].as_str().map(|p| p.trim_end_matches('/')) == Some(&proxy)
            })
    };
    let tcp = &status["TCP"][port.to_string()];
    if handlers.is_empty() {
        // A renamed machine keeps latch's route under its old name, where nothing answers now.
        let suffix = format!(":{port}");
        let mut others = status["Web"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(site, _)| site.ends_with(&suffix))
            .peekable();
        let renamed = tcp["HTTPS"] == true
            && others.peek().is_some()
            && others.all(|(_, web)| web["Handlers"].as_object().is_some_and(only_ours));
        return Some(if tcp.is_null() || renamed {
            Route::Free
        } else {
            Route::Other
        });
    }
    Some(
        match (only_ours(handlers), status["AllowFunnel"][&site] == true) {
            (false, _) => Route::Other,
            (true, true) => Route::Public,
            (true, false) => Route::Ours,
        },
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    #[test]
    fn a_name_needs_a_running_tailscale() {
        let status = |state: &str| {
            json!({"BackendState": state, "Self": {"DNSName": "box.tail.ts.net."}}).to_string()
        };
        assert_eq!(name(&status("Running")).unwrap(), "box.tail.ts.net");
        assert_eq!(name(&status("NeedsLogin")), None);
        assert_eq!(name("not json"), None);
    }

    #[test]
    fn a_route_is_ours_only_when_it_is_all_there_is() {
        let of = |status: Value| read(&status.to_string(), "box.ts.net", 4732, 4733);
        let web = |handlers: Value| {
            json!({"TCP": {"4732": {"HTTPS": true}},
                "Web": {"box.ts.net:4732": {"Handlers": handlers}}})
        };
        let ours = json!({"/": {"Proxy": "http://127.0.0.1:4733"}});
        assert_eq!(read("", "box.ts.net", 4732, 4733), Some(Route::Free));
        assert_eq!(of(web(ours.clone())), Some(Route::Ours));
        // Relay's own route is on another port.
        let relay = json!({"TCP": {"443": {"HTTPS": true}},
            "Web": {"box.ts.net:443": {"Handlers": ours.clone()}}});
        assert_eq!(of(relay), Some(Route::Free));
        for other in [
            json!({"/": {"Proxy": "http://127.0.0.1:9000"}}),
            json!({"/x": {"Proxy": "http://127.0.0.1:4733"}}),
            json!({"/": {"Proxy": "http://127.0.0.1:4733"}, "/x": {"Text": "hi"}}),
        ] {
            assert_eq!(of(web(other)), Some(Route::Other));
        }
        let renamed = |proxy: &str| {
            json!({"TCP": {"4732": {"HTTPS": true}},
                "Web": {"old.ts.net:4732": {"Handlers": {"/": {"Proxy": proxy}}}}})
        };
        assert_eq!(of(renamed("http://127.0.0.1:4733")), Some(Route::Free));
        assert_eq!(of(renamed("http://127.0.0.1:9000")), Some(Route::Other));
        let tcp = json!({"TCP": {"4732": {"TCPForward": "127.0.0.1:22"}}});
        assert_eq!(of(tcp), Some(Route::Other));
        let mut public = web(ours);
        public["AllowFunnel"] = json!({"box.ts.net:4732": true});
        assert_eq!(of(public), Some(Route::Public));
        assert_eq!(read("[", "box.ts.net", 4732, 4733), None);
    }
}
