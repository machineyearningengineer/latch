//! The approval inbox of this machine: the page a Hub serves ([`crate::hub::inbox`]), over the
//! daemon's own gates and browser requests, with no Hub.
//!
//! It listens on loopback only, on a port of its own that serves nothing else. Tailscale Serve,
//! or another proxy the person names, gives it the HTTPS address a phone opens.
//! `latch up --setup` writes `inbox.json`; without that file nothing listens.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use http::{Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use latch_kernel::brand::APP_NAME;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};

use crate::config::{RouteConfig, RouteKind, UserConfig};
use crate::gate::GateBroker;
use crate::hub::inbox::{self, Host, InboxCtl, Runtime};
use crate::pipe::http_proxy::stalled::{StreamExecutor, until_stalled};
use crate::pipe::http_proxy::{HttpProxyState, ProxyBody};
use crate::store::home;

const FILE: &str = "inbox.json";
/// The code of an error about the inbox alone. A reload that gives it has loaded the routes.
pub(crate) const ERROR_CODE: &str = "inbox";
/// The inbox's port, on loopback and on the tailnet. Relay's viewer has 443 and a Hub 8443.
pub(crate) const PORT: u16 = 4732;

/// `inbox.json`: where the inbox listens and the address a phone opens it at.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// The exact HTTPS origin that forwards here.
    pub origin: String,
    /// The loopback port.
    pub port: u16,
    /// `latch up --setup` published `origin` with Tailscale Serve, so it may take it back.
    pub served: bool,
    /// A route latch published that it could not take back when `origin` changed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub left: bool,
    /// The relay viewer's address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub viewer: Option<String>,
    /// Lets push subscriptions name this machine. Tests only.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub push_loopback: bool,
}

impl Settings {
    /// The settings under `root`, or `None` if the inbox was never set up.
    pub fn load(root: &Path) -> Result<Option<Self>, String> {
        let path = root.join(FILE);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        let settings: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let origin = url::Url::parse(&settings.origin).ok();
        let exact = origin
            .filter(|u| u.scheme() == "https" && u.domain().is_some())
            .is_some_and(|u| u.origin().ascii_serialization() == settings.origin);
        if !exact || settings.port == 0 {
            return Err(format!(
                "{} names no HTTPS address and port",
                path.display()
            ));
        }
        Ok(Some(settings))
    }

    pub fn save(&self, root: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        crate::oidc::store::write_atomic(&root.join(FILE), &bytes, 0o600).map_err(|e| e.to_string())
    }

    pub fn remove(root: &Path) -> Result<(), String> {
        match std::fs::remove_file(root.join(FILE)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        }
    }
}

pub(crate) struct Inbox {
    root: PathBuf,
    db: PathBuf,
    config: PathBuf,
    gates: GateBroker,
    owner_id: [u8; 16],
    public_key: [u8; 32],
    runtime: Runtime,
    stop: watch::Receiver<bool>,
    settings: RwLock<Option<Settings>>,
    /// The listener for the current port, for [`Self::serve`] to accept on.
    listener: watch::Sender<Option<Arc<TcpListener>>>,
    reloading: Mutex<()>,
}

impl Inbox {
    pub(super) fn new(
        http: &HttpProxyState,
        public_key: [u8; 32],
        stop: watch::Receiver<bool>,
    ) -> Arc<Self> {
        Arc::new(Self {
            root: http.paths.root.clone(),
            db: http.paths.db_file.clone(),
            config: http.paths.config_file.clone(),
            gates: http.gates.clone(),
            owner_id: http.owner_id,
            public_key,
            runtime: Runtime::default(),
            stop,
            settings: RwLock::default(),
            listener: watch::Sender::new(None),
            reloading: Mutex::default(),
        })
    }

    fn settings(&self) -> Option<Settings> {
        self.settings
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Takes up `inbox.json` and listens where it says, before this returns.
    pub(super) async fn reload(&self) -> Result<(), String> {
        let _one = self.reloading.lock().await;
        let next = Settings::load(&self.root)?;
        let port = next.as_ref().map(|s| s.port);
        let bound = self
            .listener
            .borrow()
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.port());
        *self
            .settings
            .write()
            .unwrap_or_else(PoisonError::into_inner) = next;
        if port == bound {
            return Ok(());
        }
        self.listener.send_replace(None);
        if let Some(port) = port {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
                .await
                .map_err(|e| format!("the inbox cannot listen on 127.0.0.1:{port}: {e}"))?;
            self.listener.send_replace(Some(Arc::new(listener)));
        }
        Ok(())
    }

    /// Accepts connections until the daemon stops. A port that was taken is tried again.
    pub(super) async fn serve(self: Arc<Self>, replies: Arc<tokio::sync::RwLock<()>>) {
        inbox::spawn(Arc::<Self>::clone(&self));
        let mut stop = self.stop.clone();
        let mut changed = self.listener.subscribe();
        loop {
            let listener = changed.borrow_and_update().clone();
            let accepted = async {
                match &listener {
                    Some(listener) => listener.accept().await.ok(),
                    None => {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        if self.settings().is_some() {
                            let _ = self.reload().await;
                        }
                        None
                    }
                }
            };
            let stream = tokio::select! {
                _ = stop.changed() => {
                    if *stop.borrow() {
                        self.listener.send_replace(None);
                        return;
                    }
                    continue;
                }
                _ = changed.changed() => continue,
                accepted = accepted => accepted,
            };
            let Some((stream, _)) = stream else { continue };
            let (inbox, replies) = (Arc::clone(&self), Arc::clone(&replies));
            let mut stop = stop.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req| {
                    let (inbox, replies) = (Arc::clone(&inbox), Arc::clone(&replies));
                    async move {
                        // A daemon being replaced writes the replies it owes first.
                        let _replying = replies.try_read_owned();
                        Ok::<_, std::convert::Infallible>(answer(req, &inbox).await)
                    }
                });
                let server = AutoServerBuilder::new(StreamExecutor);
                tokio::select! {
                    _ = stop.changed() => {}
                    _ = until_stalled(server.serve_connection(TokioIo::new(stream), service)) => {}
                }
            });
        }
    }

    /// Answers `latch inbox`. Only a person may open a pairing or remove a
    /// device: `peer` must not run beneath a gated agent.
    pub(super) fn ctl(&self, peer: Option<u32>, request: InboxCtl) -> Result<String, String> {
        if !matches!(request, InboxCtl::Devices) {
            self.gates
                .ensure_operator(peer)
                .map_err(|e| e.to_string())?;
        }
        inbox::ctl(self, request)
    }
}

async fn answer(req: Request<Incoming>, inbox: &Inbox) -> Response<ProxyBody> {
    let path = req.uri().path();
    if path == "/v1/inbox" || path.starts_with("/v1/inbox/") {
        return inbox::serve(req, inbox).await;
    }
    let mut response = Response::new(ProxyBody::full(""));
    *response.status_mut() = StatusCode::NOT_FOUND;
    // The address is typed on a phone, so the bare host opens the inbox too.
    if path == "/" && req.method() == Method::GET {
        *response.status_mut() = StatusCode::TEMPORARY_REDIRECT;
        response.headers_mut().insert(
            http::header::LOCATION,
            http::HeaderValue::from_static("/v1/inbox/"),
        );
    }
    response
}

impl Host for Inbox {
    fn state_dir(&self) -> &Path {
        &self.root
    }
    fn db_path(&self) -> &Path {
        &self.db
    }
    fn gates(&self) -> &GateBroker {
        &self.gates
    }
    fn owner_id(&self) -> [u8; 16] {
        self.owner_id
    }
    fn public_key(&self) -> [u8; 32] {
        self.public_key
    }
    fn runtime(&self) -> &Runtime {
        &self.runtime
    }
    fn origin(&self) -> Result<String, &'static str> {
        self.settings()
            .map(|s| s.origin)
            .ok_or("this machine has no inbox yet. Run: latch up --setup")
    }
    fn viewer(&self) -> Option<String> {
        self.settings()?.viewer
    }
    fn push_loopback(&self) -> bool {
        self.settings().is_some_and(|s| s.push_loopback)
    }
    fn stopping(&self) -> watch::Receiver<bool> {
        self.stop.clone()
    }
    fn sign_in(&self, route: &str) -> Option<(String, String)> {
        // With home elsewhere, agents use the login there.
        if home::where_else(&self.root).is_some() {
            return None;
        }
        // A file that can't be read says nothing against the login.
        let used = UserConfig::load(&self.config).map_or(true, |config| {
            let route = config.routes.get(route);
            route.and_then(RouteConfig::parsed_kind) == Some(RouteKind::Oauth2)
        });
        used.then(|| (home::this_machine(), format!("{APP_NAME} login {route}")))
    }
    fn command(&self) -> &'static str {
        "latch inbox"
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn settings_need_an_exact_https_origin() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert_eq!(Settings::load(root), Ok(None));
        let mut settings = Settings {
            origin: "https://mac.tail.ts.net:4732".into(),
            port: 4732,
            served: true,
            ..Settings::default()
        };
        settings.save(root).unwrap();
        assert_eq!(Settings::load(root), Ok(Some(settings.clone())));
        for origin in [
            "",
            "http://mac.tail.ts.net:4732",
            "https://mac.tail.ts.net:4732/",
            "https://mac.tail.ts.net:443",
            "https://100.64.0.1:4732",
        ] {
            settings.origin = origin.into();
            settings.save(root).unwrap();
            assert!(Settings::load(root).is_err(), "{origin}");
        }
        Settings::remove(root).unwrap();
        Settings::remove(root).unwrap();
        assert_eq!(Settings::load(root), Ok(None));
    }
}
