//! An HTTP MCP server that records what reaches it, and a laptop's proxy and a Hub in front of it.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Method, Request, Response};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use latch::config::{StatePaths, UserConfig};
use latch::custody::crypto::MasterKey;
use latch::pipe::http_proxy::{
    HttpProxyState, MintLeaseRequest, MintedLease, ProxyBody, bind_http_proxy,
};
use latch::run::build_http_policy;
use latch_kernel::RouteKey;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// The tools the server lists, until a test changes them.
pub fn tools() -> Value {
    json!([
        {"name": "look", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": true}},
        {"name": "send", "inputSchema": {"type": "object"}},
        {"name": "wipe", "inputSchema": {"type": "object"}, "annotations": {"destructiveHint": true}},
        {"name": "hidden", "inputSchema": {"type": "object"}},
    ])
}

/// One request that reached the server.
#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub body: String,
    pub raw: Vec<u8>,
    /// What it sent as `authorization`.
    pub auth: String,
}

/// An MCP server on loopback. Anything that is not an MCP message it knows gets `plain`.
#[derive(Clone)]
pub struct Server {
    pub addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    pub listed: Arc<Mutex<Value>>,
    /// How the server answers `tools/list`.
    pub listing: Arc<Mutex<Listing>>,
    /// Whom it lets in, if not everyone.
    pub door: Arc<Mutex<Option<Door>>>,
    listener: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    /// Sent in place of `plain`, if set.
    pub page: Arc<Mutex<Option<Response<String>>>>,
}

/// A server that wants a login, and the provider that renews it at `/token`. Each refresh token
/// works once, and only the newest access token is let in.
#[derive(Clone, Debug, Default)]
pub struct Door {
    /// The number of the newest tokens, `at-N` and `rt-N`. The first login has 0.
    pub issued: u32,
    /// The newest access token is let in no more, until the login is renewed.
    pub ended: bool,
    /// Lets no one in, whatever they bring.
    pub shut: bool,
    /// Lets no one in at this path.
    pub shut_path: Option<&'static str>,
    /// Renews no login.
    pub no_renewal: bool,
    pub renewal_takes: Duration,
    /// Says that its refusal is longer than what it sends.
    pub breaks_off: bool,
    /// How long it takes to refuse each request in turn.
    pub refuses_after: std::collections::VecDeque<Duration>,
    /// The refresh tokens it was sent.
    pub refreshes: Vec<String>,
    /// The tools listed once a login was renewed, if others than before.
    pub then_lists: Option<Value>,
}

#[derive(Clone, Copy, Default, PartialEq)]
pub enum Listing {
    #[default]
    Right,
    /// Long enough for others to ask too.
    Slow,
    Never,
    /// With the ID of another request.
    Wrong,
}

impl Server {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = Self {
            addr: listener.local_addr().unwrap(),
            seen: Arc::default(),
            listed: Arc::new(Mutex::new(tools())),
            listing: Arc::default(),
            door: Arc::default(),
            listener: Arc::default(),
            page: Arc::default(),
        };
        let shared = server.clone();
        let listener = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let shared = shared.clone();
                let service = service_fn(move |req| {
                    let shared = shared.clone();
                    async move { Ok::<_, hyper::Error>(shared.answer(req).await) }
                });
                tokio::spawn(async move {
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(sock), service)
                        .await;
                });
            }
        });
        *server.listener.lock().unwrap() = Some(listener);
        server
    }

    /// Takes no more connections.
    pub async fn stop(&self) {
        let listener = self.listener.lock().unwrap().take().unwrap();
        listener.abort();
        let _ = listener.await;
    }

    async fn answer(&self, req: Request<Incoming>) -> Response<ProxyBody> {
        let (head, body) = req.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        if head.uri.path() == "/token" {
            let (answer, wait) = (self.renew(&body), self.door.lock().unwrap().clone());
            tokio::time::sleep(wait.unwrap().renewal_takes).await;
            return answer;
        }
        let auth = head.headers.get("authorization");
        let auth = auth.map_or("", |v| v.to_str().unwrap()).to_owned();
        self.seen.lock().unwrap().push(Seen {
            method: head.method.to_string(),
            path: head.uri.to_string(),
            body: String::from_utf8_lossy(&body).into_owned(),
            raw: body.to_vec(),
            auth: auth.clone(),
        });
        let refused = self.door.lock().unwrap().as_mut().and_then(|door| {
            let newest = format!("Bearer at-{}", door.issued);
            let out = door.shut || door.ended || auth != newest;
            let out = out || door.shut_path == Some(head.uri.path());
            out.then(|| door.refuses_after.pop_front().unwrap_or_default())
        });
        if let Some(wait) = refused {
            tokio::time::sleep(wait).await;
            let breaks_off = self.door.lock().unwrap().as_ref().unwrap().breaks_off;
            let mut out = Response::new(ProxyBody::full("who are you?"));
            if breaks_off {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                let part = hyper::body::Frame::data("who".into());
                tx.try_send(Ok(part)).unwrap();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let _ = tx.send(Err(std::io::Error::other("cut"))).await;
                });
                out = Response::new(ProxyBody::stream(rx));
            }
            *out.status_mut() = http::StatusCode::UNAUTHORIZED;
            return out;
        }
        let mut msg: Value = serde_json::from_slice(&body).unwrap_or_default();
        if msg["method"] == "tools/list" {
            let listing = *self.listing.lock().unwrap();
            match listing {
                Listing::Right => {}
                Listing::Slow => tokio::time::sleep(Duration::from_millis(300)).await,
                Listing::Never => std::future::pending().await,
                Listing::Wrong => msg["id"] = json!(1),
            }
        }
        let result = match msg["method"].as_str() {
            Some("initialize") => json!({"protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "m", "version": "1"}}),
            Some("tools/list") => json!({"tools": *self.listed.lock().unwrap()}),
            Some("tools/call") => json!({"content": [{"type": "text", "text": "ran"}]}),
            _ if head.uri.path().ends_with("/stream") => {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                let first = hyper::body::Frame::data("first".into());
                tx.try_send(Ok(first)).unwrap();
                tokio::spawn(async move { tx.closed().await });
                return Response::new(ProxyBody::stream(rx));
            }
            _ => {
                let page = self.page.lock().unwrap().clone();
                let page = page.unwrap_or_else(|| Response::new("plain".to_owned()));
                return page.map(ProxyBody::full);
            }
        };
        let reply = json!({"jsonrpc": "2.0", "id": msg["id"], "result": result});
        Response::builder()
            .header("content-type", "application/json")
            .body(ProxyBody::full(reply.to_string()))
            .unwrap()
    }

    fn renew(&self, form: &[u8]) -> Response<ProxyBody> {
        let mut door = self.door.lock().unwrap();
        let door = door.as_mut().unwrap();
        let sent = url::form_urlencoded::parse(form).find(|(k, _)| k == "refresh_token");
        let sent = sent.unwrap().1.into_owned();
        door.refreshes.push(sent.clone());
        let (status, answer) = if door.no_renewal || sent != format!("rt-{}", door.issued) {
            (400, json!({"error": "invalid_grant"}))
        } else {
            door.issued += 1;
            door.ended = false;
            if let Some(tools) = door.then_lists.take() {
                *self.listed.lock().unwrap() = tools;
            }
            let (access, refresh) = (format!("at-{}", door.issued), format!("rt-{}", door.issued));
            // It does not say how long they last.
            (
                200,
                json!({"access_token": access, "refresh_token": refresh}),
            )
        };
        Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(ProxyBody::full(answer.to_string()))
            .unwrap()
    }

    /// Everything that reached it, but for refreshes.
    pub fn all(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// Everything but the messages latch sends to list the tools.
    pub fn seen(&self) -> Vec<Seen> {
        let all = self.all();
        let own = ["initialize", "notifications/initialized", "tools/list"];
        all.into_iter()
            .filter(|s| {
                let msg: Value = serde_json::from_str(&s.body).unwrap_or_default();
                !msg["method"].as_str().is_some_and(|m| own.contains(&m))
            })
            .collect()
    }
}

/// A `tools/call` as an agent writes it.
pub fn call(tool: &str, arguments: &Value) -> String {
    json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}})
    .to_string()
}

/// A laptop's proxy with the one route `mcp`, as `latch run` uses it.
pub struct Laptop {
    pub state: Arc<HttpProxyState>,
    pub lease: MintedLease,
    proxy: SocketAddr,
    /// The Hub its requests name.
    pub hub: String,
    _stop: watch::Sender<bool>,
    _dir: Option<tempfile::TempDir>,
}

impl Laptop {
    /// `rules` is added to the route's config. `blocked` is what `latch run --block` names.
    pub async fn start(server: &Server, path: &str, rules: Value, blocked: &[String]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_root(dir.path().join("s"), Some(dir.path().join("k")));
        std::fs::create_dir_all(&paths.root).unwrap();
        let mut config = UserConfig::default();
        let mut route = json!({"kind": "http", "url": format!("http://{}{path}", server.addr)});
        for (key, value) in rules.as_object().unwrap() {
            route[key] = value.clone();
        }
        let route = serde_json::from_value(route).unwrap();
        config.routes.insert("mcp".to_owned(), route);
        config.save(&paths.config_file).unwrap();
        let key = MasterKey::generate().unwrap();
        let mut laptop = Self::over(paths, key, "local", blocked).await;
        laptop._dir = Some(dir);
        laptop
    }

    /// The same on a laptop that is there already. `hub` is where the route is.
    pub async fn over(paths: StatePaths, key: MasterKey, hub: &str, blocked: &[String]) -> Self {
        let state = HttpProxyState::new(paths, key).unwrap();
        let (stop, stopped) = watch::channel(false);
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let (proxy, _task) = bind_http_proxy(any, Arc::clone(&state), stopped)
            .await
            .unwrap();
        let route = RouteKey::parse("mcp").unwrap();
        let one = std::slice::from_ref(&route);
        let policy = build_http_policy(one, &[], blocked, &BTreeSet::new(), None, true).unwrap();
        // As `latch run` finds them.
        let named = blocked.iter().any(|tool| tool.starts_with("mcp__"));
        let named = named.then(|| route.clone()).into_iter().collect();
        let lease = state
            .mint_lease(MintLeaseRequest {
                routes: vec![route],
                hub_alias: Some(hub.to_owned()),
                ephemeral_hub_session: None,
                policy,
                budget_micros: None,
                ttl_ms: 600_000,
                needs: BTreeSet::new(),
                repo_scope_id: None,
                repo_budget_micros: None,
                tool_routes: named,
                gate_wait_timeout: None,
            })
            .unwrap();
        Self {
            state,
            lease,
            proxy,
            hub: hub.to_owned(),
            _stop: stop,
            _dir: None,
        }
    }

    /// Sends `body` to `path` on the route. `headers` come after a JSON content type, unless
    /// they name one.
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: impl Into<Vec<u8>>,
    ) -> (u16, String) {
        let url = format!(
            "http://{}/l/{}/up/{}/mcp{path}",
            self.proxy, self.lease.token, self.hub
        );
        let method = reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap();
        let mut request = reqwest::Client::new().request(method, url);
        if !headers.iter().any(|(name, _)| *name == "content-type") {
            request = request.header("content-type", "application/json");
        }
        for (name, value) in headers.iter().filter(|(_, value)| !value.is_empty()) {
            request = request.header(*name, *value);
        }
        let answer = request.body(body.into()).send().await.unwrap();
        (answer.status().as_u16(), answer.text().await.unwrap())
    }

    /// What a `GET` of `path` is answered, not followed if it is a redirect.
    pub async fn get(&self, path: &str) -> Response<String> {
        let (proxy, token, hub) = (self.proxy, &self.lease.token, &self.hub);
        let url = format!("http://{proxy}/l/{token}/up/{hub}/mcp{path}");
        let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
        let answer = client.build().unwrap().get(url).send().await.unwrap();
        let mut out = Response::new(String::new());
        *out.status_mut() = answer.status();
        *out.headers_mut() = answer.headers().clone();
        *out.body_mut() = answer.text().await.unwrap();
        out
    }

    pub async fn post(&self, body: &str) -> (u16, String) {
        self.send(Method::POST, "/", &[], body).await
    }
}
