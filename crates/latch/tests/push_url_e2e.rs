//! A push that changes a route's URL replaces a file and a row, one after the other. No
//! credential may reach a URL it was not stored for in between, or after a Hub killed there.
#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "support/paired.rs"]
mod paired;

use std::convert::Infallible;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use latch::hub::state::HubState;
use latch::pipe::http_proxy::ProxyBody;
use paired::{Paired, ask, within};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// An upstream that keeps the credential of every request. On `/token` it is an OAuth provider,
/// which answers a refresh once the test lets it.
struct Upstream {
    url: String,
    seen: Arc<Mutex<Vec<String>>>,
    refreshing: Arc<Semaphore>,
    answer: Arc<Semaphore>,
}

impl Upstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let this = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            seen: Arc::default(),
            refreshing: Arc::new(Semaphore::new(0)),
            answer: Arc::new(Semaphore::new(0)),
        };
        let shared = (
            Arc::clone(&this.seen),
            Arc::clone(&this.refreshing),
            Arc::clone(&this.answer),
        );
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let shared = shared.clone();
                let service = service_fn(move |req: Request<Incoming>| {
                    let (seen, refreshing, answer) = shared.clone();
                    async move {
                        let body = if req.uri().path() == "/token" {
                            refreshing.add_permits(1);
                            answer.acquire().await.unwrap().forget();
                            r#"{"access_token":"old-1","refresh_token":"r-1","expires_in":3600}"#
                        } else {
                            let auth = req.headers().get("authorization");
                            let auth = auth.map_or("none", |v| v.to_str().unwrap());
                            seen.lock().unwrap().push(auth.to_owned());
                            "{}"
                        };
                        let answer = Response::builder().header("content-type", "application/json");
                        Ok::<_, Infallible>(answer.body(ProxyBody::full(body)).unwrap())
                    }
                });
                let server = Builder::new(TokioExecutor::new());
                tokio::spawn(async move {
                    let _ = server.serve_connection(TokioIo::new(sock), service).await;
                });
            }
        });
        this
    }

    /// The credentials seen since the last call.
    fn seen(&self) -> Vec<String> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

/// Pushes the route `moved` with this URL and credential.
async fn push(team: &Paired, url: &str, credential: (&str, &str)) -> (StatusCode, String) {
    let transfer = (credential.0 == "oauth2").then(uuid::Uuid::now_v7);
    push_as(team, url, credential, transfer).await
}

async fn push_as(
    team: &Paired,
    url: &str,
    (kind, secret): (&str, &str),
    transfer: Option<uuid::Uuid>,
) -> (StatusCode, String) {
    let body = serde_json::json!({ "routes": [{
        "key": "moved",
        "url": url,
        "allow_unpriced": true,
        "allow_loopback": true,
        "credential_kind": kind,
        "secret_value": secret,
        "transfer_id": transfer,
    }]});
    let body = ProxyBody::full(body.to_string());
    let request = team.signed(&team.lease, "POST", "/v1/custody/push", body);
    ask(&mut team.dial().await, request).await
}

/// Calls the route `moved` on the Hub.
async fn call(team: &Paired) -> (StatusCode, String) {
    let request = team.signed(&team.lease, "GET", "/v1/up/moved/x", ProxyBody::full(""));
    ask(&mut team.dial().await, request).await
}

fn login(provider: &str, access: &str, expires_at_ms: i64) -> String {
    serde_json::json!({
        "access_token": access,
        "refresh_token": "r-0",
        "expires_at_ms": expires_at_ms,
        "token_type": "Bearer",
        "client_id": "client",
        "token_endpoint": format!("{provider}/token"),
        "token_endpoint_auth_method": "none",
        "issuer": provider,
    })
    .to_string()
}

/// Stops the next push after it has replaced `hub.toml` and before it stores the credential, until
/// the sender is dropped: the Hub can't replace its config in memory while someone reads it.
fn stop_a_push_halfway(state: &Arc<HubState>) -> Sender<()> {
    let state = Arc::clone(state);
    let (resume, resumed) = channel::<()>();
    let (reading, is_read) = channel();
    std::thread::spawn(move || {
        let config = state.config.read().unwrap();
        reading.send(()).unwrap();
        let _ = resumed.recv();
        drop(config);
    });
    is_read.recv().unwrap();
    resume
}

fn on_disk(team: &Paired) -> String {
    std::fs::read_to_string(&team.hub.state.config_path).unwrap()
}

/// Waits until `hub.toml` has `url`.
async fn replaced(team: &Paired, url: &str) {
    let replaced = async {
        while !on_disk(team).contains(url) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    within(20, replaced).await;
}

/// The folder of a Hub's `hub.toml` with other permissions, until dropped.
struct Folder(std::path::PathBuf);

impl Folder {
    fn of(team: &Paired, mode: u32) -> Self {
        let folder = Self(team.hub.state.config_path.parent().unwrap().to_owned());
        folder.set(mode);
        folder
    }

    fn set(&self, mode: u32) {
        std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        self.set(0o700);
    }
}

/// Threads for a Hub that a test stops, so that it stops nothing else.
fn own_threads() -> tokio::runtime::Handle {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let handle = runtime.handle().clone();
    std::thread::spawn(move || runtime.block_on(std::future::pending::<()>()));
    handle
}

#[tokio::test]
async fn a_hub_killed_halfway_through_a_push_sends_the_old_key_nowhere_new() {
    let (old, new, third) = tokio::join!(Upstream::start(), Upstream::start(), Upstream::start());
    let team = own_threads().spawn(Paired::start(""));
    let team = Arc::new(team.await.unwrap());
    let pushed = push(&team, &old.url, ("api-key", "old-key")).await;
    assert_eq!(pushed.0, StatusCode::OK, "{pushed:?}");
    assert_eq!(call(&team).await.0, StatusCode::OK);
    assert_eq!(old.seen(), ["Bearer old-key"]);

    let resume = stop_a_push_halfway(&team.hub.state);
    let pushing = {
        let (team, url) = (Arc::clone(&team), new.url.clone());
        tokio::spawn(async move { push(&team, &url, ("api-key", "new-key")).await })
    };
    replaced(&team, &new.url).await;
    let killed = team.killed(|toml| toml).await;
    // As if killed just before `hub.toml` was replaced, and with one an operator edits after.
    let before = team.killed(|toml| toml.replace(&new.url, &old.url)).await;
    let edited = team.killed(|toml| toml.replace(&new.url, &third.url)).await;
    drop(resume);
    let pushed = within(20, pushing).await.unwrap();
    assert_eq!(pushed.0, StatusCode::OK, "{pushed:?}");
    assert_eq!(call(&team).await.0, StatusCode::OK);
    assert_eq!(new.seen(), ["Bearer new-key"]);

    for (hub, url) in [(&killed, &new), (&edited, &third)] {
        let (status, said) = call(hub).await;
        assert_eq!(
            url.seen(),
            Vec::<String>::new(),
            "sent to a URL it is not for"
        );
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{said}");
        assert!(said.contains("push it again"), "{said}");
    }
    let pushed = push(&killed, &new.url, ("api-key", "new-key")).await;
    assert_eq!(pushed.0, StatusCode::OK, "{pushed:?}");
    assert_eq!(call(&killed).await.0, StatusCode::OK);
    assert_eq!(new.seen(), ["Bearer new-key"]);

    // Nothing had changed yet, so the old key still works, and so does a later edit by hand.
    assert_eq!(call(&before).await.0, StatusCode::OK);
    assert_eq!(old.seen(), ["Bearer old-key"]);
    let config = &before.hub.state.config_path;
    let text = std::fs::read_to_string(config).unwrap();
    std::fs::write(config, text.replace(&old.url, &third.url)).unwrap();
    before.hub.state.hot_reload_if_changed().unwrap();
    assert_eq!(call(&before).await.0, StatusCode::OK);
    assert_eq!(third.seen(), ["Bearer old-key"]);
}

/// A push can fail after `hub.toml` has the new URL: its folder can be written but not read, so
/// the change can't be made durable. The Hub loads that file at its next reload.
#[tokio::test]
async fn a_push_that_fails_after_it_replaced_the_config_sends_the_old_key_nowhere_new() {
    let (old, new, third) = tokio::join!(Upstream::start(), Upstream::start(), Upstream::start());
    let team = Paired::start("").await;
    let pushed = push(&team, &old.url, ("api-key", "old-key")).await;
    assert_eq!(pushed.0, StatusCode::OK, "{pushed:?}");

    // One that fails before it changes the file leaves the key as it was, for an edit by hand too.
    let folder = Folder::of(&team, 0o500);
    if std::fs::write(folder.0.join("probe"), "").is_ok() {
        eprintln!("skipped: this user may write anywhere");
        return;
    }
    let pushed = push(&team, &new.url, ("api-key", "new-key")).await;
    assert_eq!(pushed.0, StatusCode::INTERNAL_SERVER_ERROR, "{pushed:?}");
    drop(folder);
    let text = on_disk(&team);
    assert!(text.contains(&old.url), "{text}");
    let config = &team.hub.state.config_path;
    std::fs::write(config, text.replace(&old.url, &third.url)).unwrap();
    team.hub.state.hot_reload_if_changed().unwrap();
    assert_eq!(call(&team).await.0, StatusCode::OK);
    assert_eq!(third.seen(), ["Bearer old-key"]);

    let folder = Folder::of(&team, 0o300);
    let pushed = push(&team, &new.url, ("api-key", "new-key")).await;
    assert_eq!(pushed.0, StatusCode::INTERNAL_SERVER_ERROR, "{pushed:?}");
    assert!(on_disk(&team).contains(&new.url), "it was replaced");
    team.hub.state.hot_reload_if_changed().unwrap();
    let (status, said) = call(&team).await;
    assert_eq!(new.seen(), Vec::<String>::new(), "the old key went there");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{said}");

    // Put back by hand, the URL is the key's own again, and stays so for a later edit.
    let edit = |from: &Upstream, to: &Upstream| {
        std::fs::write(config, on_disk(&team).replace(&from.url, &to.url)).unwrap();
        team.hub.state.hot_reload_if_changed().unwrap();
    };
    edit(&new, &third);
    assert_eq!(call(&team).await.0, StatusCode::OK);
    edit(&third, &old);
    assert_eq!(call(&team).await.0, StatusCode::OK);
    assert_eq!(old.seen(), ["Bearer old-key"]);

    let pushed = push(&team, &new.url, ("api-key", "new-key")).await;
    assert_eq!(pushed.0, StatusCode::INTERNAL_SERVER_ERROR, "{pushed:?}");
    drop(folder);
    let pushed = push(&team, &new.url, ("api-key", "new-key")).await;
    assert_eq!(pushed.0, StatusCode::OK, "{pushed:?}");
    assert_eq!(call(&team).await.0, StatusCode::OK);
    assert_eq!(new.seen(), ["Bearer new-key"]);
}

/// Only a login moves under a transfer ID. A key sent with one that was decided before is stored
/// all the same, so its push is recorded all the same.
#[tokio::test]
async fn a_key_pushed_under_a_decided_transfer_is_recorded_too() {
    let (old, new) = tokio::join!(Upstream::start(), Upstream::start());
    let team = own_threads().spawn(Paired::start(""));
    let team = Arc::new(team.await.unwrap());
    let transfer = Some(uuid::Uuid::now_v7());
    let first = login(&old.url, "a-0", i64::MAX);
    let pushed = push_as(&team, &old.url, ("oauth2", &first), transfer).await;
    assert_eq!(pushed.0, StatusCode::OK, "{pushed:?}");
    let pushed = push(&team, &old.url, ("api-key", "old-key")).await;
    assert_eq!(pushed.0, StatusCode::OK, "{pushed:?}");

    let resume = stop_a_push_halfway(&team.hub.state);
    let pushing = {
        let (team, url) = (Arc::clone(&team), new.url.clone());
        tokio::spawn(async move { push_as(&team, &url, ("api-key", "new-key"), transfer).await })
    };
    replaced(&team, &new.url).await;
    let killed = team.killed(|toml| toml).await;
    drop(resume);
    let pushed = within(20, pushing).await.unwrap();
    assert_eq!(pushed.0, StatusCode::OK, "{pushed:?}");
    let (status, said) = call(&killed).await;
    assert_eq!(new.seen(), Vec::<String>::new(), "the old key went there");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{said}");
    assert_eq!(call(&team).await.0, StatusCode::OK);
    assert_eq!(new.seen(), ["Bearer new-key"]);
}

/// A request that read the route before a push and gets its credential after.
#[tokio::test]
async fn a_request_that_a_push_overtakes_does_not_send_the_new_login_to_the_old_url() {
    let (old, new) = tokio::join!(Upstream::start(), Upstream::start());
    let team = Arc::new(Paired::start("").await);
    let expired = login(&old.url, "old-0", 1);
    let pushed = push(&team, &old.url, ("oauth2", &expired)).await;
    assert_eq!(pushed.0, StatusCode::OK, "{pushed:?}");

    let calling = {
        let team = Arc::clone(&team);
        tokio::spawn(async move { call(&team).await })
    };
    let refreshing = within(20, old.refreshing.acquire()).await.unwrap();
    let fresh = login(&new.url, "new-0", i64::MAX);
    let pushed = push(&team, &new.url, ("oauth2", &fresh)).await;
    assert_eq!(pushed.0, StatusCode::OK, "{pushed:?}");
    old.answer.add_permits(1);
    let (status, said) = within(20, calling).await.unwrap();
    drop(refreshing);
    assert_eq!(
        old.seen(),
        Vec::<String>::new(),
        "the new login went to the old URL"
    );
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{said}");

    assert_eq!(call(&team).await.0, StatusCode::OK);
    assert_eq!(new.seen(), ["Bearer new-0"]);
}

/// A URL an operator left unfinished is not completed by the path of a request.
#[tokio::test]
async fn a_hub_route_with_no_host_in_its_url_sends_its_key_nowhere() {
    let upstream = Upstream::start().await;
    let team = Paired::start("").await;
    let pushed = push(&team, &upstream.url, ("api-key", "key")).await;
    assert_eq!(pushed.0, StatusCode::OK, "{pushed:?}");
    let config = &team.hub.state.config_path;
    let good = on_disk(&team);
    let host = upstream.url.trim_start_matches("http://");
    for bad in ["http://", "http:", "http:///"] {
        std::fs::write(config, good.replace(&upstream.url, bad)).unwrap();
        team.hub.state.hot_reload_if_changed().unwrap();
        let path = format!("/v1/up/moved/{host}/x");
        let request = team.signed(&team.lease, "GET", &path, ProxyBody::full(""));
        let (status, said) = ask(&mut team.dial().await, request).await;
        assert_eq!(upstream.seen(), Vec::<String>::new(), "{bad}: the key went");
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{bad}: {said}");
        assert!(
            said.contains("URL of route 'moved' can't be read"),
            "{said}"
        );
        // The other routes still work.
        let request = team.signed(&team.lease, "GET", "/v1/up/api/x", ProxyBody::full(""));
        let (status, said) = ask(&mut team.dial().await, request).await;
        assert_eq!(status, StatusCode::OK, "{bad}: {said}");
    }
    std::fs::write(config, good).unwrap();
    team.hub.state.hot_reload_if_changed().unwrap();
    assert_eq!(call(&team).await.0, StatusCode::OK);
    assert_eq!(upstream.seen(), ["Bearer key"]);
}

/// The Hub's owner may have put a login or a token in a route's URL.
#[tokio::test(flavor = "multi_thread")]
async fn a_pull_lists_urls_without_their_secrets() {
    let route = |key: &str, url: &str| {
        format!("[[routes]]\nkey = \"{key}\"\nkind = \"http\"\nurl = \"{url}\"\n")
    };
    let more = route("one", "https://me:hush@one.example/v1?key=hush") + &route("bad", "hush");
    let team = Paired::start(&more).await;
    let out = team.on_laptop(&["pull", "team"]).await;
    let said = format!("{out:?}");
    assert!(out.status.success(), "{said}");
    assert!(!said.contains("hush"), "{said}");
    for part in [
        "https://***@one.example/v1?key=***",
        "a URL that can't be read",
    ] {
        assert!(said.contains(part), "no {part} in: {said}");
    }
}
