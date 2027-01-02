//! Pure ingress parsers, streaming body adapter, auth header loader, and audit helpers.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, ORIGIN, REFERER, SET_COOKIE,
    WWW_AUTHENTICATE,
};
use http::{HeaderName, HeaderValue, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Body, Frame};
use latch_kernel::Verdict;
use serde_json::Value;
use tokio::sync::{mpsc, watch};

use crate::config::{RouteConfig, UserConfig};
use crate::custody::ApiKeySecret;
use crate::custody::oauth::now_unix_ms;
use crate::oidc::HeldErrorBody;
use crate::pipe::http_proxy::HttpProxyState;
use crate::pipe::mcp::protocol::parse_sse_events;
use crate::pipe::renewing::Credential;
use crate::pipe::revoking;
use crate::presets::{ProviderPreset, TokenUsage, extract_usage};
use crate::store::{NewEvent, Store};
use crate::upstream::OwnQuery;

/// Streaming response body that aborts immediately when the sender drops on revocation.
pub struct ProxyBody {
    inner: ProxyBodyInner,
    /// Dropped with the body: what lasts for as long as the response is being sent.
    held: Vec<std::sync::Arc<dyn std::any::Any + Send + Sync>>,
}

/// Asked before each queued frame is handed to the connection: `true` once
/// the lease is revoked.
pub type RevokeCheck = Box<dyn FnMut() -> bool + Send>;

enum ProxyBodyInner {
    Full(Full<Bytes>),
    Stream(mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>),
    /// A stream that stops at the revoke, frames already queued included.
    Guarded {
        rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
        revoked: RevokeCheck,
        cut: bool,
        /// Tells the future writing this response that it is still open.
        _open: std::sync::Arc<()>,
    },
}

impl ProxyBody {
    pub fn full(msg: impl Into<Bytes>) -> Self {
        Self {
            held: Vec::new(),
            inner: ProxyBodyInner::Full(Full::new(msg.into())),
        }
    }

    /// Keeps `what` until the body is dropped.
    pub(crate) fn holding(mut self, what: std::sync::Arc<dyn std::any::Any + Send + Sync>) -> Self {
        self.held.push(what);
        self
    }

    pub(super) fn text(msg: impl Into<Bytes>) -> Self {
        Self::full(msg)
    }

    pub fn stream(rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>) -> Self {
        Self {
            held: Vec::new(),
            inner: ProxyBodyInner::Stream(rx),
        }
    }

    /// A stream cut at the revoke: once `revoked` returns `true` no further
    /// frame is written, not even one queued before the revoke (P1
    /// `noBytesAfterRevoke`). The body then ends with an error, so the
    /// connection closes without the response's end.
    ///
    /// `wait` resolves at the same revoke. It ends the response of a client
    /// that never lets hyper ask for the next frame (`stalled`, #104).
    pub fn stream_until_revoked(
        rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
        revoked: RevokeCheck,
        wait: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        Self {
            held: Vec::new(),
            inner: ProxyBodyInner::Guarded {
                rx,
                revoked,
                cut: false,
                _open: super::stalled::register(wait),
            },
        }
    }

    /// [`Self::stream_until_revoked`] for a laptop lease's revoke signal, and
    /// for its expiry at `expires` (Unix ms).
    pub(crate) fn stream_until_signalled(
        rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
        revoke: watch::Receiver<bool>,
        expires: u64,
    ) -> Self {
        let mut signal = revoke.clone();
        let wait = async move {
            wait_ended(wait_revoked(&mut signal), expires).await;
        };
        let ended = move || *revoke.borrow() || expired(expires);
        Self::stream_until_revoked(rx, Box::new(ended), wait)
    }
}

fn cut_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        "lease revoked or expired mid-stream",
    )
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut self.get_mut().inner {
            ProxyBodyInner::Full(f) => Pin::new(f).poll_frame(cx).map_err(|never| match never {}),
            ProxyBodyInner::Stream(rx) => rx.poll_recv(cx),
            ProxyBodyInner::Guarded {
                rx, revoked, cut, ..
            } => {
                if *cut {
                    return Poll::Ready(None);
                }
                // Asked after the frame is taken, so a revoke that lands
                // while this waited still stops it.
                let next = rx.poll_recv(cx);
                if revoked() {
                    *cut = true;
                    rx.close();
                    return Poll::Ready(Some(Err(cut_error())));
                }
                next
            }
        }
    }
}

/// The credential stored for the route. `rejected` is a login that its server no longer takes.
pub(super) async fn load_route_auth_header(
    state: &HttpProxyState,
    route: &str,
    route_cfg: &RouteConfig,
    rejected: Option<&[u8]>,
) -> Result<Option<Credential>, String> {
    if route_cfg.parsed_kind() == Some(crate::config::RouteKind::Http) {
        return Ok(None);
    }
    let read = stored_auth_header(state, route, route_cfg, rejected);
    while_unchanged(state, route, route_cfg, read).await
}

/// The same in place of `login`, which its server no longer takes.
pub(super) async fn renewed_auth_header(
    state: &HttpProxyState,
    route: &str,
    route_cfg: &RouteConfig,
    login: Vec<u8>,
) -> Result<Option<Credential>, String> {
    load_route_auth_header(state, route, route_cfg, Some(&login)).await
}

/// What `read` gives, if the route has the URL of `route_cfg` both before and after it.
async fn while_unchanged<T>(
    state: &HttpProxyState,
    route: &str,
    route_cfg: &RouteConfig,
    read: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    let unchanged = || {
        let now = UserConfig::load(&state.paths.config_file).map_err(|e| e.to_string())?;
        let now = now.routes.get(route);
        if now.is_none_or(|now| now.url != route_cfg.url) {
            return Err(format!(
                "route '{route}' changed during the request; send it again"
            ));
        }
        Ok(())
    };
    unchanged()?;
    let header = read.await?;
    // A new URL is saved before its credential is stored. So where the URL is still the one this
    // request goes to, the credential read above is for it.
    unchanged()?;
    Ok(header)
}

async fn stored_auth_header(
    state: &HttpProxyState,
    route: &str,
    route_cfg: &RouteConfig,
    rejected: Option<&[u8]>,
) -> Result<Option<Credential>, String> {
    let store = Store::open(&state.paths.db_file).map_err(|e| e.to_string())?;
    let acct = store
        .get_account(state.owner_id, route)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("account '{route}' not configured"))?;

    if route_cfg.parsed_kind() == Some(crate::config::RouteKind::Oauth2) {
        let (token, login) = state
            .refresh
            .bearer_and_source(
                &state.paths.db_file,
                &state.master_key,
                acct.id,
                (route, route_cfg.allows_loopback()),
                rejected,
            )
            .await
            .map_err(|e| e.to_string())?;
        let token_str = zeroize::Zeroizing::new(
            String::from_utf8(token.as_slice().to_vec())
                .map_err(|_| "invalid utf-8 oauth2 access token".to_owned())?,
        );
        let hdr_val = HeaderValue::from_str(&format!("Bearer {}", token_str.as_str()))
            .map_err(|_| "invalid oauth2 access token header".to_owned())?;
        return Ok(Some(Credential {
            header: (http::header::AUTHORIZATION, hdr_val),
            login: Some(login),
        }));
    }

    let sealed = store
        .get_secret(acct.id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no secret stored for '{route}'"))?;
    let plain = state
        .master_key
        .unseal(&acct.id, &sealed.ciphertext)
        .map_err(|e| e.to_string())?;

    let api_key: ApiKeySecret = serde_json::from_slice(plain.as_slice())
        .map_err(|e| format!("stored secret decode failed: {e}"))?;
    let hdr_name = HeaderName::from_bytes(api_key.header_name.as_bytes())
        .map_err(|_| "invalid auth header name".to_owned())?;
    let hdr_val = HeaderValue::from_str(&format!("{}{}", api_key.header_prefix, api_key.value))
        .map_err(|_| "invalid auth header value".to_owned())?;
    Ok(Some((hdr_name, hdr_val).into()))
}

pub(crate) fn extract_sse_usage_incremental(
    buf: &mut String,
    preset: Option<&ProviderPreset>,
    usage: &mut TokenUsage,
) {
    if let Some(last_sep) = buf.rfind("\n\n") {
        let complete = buf[..last_sep + 2].to_owned();
        buf.drain(..last_sep + 2);
        for ev in parse_sse_events(&complete) {
            let trimmed = ev.data.trim();
            if trimmed.is_empty() || trimmed == "[DONE]" {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                usage.merge_max(extract_usage(preset, &val));
            }
        }
    }
}

pub(super) fn is_allowed_loopback_host(host: &str) -> bool {
    let bare = match host.rsplit_once(':') {
        Some((h, port)) if !h.contains(':') && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => host,
    };
    bare.eq_ignore_ascii_case("127.0.0.1") || bare.eq_ignore_ascii_case("localhost")
}

pub(super) fn parse_capability_route(
    raw_path: &str,
    bearer: Option<&str>,
) -> Option<(String, String, String, String)> {
    let (token, after_up) = if let Some(rest) = raw_path.strip_prefix("/l/") {
        let (tok, tail) = rest.split_once("/up/")?;
        if tok.is_empty() {
            return None;
        }
        (tok.to_owned(), tail)
    } else {
        let tail = raw_path.strip_prefix("/up/")?;
        let tok = bearer?.to_owned();
        if tok.is_empty() {
            return None;
        }
        (tok, tail)
    };

    let (hub, after_hub) = after_up.split_once('/')?;
    if hub.is_empty() {
        return None;
    }
    let (route, upstream_path) = match after_hub.split_once('/') {
        Some((r, p)) => (r.to_owned(), format!("/{p}")),
        None => (after_hub.to_owned(), "/".to_owned()),
    };
    if route.is_empty() {
        return None;
    }
    Some((token, hub.to_owned(), route, upstream_path))
}

/// A header map as the name and value pairs the kernel reads.
pub(crate) fn header_pairs(map: &http::HeaderMap) -> impl Iterator<Item = (&str, &[u8])> {
    map.iter().map(|(k, v)| (k.as_str(), v.as_bytes()))
}

/// Names the user a Hub request acts for. The Hub reads and checks it, and
/// never forwards it upstream.
pub(crate) const OBO_USER_HEADER: &str = "x-latch-obo-user";

/// The user a request asks its Hub to act for, read as the Hub reads it. A
/// request that stays on this laptop acts for no one else.
pub(super) fn acting_for(caller: &http::HeaderMap, to_hub: bool) -> Option<&str> {
    let user = caller.get(OBO_USER_HEADER).filter(|_| to_hub)?;
    user.to_str().ok().map(str::trim).filter(|u| !u.is_empty())
}

/// The headers a laptop sends its Hub: those authorization bound, repeats
/// kept, and the user it bound the request to act for. `None` if one is not a valid
/// HTTP header.
pub(crate) fn hub_headers(
    bound: &latch_kernel::AllowedHeaders,
    acting_for: Option<&str>,
) -> Option<http::HeaderMap> {
    let mut out = http::HeaderMap::new();
    for (name, value) in bound.iter() {
        let name = http::HeaderName::from_bytes(name.as_bytes()).ok()?;
        out.append(name, http::HeaderValue::from_bytes(value).ok()?);
    }
    if let Some(user) = acting_for {
        out.insert(OBO_USER_HEADER, http::HeaderValue::from_str(user).ok()?);
    }
    Some(out)
}

/// The reply to a caller up to its body: what the server sent, but for what is not the caller's to
/// see. `held` takes the place of the server's body.
pub(crate) fn reply_head(
    upstream: &reqwest::Response,
    held: Option<&HeldErrorBody>,
    metered: bool,
    signed: bool,
    own: &OwnQuery,
) -> http::response::Builder {
    const WITHHELD: [HeaderName; 6] = [
        SET_COOKIE,
        WWW_AUTHENTICATE,
        AUTHORIZATION,
        COOKIE,
        ORIGIN,
        REFERER,
    ];
    let mut reply = Response::builder().status(upstream.status());
    for (name, value) in upstream.headers() {
        // A fixed length lets a client observe EOF and retry before settlement.
        // Let the downstream transport signal EOF when the sender drops instead.
        if (metered && *name == CONTENT_LENGTH)
            || held.is_some_and(|h| h.drops(name))
            || WITHHELD.contains(name)
            || (signed && !crate::oidc::keep_s3_response_header(name))
        {
            continue;
        }
        if let Some(value) = own.strip(value) {
            reply = reply.header(name, value);
        }
    }
    match held.and_then(HeldErrorBody::content_type) {
        Some(of) => reply.header(CONTENT_TYPE, of),
        None => reply,
    }
}

pub(crate) async fn wait_revoked(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Whether a lease that lasts until `expires` (Unix ms) is over.
pub(crate) fn expired(expires: u64) -> bool {
    expires <= u64::try_from(now_unix_ms()).unwrap_or(u64::MAX)
}

/// Resolves once a lease is over, with why: `revoked` finished, or the time
/// is `expires`. Timers stop while a laptop sleeps, so this reads the clock
/// again at least once a second.
pub(crate) async fn wait_ended<R: Future>(revoked: R, expires: u64) -> &'static str {
    let expiry = async {
        while !expired(expires) {
            let now = u64::try_from(now_unix_ms()).unwrap_or(u64::MAX);
            let left = expires.saturating_sub(now).min(1_000);
            tokio::time::sleep(Duration::from_millis(left)).await;
        }
    };
    tokio::select! {
        biased;
        _ = revoked => "lease revoked",
        () = expiry => "lease expired",
    }
}

/// `next`'s output, or why the lease ended first. An end ready at the same
/// moment as `next` wins, so nothing is taken after it (#73).
pub(crate) async fn unless_ended<F: Future>(
    rx: &mut watch::Receiver<bool>,
    expires: u64,
    next: F,
) -> Result<F::Output, &'static str> {
    tokio::select! {
        biased;
        why = wait_ended(wait_revoked(rx), expires) => Err(why),
        out = next => Ok(out),
    }
}

/// Sends a stream's last frame unless `revoked` finishes first, so a client
/// that stopped reading never holds the worker after a revoke. False when
/// the revoke won.
pub(crate) async fn send_last<R: std::future::Future>(
    revoked: R,
    tx: &tokio::sync::mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>,
    frame: Option<Result<Frame<Bytes>, std::io::Error>>,
) -> bool {
    let Some(frame) = frame else { return true };
    tokio::select! {
        biased;
        _ = revoked => false,
        _ = tx.send(frame) => true,
    }
}

/// Records it from now on. What this returns ends once it is recorded, if anything waits for that.
#[allow(clippy::too_many_arguments)]
pub(super) fn record_http_audit(
    state: &HttpProxyState,
    lease_id: [u8; 16],
    route: &str,
    model: Option<&str>,
    verdict: Verdict,
    status: i64,
    start: Instant,
    usage: TokenUsage,
    cost_micros: u64,
) -> impl Future<Output = ()> + Send + use<> {
    let latency_us = i64::try_from(start.elapsed().as_micros()).unwrap_or(i64::MAX);
    let (db, principal_id) = (state.paths.db_file.clone(), state.owner_id);
    let (route, model) = (route.to_owned(), model.map(str::to_owned));
    let pricing = state.presets.pricing.version.clone();
    revoking::store(move || {
        let Ok(store) = Store::open(&db) else { return };
        let _ = store.record_event(&NewEvent {
            lease_id,
            principal_id,
            on_behalf_of_id: None,
            route: &route,
            model: model.as_deref(),
            decision: verdict as i64,
            status,
            latency_us,
            input_tokens: i64::try_from(usage.input_tokens).unwrap_or(i64::MAX),
            output_tokens: i64::try_from(usage.output_tokens).unwrap_or(i64::MAX),
            cache_read_tokens: i64::try_from(usage.cache_read_tokens).unwrap_or(i64::MAX),
            cache_write_tokens: i64::try_from(usage.cache_write_tokens).unwrap_or(i64::MAX),
            cost_micros: i64::try_from(cost_micros).unwrap_or(i64::MAX),
            pricing_ver: Some(&pricing),
        });
    })
}

pub(super) fn error_response(status: StatusCode, msg: &str) -> Response<ProxyBody> {
    let body = serde_json::json!({ "error": msg }).to_string();
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(ProxyBody::text(body))
        .unwrap_or_else(|_| Response::new(ProxyBody::text("error")))
}

pub(super) fn current_eval_context(
    lease: &latch_kernel::VerifiedLease,
) -> latch_kernel::EvalContext {
    let mut satisfied_needs = std::collections::BTreeSet::new();
    for need in lease.needs() {
        if std::env::var_os(need).is_some() {
            satisfied_needs.insert(need.clone());
        }
    }
    latch_kernel::EvalContext { satisfied_needs }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::future::poll_fn;

    use super::*;
    use crate::add::{AddApiKeySpec, add_api_key_route};
    use crate::config::StatePaths;
    use crate::custody::crypto::MasterKey;

    async fn next(body: &mut ProxyBody) -> Option<Result<Frame<Bytes>, std::io::Error>> {
        poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await
    }

    #[tokio::test]
    async fn a_revoke_ready_with_a_chunk_wins_every_time() {
        let (tx, mut rx) = watch::channel(false);
        tx.send(true).unwrap();
        // An unbiased choice would take the chunk about half the time.
        for _ in 0..200 {
            let next = unless_ended(&mut rx, u64::MAX, std::future::ready("chunk")).await;
            assert_eq!(next, Err("lease revoked"));
        }
    }

    #[tokio::test]
    async fn frames_queued_before_the_revoke_are_never_yielded() {
        let (frames, queue) = mpsc::channel(16);
        for i in 0..3 {
            frames
                .send(Ok(Frame::data(Bytes::from(format!("c{i}")))))
                .await
                .unwrap();
        }
        let (revoke, seen) = watch::channel(false);
        let mut body = ProxyBody::stream_until_signalled(queue, seen, u64::MAX);

        let first = next(&mut body).await.unwrap().unwrap();
        assert_eq!(first.into_data().unwrap(), Bytes::from("c0"));
        // The client stopped reading with two frames queued; then the revoke.
        revoke.send(true).unwrap();
        let cut = next(&mut body).await.unwrap().unwrap_err();
        assert_eq!(cut.kind(), std::io::ErrorKind::ConnectionAborted);
        assert!(next(&mut body).await.is_none());
        // The sender sees the body gone.
        assert!(
            frames
                .send(Ok(Frame::data(Bytes::from("c3"))))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn an_unrevoked_guarded_stream_ends_cleanly() {
        let (frames, queue) = mpsc::channel(4);
        frames
            .send(Ok(Frame::data(Bytes::from("c0"))))
            .await
            .unwrap();
        drop(frames);
        let mut body =
            ProxyBody::stream_until_revoked(queue, Box::new(|| false), std::future::pending());
        assert_eq!(
            next(&mut body).await.unwrap().unwrap().into_data().unwrap(),
            "c0"
        );
        assert!(next(&mut body).await.is_none());
    }

    #[tokio::test]
    async fn a_revoke_frees_a_worker_whose_last_frame_has_no_room() {
        // The client stopped reading with the queue full; then the upstream
        // read fails and the lease is revoked.
        let (frames, _queue) = mpsc::channel(1);
        frames
            .send(Ok(Frame::data(Bytes::from("c0"))))
            .await
            .unwrap();
        let (revoke, mut seen) = watch::channel(false);
        let error = Some(Err(std::io::Error::other("upstream read failed")));
        let send = send_last(wait_revoked(&mut seen), &frames, error);
        let cut = async {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            revoke.send(true).unwrap();
        };
        let (sent, ()) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::join!(send, cut)
        })
        .await
        .expect("the worker must not wait on a client that stopped reading");
        assert!(!sent);
    }

    #[tokio::test]
    async fn the_last_frame_goes_out_while_unrevoked() {
        let (frames, mut queue) = mpsc::channel(1);
        let (_revoke, mut seen) = watch::channel(false);
        let last = Some(Ok(Frame::data(Bytes::from("tail"))));
        assert!(send_last(wait_revoked(&mut seen), &frames, last).await);
        let tail = queue.recv().await.unwrap().unwrap();
        assert_eq!(tail.into_data().unwrap(), "tail");
        // Nothing to send never waits on the revoke.
        assert!(send_last(std::future::pending::<()>(), &frames, None).await);
    }

    #[test]
    fn a_hub_gets_the_bound_headers_and_nothing_else() {
        let mut caller = http::HeaderMap::new();
        for (name, value) in [
            ("accept", "a/b"),
            ("accept", "c/d"),
            ("x-api-key", "k"),
            ("proxy-authorization", "p"),
            ("x-latch-protocol", "99"),
            (OBO_USER_HEADER, "alice"),
        ] {
            caller.append(name, value.parse().unwrap());
        }
        let bound = latch_kernel::AllowedHeaders::from_caller(header_pairs(&caller)).unwrap();
        let sent = hub_headers(&bound, acting_for(&caller, true)).unwrap();
        let sent: Vec<_> = header_pairs(&sent).collect();
        assert_eq!(
            sent,
            [
                ("accept", b"a/b".as_slice()),
                ("accept", b"c/d"),
                (OBO_USER_HEADER, b"alice"),
            ]
        );
        assert_eq!(acting_for(&caller, false), None);
    }

    /// The key read last may be the one stored for a URL saved since the request began.
    #[tokio::test]
    async fn a_key_is_only_used_for_the_url_it_was_stored_for() {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_root(dir.path().join("s"), Some(dir.path().join("k")));
        let key = MasterKey::generate().unwrap();
        let state = HttpProxyState::new(paths.clone(), key.clone()).unwrap();
        let add = |url: &str| {
            let spec = AddApiKeySpec {
                route_key: "web".to_owned(),
                url: Some(url.to_owned()),
                preset: None,
                header_name: None,
                header_prefix: None,
            };
            let secret = zeroize::Zeroizing::new("sk".to_owned());
            add_api_key_route(&paths, &key, &spec, secret).unwrap();
            UserConfig::load(&paths.config_file).unwrap().routes["web"].clone()
        };
        let old = add("https://old.example");
        let header = load_route_auth_header(&state, "web", &old, None).await;
        assert!(header.unwrap().is_some());
        let new = add("https://new.example");
        let refused = load_route_auth_header(&state, "web", &old, None)
            .await
            .unwrap_err();
        assert!(refused.contains("changed during the request"), "{refused}");
        let header = load_route_auth_header(&state, "web", &new, None).await;
        assert!(header.unwrap().is_some());
        // The URL changes after the first look at it, and before the key is read.
        let read = async {
            add("https://newer.example");
            stored_auth_header(&state, "web", &new, None).await
        };
        let refused = while_unchanged(&state, "web", &new, read)
            .await
            .unwrap_err();
        assert!(refused.contains("changed during the request"), "{refused}");
    }
}
