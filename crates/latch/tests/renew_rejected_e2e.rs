//! A login that its server no longer takes is renewed for requests through the laptop's proxy and
//! the Hub, though nothing said when it would end.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use http::Method;
use latch::custody::oauth::now_unix_ms;
use latch::custody::{ApiKeySecret, OAuthTokenSet};
use latch::store::{Store, UpsertAccount};
use serde_json::{Value, json};

#[path = "support/paired.rs"]
mod paired;
#[path = "support/raw_mcp.rs"]
mod raw_mcp;
#[path = "support/raw_proxies.rs"]
mod raw_proxies;

use raw_mcp::{Door, Server, call, tools};
use raw_proxies::{Proxy, both};

/// Stores `secret` for the route.
fn store(server: &Server, proxy: &Proxy, kind: &str, secret: &impl serde::Serialize) {
    let origin = format!("http://{}", server.addr);
    let (owner_id, key) = match proxy {
        Proxy::Laptop(laptop) => (laptop.state.owner_id, &laptop.state.master_key),
        Proxy::Hub(team) => (team.hub.state.hub_owner_id, &team.hub.state.master_key),
    };
    let mut store = Store::open(&proxy.db()).unwrap();
    let account = store
        .upsert_account(&UpsertAccount {
            owner_id,
            route_key: "mcp",
            kind,
            destination_origin: &origin,
            issuer: Some(&origin),
            token_origin: Some(&origin),
            config_json: "{}",
            now_ms: now_unix_ms(),
        })
        .unwrap()
        .id;
    let sealed = key
        .seal(&account, &serde_json::to_vec(secret).unwrap())
        .unwrap();
    let stored = store.put_or_cas_secret(account, None, &sealed, now_unix_ms());
    stored.unwrap().stored().unwrap();
}

/// Stores the login `at-0`, which has no known end, for the route.
fn log_in(server: &Server, proxy: &Proxy) {
    log_in_with(server, proxy, Some("rt-0"));
}

fn log_in_with(server: &Server, proxy: &Proxy, refresh_token: Option<&str>) {
    let origin = format!("http://{}", server.addr);
    let login = OAuthTokenSet {
        access_token: "at-0".to_owned(),
        refresh_token: refresh_token.map(str::to_owned),
        expires_at_ms: None,
        token_type: "Bearer".to_owned(),
        scope: None,
        client_id: "client".to_owned(),
        client_secret: None,
        token_endpoint: format!("{origin}/token"),
        token_endpoint_auth_method: "none".to_owned(),
        issuer: origin,
        resource: None,
    };
    store(server, proxy, "oauth2", &login);
}

/// Both proxies with a login for the route at `path`, each in front of a server with `door`.
async fn signed_in(path: &str, rules: Value, door: &Door) -> [(Server, Proxy); 2] {
    let mut rules = rules;
    rules["kind"] = "oauth2".into();
    let pairs = both(path, rules).await;
    for (server, proxy) in &pairs {
        log_in(server, proxy);
        *server.door.lock().unwrap() = Some(door.clone());
    }
    pairs
}

/// Whether only a new login helps, by what latch noted when it last failed to renew this one.
fn needs_login(proxy: &Proxy) -> Option<bool> {
    let owner_id = match proxy {
        Proxy::Laptop(laptop) => laptop.state.owner_id,
        Proxy::Hub(team) => team.hub.state.hub_owner_id,
    };
    let store = Store::open(&proxy.db()).unwrap();
    let account = store.get_account(owner_id, "mcp").unwrap().unwrap();
    let failed = store.failed_renewal(account.id).unwrap();
    failed.map(|failed| failed.needs_login)
}

fn refreshes(server: &Server) -> Vec<String> {
    let door = server.door.lock().unwrap();
    door.as_ref().unwrap().refreshes.clone()
}

fn auths(server: &Server) -> Vec<String> {
    server.seen().into_iter().map(|s| s.auth).collect()
}

/// The newest access token is one the login does not have yet.
fn moved_on() -> Door {
    Door {
        ended: true,
        ..Door::default()
    }
}

fn rpc(method: &str) -> String {
    json!({"jsonrpc": "2.0", "id": 3, "method": method, "params": {}}).to_string()
}

/// It is sent again once with the new login, and the whole of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_read_is_sent_again_with_a_renewed_login() {
    let mut reads = vec![
        (Method::GET, String::new()),
        (Method::HEAD, String::new()),
        (Method::OPTIONS, String::new()),
    ];
    let asks = ["initialize", "tools/list", "resources/read", "prompts/get"];
    reads.extend(asks.map(|ask| (Method::POST, rpc(ask))));
    for (server, proxy) in signed_in("/api", json!({}), &Door::default()).await {
        for (n, (method, body)) in reads.iter().enumerate() {
            let before = server.all().len();
            server.door.lock().unwrap().as_mut().unwrap().ended = true;
            let sent = proxy.send(method.clone(), "/items?b=c", &[], body.as_str());
            assert_eq!(sent.await.0, 200, "{method} {body}");
            let seen = &server.all()[before..];
            assert_eq!(seen.len(), 2, "{method} {body}");
            for (seen, login) in seen.iter().zip(n..) {
                assert_eq!(seen.method, method.as_str());
                assert_eq!((&*seen.path, &seen.body), ("/api/items?b=c", body));
                assert_eq!(seen.auth, format!("Bearer at-{login}"));
            }
        }
        assert_eq!(refreshes(&server).len(), reads.len());
    }
}

/// The server may have acted on it before it answered. Its answer is passed on, and the next
/// request finds a login that works.
#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_request_that_may_act_is_not_sent_again() {
    let odd = r#"{"method": "tools/call", "params": {"name": "look"}, "more": 1}"#;
    let batch = format!("[{}]", rpc("tools/list"));
    let twice = r#"{"jsonrpc": "2.0", "method": "tools/list", "Method": "tasks/cancel"}"#;
    let (ask, list) = (rpc("resources/subscribe"), rpc("tools/list"));
    let packed = ("content-encoding", "gzip");
    let delete = ("x-http-method-override", "DELETE");
    for (method, headers, body) in [
        (Method::POST, &[][..], r#"{"a": 1}"#),
        (Method::POST, &[], ""),
        (Method::PUT, &[], "x"),
        (Method::PATCH, &[], "x"),
        (Method::DELETE, &[], ""),
        (Method::POST, &[], odd),
        (Method::POST, &[], &batch),
        (Method::POST, &[], twice),
        (Method::POST, &[], &ask),
        (Method::POST, &[packed], &list),
        (Method::POST, &[delete], &list),
        (Method::GET, &[delete], ""),
        (Method::GET, &[], odd),
        (Method::GET, &[("mcp-method", "tools/call")], ""),
    ] {
        let what = format!("{method} {headers:?} {body}");
        for (server, proxy) in signed_in("/api", json!({}), &moved_on()).await {
            let (status, answer) = proxy.send(method.clone(), "/", headers, body).await;
            assert_eq!((status, &*answer), (401, "who are you?"), "{what}");
            assert_eq!(server.all().len(), 1, "{what}");
            assert_eq!(refreshes(&server), ["rt-0"], "{what}");
            assert_eq!(proxy.send(Method::GET, "/", &[], "").await.0, 200);
            assert_eq!(refreshes(&server), ["rt-0"], "{what}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_request_that_names_a_tool_call_in_its_query_is_not_sent_again() {
    for (server, proxy) in signed_in("/api", json!({}), &moved_on()).await {
        let path = "/?method=tools/call&name=look";
        let (status, answer) = proxy.send(Method::GET, path, &[], "").await;
        assert_eq!((status, &*answer), (401, "who are you?"));
        assert_eq!(auths(&server), ["Bearer at-0"]);
    }
}

/// A server that takes no login is asked twice, and its own answer is passed on.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_is_sent_again_only_once() {
    let door = Door {
        shut: true,
        ..Door::default()
    };
    for (server, proxy) in signed_in("/api", json!({}), &door).await {
        let (status, answer) = proxy.send(Method::GET, "/", &[], "").await;
        assert_eq!((status, &*answer), (401, "who are you?"));
        assert_eq!(auths(&server), ["Bearer at-0", "Bearer at-1"]);
        assert_eq!(refreshes(&server), ["rt-0"]);
    }
}

/// The login can't be renewed, so the server's answer stands.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_whose_login_is_not_renewed_is_not_sent_again() {
    let door = Door {
        no_renewal: true,
        ..moved_on()
    };
    for (server, proxy) in signed_in("/api", json!({}), &door).await {
        let (status, answer) = proxy.send(Method::GET, "/", &[], "").await;
        assert_eq!((status, &*answer), (401, "who are you?"));
        assert_eq!(auths(&server), ["Bearer at-0"]);
    }
}

/// A server may refuse one path to a login that works elsewhere. Without a refresh token it can't
/// be renewed, but it is used all the same, and latch does not say that it needs a new one.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_refused_at_one_path_is_still_used_at_another() {
    let door = Door {
        shut_path: Some("/api/shut"),
        ..Door::default()
    };
    for (server, proxy) in both("/api", json!({"kind": "oauth2"})).await {
        log_in_with(&server, &proxy, None);
        *server.door.lock().unwrap() = Some(door.clone());
        for _ in 0..2 {
            let (status, answer) = proxy.send(Method::GET, "/shut", &[], "").await;
            assert_eq!((status, &*answer), (401, "who are you?"));
            assert_eq!(needs_login(&proxy), Some(false));
            for method in [Method::GET, Method::POST] {
                let (status, answer) = proxy.send(method, "/open", &[], "").await;
                assert_eq!((status, &*answer), (200, "plain"));
            }
        }
        assert_eq!(auths(&server), ["Bearer at-0"; 6]);
        assert!(refreshes(&server).is_empty());
    }
}

/// Also by one that is refused long after another has renewed the login.
#[tokio::test(flavor = "multi_thread")]
async fn requests_rejected_together_share_one_renewal() {
    let door = Door {
        refuses_after: [0, 0, 400, 800].map(Duration::from_millis).into(),
        ..moved_on()
    };
    for (server, proxy) in signed_in("/api", json!({}), &door).await {
        let get = || proxy.send(Method::GET, "/", &[], "");
        let (a, b, c, d) = tokio::join!(get(), get(), get(), get());
        for (status, answer) in [a, b, c, d] {
            assert_eq!((status, &*answer), (200, "plain"));
        }
        assert_eq!(refreshes(&server), ["rt-0"]);
    }
}

/// The list of tools is read with the same login, before the call is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_tool_call_goes_through_once_its_list_renewed_the_login() {
    for (server, proxy) in signed_in("/mcp", json!({}), &moved_on()).await {
        let (status, answer) = proxy.post(&call("look", &json!({}))).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(auths(&server), ["Bearer at-1"]);
        assert_eq!(refreshes(&server), ["rt-0"]);
    }
}

/// The server may have run it all the same. Its caller is told to try again, and can.
#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_tool_call_is_not_sent_again_but_its_caller_is_told_to_try() {
    for (server, proxy) in signed_in("/mcp", json!({}), &Door::default()).await {
        let look = call("look", &json!({}));
        assert_eq!(proxy.post(&look).await.0, 200);
        server.door.lock().unwrap().as_mut().unwrap().ended = true;
        let (status, answer) = proxy.post(&look).await;
        let answer: Value = serde_json::from_str(&answer).unwrap();
        let why = "the server for 'mcp' rejected this call's login. The login is renewed now, so try the call again. If this goes on, 'mcp' needs a new login";
        assert_eq!((status, answer), (401, json!({ "error": why })));
        assert_eq!(proxy.post(&look).await.0, 200);
        let sent = ["Bearer at-0", "Bearer at-0", "Bearer at-1"];
        assert_eq!(auths(&server), sent);
        assert_eq!(refreshes(&server), ["rt-0"]);
    }
}

/// Nothing was renewed, so the server's answer stands.
#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_tool_call_whose_login_is_not_renewed_gets_the_servers_answer() {
    for (server, proxy) in signed_in("/mcp", json!({}), &Door::default()).await {
        let look = call("look", &json!({}));
        assert_eq!(proxy.post(&look).await.0, 200);
        {
            let mut door = server.door.lock().unwrap();
            let door = door.as_mut().unwrap();
            (door.ended, door.no_renewal) = (true, true);
        }
        let (status, answer) = proxy.post(&look).await;
        assert_eq!((status, &*answer), (401, "who are you?"));
        assert_eq!(server.seen().len(), 2);
    }
}

/// A call is judged by the tools listed with the login it is sent with.
#[tokio::test(flavor = "multi_thread")]
async fn the_rules_hold_for_what_the_renewed_login_lists() {
    let mut then = tools();
    then[0]["annotations"] = json!({"destructiveHint": true});
    let door = Door {
        then_lists: Some(then),
        ..moved_on()
    };
    for (server, proxy) in signed_in("/mcp", json!({}), &door).await {
        let (status, answer) = proxy.post(&call("look", &json!({}))).await;
        assert_eq!(status, 403, "{answer}");
        assert!(answer.contains("needs an approval"), "{answer}");
        assert!(server.seen().is_empty());
        assert_eq!(refreshes(&server), ["rt-0"]);
    }
}

/// A key can't be renewed, so the server's answer stands.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_with_a_rejected_key_is_not_sent_again() {
    for (server, proxy) in both("/api", json!({"kind": "api-key"})).await {
        let key = ApiKeySecret {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer ".to_owned(),
            value: "key".to_owned(),
        };
        store(&server, &proxy, "api-key", &key);
        *server.door.lock().unwrap() = Some(moved_on());
        let (status, answer) = proxy.send(Method::GET, "/", &[], "").await;
        assert_eq!((status, &*answer), (401, "who are you?"));
        assert_eq!(auths(&server), ["Bearer key"]);
        assert!(refreshes(&server).is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_while_the_login_is_renewed_ends_the_request() {
    let takes = Duration::from_millis(500);
    let door = Door {
        renewal_takes: takes,
        ..moved_on()
    };
    for (server, proxy) in signed_in("/api", json!({}), &door).await {
        let revoked = async {
            while refreshes(&server).is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            match &proxy {
                Proxy::Laptop(laptop) => {
                    let lease = laptop.lease.lease_id;
                    assert!(laptop.state.revoke_lease(lease).await.unwrap());
                }
                Proxy::Hub(team) => {
                    let state = &team.hub.state;
                    state.broadcast_revocations(&[team.lease.id], now_unix_ms());
                }
            }
        };
        let get = proxy.send(Method::GET, "/", &[], "");
        let ((status, answer), ()) = tokio::join!(get, revoked);
        assert_eq!(status, 403, "{answer}");
        assert!(answer.contains("lease revoked"), "{answer}");
        // Nor is it sent once the login is there.
        tokio::time::sleep(takes * 2).await;
        assert_eq!(auths(&server), ["Bearer at-0"]);
    }
}

/// The login is renewed though the refusal of the tool list can't be read.
#[tokio::test(flavor = "multi_thread")]
async fn a_tool_list_refused_with_a_broken_answer_renews_the_login() {
    let door = Door {
        breaks_off: true,
        ..moved_on()
    };
    for (server, proxy) in signed_in("/mcp", json!({}), &door).await {
        let (status, answer) = proxy.post(&call("look", &json!({}))).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(refreshes(&server), ["rt-0"]);
    }
}
