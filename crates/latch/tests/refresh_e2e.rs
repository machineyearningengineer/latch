//! Renewing a login: what a refresh names, and what latch says when it fails.
//!
//! `against_a_real_provider` does it once with a real provider, in a folder of its own:
//!
//! ```text
//! LATCH_NO_OPEN=0 cargo test --workspace --test refresh_e2e -- --ignored --nocapture against_a_real_provider
//! ```
//!
//! It opens the browser for one sign-in, at AWS unless `LATCH_LIVE_URL` names another MCP server,
//! and prints no token.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Output};
use std::sync::atomic::Ordering;
use std::time::Duration;

use latch::custody::crypto::load_or_create_master_key;
use latch::custody::oauth::{now_unix_ms, run_interactive_login};
use latch::custody::{
    CustodyError, InteractiveBrowserPrompt, NotRenewed, OAuthStaticConfig, OAuthTokenSet,
};
use latch::store::Store;

#[path = "support/oauth_provider.rs"]
mod oauth_provider;
use oauth_provider::*;

/// Stores the login again with `change`.
fn store(m: &Machine, change: impl FnOnce(&mut OAuthTokenSet)) {
    let mut tokens = m.tokens().unwrap();
    change(&mut tokens);
    let json = serde_json::to_vec(&tokens).unwrap();
    let sealed = m.key.seal(&m.account.id, &json).unwrap();
    let mut store = Store::open(&m.paths.db_file).unwrap();
    let old = store.get_secret(m.account.id).unwrap();
    store
        .put_or_cas_secret(m.account.id, old.as_ref(), &sealed, now_unix_ms())
        .unwrap()
        .stored()
        .unwrap();
}

fn latch(m: &Machine, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(args)
        .env("LATCH_HOME", &m.paths.root)
        .env("LATCH_MASTER_KEY_FILE", m.dir.join("k"))
        .env("HOME", &m.dir)
        .env_remove("RUST_LOG")
        .output()
        .unwrap()
}

/// As builds up to 0.4.0 stored it: without the name it was for.
fn forget_resource(m: &Machine) {
    store(m, |tokens| tokens.resource = None);
    let json = serde_json::to_value(m.tokens().unwrap()).unwrap();
    assert_eq!(json.get("resource"), None);
}

/// What `latch doctor` says about the route.
fn doctor(m: &Machine) -> String {
    let text = String::from_utf8_lossy(&latch(m, &["doctor"]).stdout).into_owned();
    let line = text.lines().find(|l| l.contains("google: "));
    line.unwrap_or_default().trim().to_owned()
}

fn machine(p: &Provider, route: &str) -> Machine {
    let mut m = Machine::new(&format!("{}{route}", p.url), static_client());
    m.key = load_or_create_master_key(&m.paths.root, Some(&m.dir.join("k"))).unwrap();
    m
}

#[tokio::test]
async fn every_refresh_names_what_the_login_named() {
    for (named, want) in [(Some("/mcp"), "/mcp"), (None, "/mcp?oauth=initialize")] {
        let p = provider(Rules {
            resource: named,
            wants_resource: true,
            ..Rules::default()
        })
        .await;
        let m = machine(&p, "/mcp?oauth=initialize");
        m.login(&p, None, None).await.unwrap();
        assert_eq!(m.refresh().await.unwrap(), b"at-2");
        assert_eq!(m.refresh().await.unwrap(), b"at-3");
        let want = format!("{}{want}", p.url);
        let seen = p.seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen.iter().all(|(form, _)| form["resource"] == want));
    }
}

#[tokio::test]
async fn a_login_stored_by_an_older_build_is_renewed_as_before() {
    let p = provider(Rules::default()).await;
    let m = machine(&p, "/mcp");
    m.login(&p, None, None).await.unwrap();
    forget_resource(&m);
    assert_eq!(m.refresh().await.unwrap(), b"at-2");
    assert_eq!(m.refresh().await.unwrap(), b"at-3");
    assert_eq!(m.tokens().unwrap().resource, None);
    let seen = p.seen.lock().unwrap();
    assert!(
        seen[1..]
            .iter()
            .all(|(form, _)| !form.contains_key("resource"))
    );
}

#[tokio::test]
async fn a_failed_refresh_says_why_and_doctor_names_the_route() {
    // (status, answer, whether only a login helps, what is said of it)
    for (status, body, login, said) in [
        (
            400,
            r#"{"error":"invalid_grant"}"#,
            true,
            "HTTP 400, invalid_grant",
        ),
        (
            400,
            r#"{"error":"TOKEN_EXPIRED"}"#,
            true,
            "HTTP 400, token_expired",
        ),
        (
            403,
            r#"{"error":"USER_CREDENTIALS_CHANGED"}"#,
            true,
            "HTTP 403, user_credentials_changed",
        ),
        // Codes latch doesn't know, and none: as before.
        (
            400,
            r#"{"error":"odd"}"#,
            true,
            "HTTP 400, an error code latch doesn't know",
        ),
        (401, "", true, "HTTP 401, no error code"),
        // The request is at fault, or the provider.
        (
            400,
            r#"{"error":"invalid_request"}"#,
            false,
            "HTTP 400, invalid_request",
        ),
        (
            400,
            r#"{"error":"INVALID_REQUEST"}"#,
            false,
            "HTTP 400, invalid_request",
        ),
        (
            400,
            r#"{"error":"invalid_target"}"#,
            false,
            "HTTP 400, invalid_target",
        ),
        (
            429,
            r#"{"error":"rate_exceeded"}"#,
            false,
            "HTTP 429, rate_exceeded",
        ),
        (503, "<html>", false, "HTTP 503, no error code"),
        (
            200,
            r#"{"error":"server_error"}"#,
            false,
            "HTTP 200, server_error",
        ),
        (
            200,
            r#"{"access_token":["at-9"]}"#,
            false,
            "answer can't be read",
        ),
    ] {
        let p = provider(Rules::default()).await;
        let m = machine(&p, "/mcp");
        m.login(&p, None, None).await.unwrap();
        assert_eq!(doctor(&m), "");

        p.rules.lock().unwrap().on_refresh = Some((status, body));
        let told = failed(&m, login).await;
        assert!(told.iter().all(|text| text.contains(said)), "{told:?}");
        assert!(!told.concat().contains("at-9"), "{told:?}");

        // Once it is renewed, by any build, or signed in again, there is nothing to say.
        p.rules.lock().unwrap().on_refresh = None;
        m.refresh().await.unwrap();
        assert_eq!(doctor(&m), "");
    }

    let hangs_up = Rules {
        hangs_up: true,
        ..Rules::default()
    };
    let cuts_off = |status| Rules {
        cuts_off: true,
        on_refresh: Some((status, r#"{"error":"invalid_request"}"#)),
        ..Rules::default()
    };
    for (rules, endpoint, login, said) in [
        (hangs_up, None, false, "did not answer"),
        (cuts_off(200), None, false, "did not answer"),
        (cuts_off(401), None, true, "HTTP 401, no error code"),
        (Rules::default(), Some(NO_HOST), false, "can't be reached"),
        (Rules::default(), Some(PRIVATE), false, "blocked"),
    ] {
        let p = provider(rules).await;
        let m = machine(&p, "/mcp");
        m.login(&p, None, None).await.unwrap();
        renew_at(&m, endpoint);
        let told = failed(&m, login).await;
        assert!(told.iter().all(|text| text.contains(said)), "{told:?}");
    }
}

/// Token endpoints whose name can't be looked up, and that latch sends nothing to.
const NO_HOST: &str = "http://provider.invalid/token";
const PRIVATE: &str = "http://10.0.0.1/token";

fn renew_at(m: &Machine, endpoint: Option<&str>) {
    if let Some(endpoint) = endpoint {
        store(m, |tokens| endpoint.clone_into(&mut tokens.token_endpoint));
    }
}

/// What the caller and `latch doctor` are told of a refresh that fails.
async fn failed(m: &Machine, login: bool) -> [String; 2] {
    let err = m.refresh().await.unwrap_err();
    let needs_login = matches!(err, CustodyError::AuthRequired { .. });
    assert_eq!(needs_login, login, "{err}");
    let told = [err.to_string(), doctor(m)];
    for text in &told {
        assert!(text.contains("latch login google"), "{text}");
        let may_be_good = text.to_lowercase().contains("if this goes on");
        assert_eq!(may_be_good, !login, "{text}");
    }
    told
}

/// A provider may repeat what it was sent, in whatever spelling and field. Of its words only an
/// error code that latch knows is told, so the tokens, the client's secret and a key in the
/// route's URL are not.
#[tokio::test]
async fn nothing_a_provider_repeats_of_a_refresh_is_told() {
    let mut echoes = Vec::new();
    for echo in [
        "1//0gSECRET+x=",
        "1%2f%2f0gSECRET%2Bx%3D",
        r"1\/\/0gSECRET+x=",
        "1//0gSECRET x=",
        "0gSECRET",
        "plainSECRETtoken",
        "plainSECRET",
        "x-plainSECRETtoken",
        "hushSECRET",
        "http://h/mcp?key=qSECRET",
        "qSECRET",
        "unknown_key_qSECRET",
        "token_plainSECRET",
        "client_hushSECRE",
        "PLAINSECRETTOKEN",
        // Its access token in hex and in base64.
        "706c61696e534543524554746f6b656e",
        "cGxhaW5TRUNSRVR0b2tlbg",
    ] {
        echoes.push((echo, format!(r#"{{"error":"{echo}"}}"#)));
        echoes.push((
            echo,
            format!(r#"{{"error":"invalid_target","error_description":"no {echo}"}}"#),
        ));
    }
    for (echo, body) in echoes {
        let p = provider(Rules::default()).await;
        let m = machine(&p, "/mcp?key=qSECRET");
        m.login(&p, None, None).await.unwrap();
        store(&m, |tokens| {
            tokens.refresh_token = Some("1//0gSECRET+x=".to_owned());
            tokens.access_token = "plainSECRETtoken".to_owned();
            tokens.client_secret = Some("hushSECRET".to_owned());
        });
        p.rules.lock().unwrap().on_refresh = Some((400, String::leak(body.clone())));
        let told = failed(&m, !body.contains("invalid_target")).await;
        let holds = |text: &str| text.contains("SECRE") || text.contains(echo);
        assert!(!holds(&told.concat()), "{body}: {told:?}");
        let db = std::fs::read(&m.paths.db_file).unwrap();
        let wal = std::fs::read(m.paths.db_file.with_extension("db-wal")).unwrap_or_default();
        let kept = String::from_utf8_lossy(&[db, wal].concat()).into_owned();
        assert!(kept.contains("the provider refused the refresh"));
        // The route's own URL is in the database as part of its config.
        assert!(!holds(&kept.replace("/mcp?key=qSECRET", "")), "{body}");
    }
}

/// The call is not sent again, and its caller learns why the login was not renewed.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_answered_401_says_why_the_login_was_not_renewed() {
    for (rules, endpoint, exit, said) in [
        (
            Rules {
                on_refresh: Some((400, r#"{"error":"invalid_grant"}"#)),
                ..Rules::default()
            },
            None,
            10,
            "HTTP 400, invalid_grant",
        ),
        (
            Rules {
                on_refresh: Some((400, r#"{"error":"invalid_request"}"#)),
                ..Rules::default()
            },
            None,
            1,
            "HTTP 400, invalid_request",
        ),
        (
            Rules {
                hangs_up: true,
                ..Rules::default()
            },
            None,
            1,
            "did not answer",
        ),
        (Rules::default(), Some(NO_HOST), 1, "can't be reached"),
        (Rules::default(), Some(PRIVATE), 1, "blocked"),
        // Renewed, for the next call.
        (Rules::default(), None, 1, "The login is renewed now"),
    ] {
        let p = provider(Rules {
            refuses_calls: true,
            ..rules
        })
        .await;
        let m = machine(&p, "/mcp");
        m.login(&p, None, None).await.unwrap();
        renew_at(&m, endpoint);
        let out = latch(&m, &["mcp", "call", "google.read"]);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(exit), "{err}");
        let last = err.lines().last().unwrap();
        assert!(last.starts_with("error: ") && last.contains(said), "{err}");
        assert_eq!(p.calls.load(Ordering::SeqCst), 1);
        let asked = 1 + usize::from(endpoint.is_none());
        assert_eq!(p.seen.lock().unwrap().len(), asked, "a login, a refresh");
        let renewed = said == "The login is renewed now";
        assert_eq!(doctor(&m).contains(said), !renewed, "{}", doctor(&m));
    }
}

/// Any other failure to renew it is passed on too, such as a lock that can't be had.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_answered_401_says_what_else_kept_the_login_from_being_renewed() {
    let p = provider(Rules {
        refuses_calls: true,
        ..Rules::default()
    })
    .await;
    let m = machine(&p, "/mcp");
    m.login(&p, None, None).await.unwrap();
    let id: String = m.account.id.iter().map(|b| format!("{b:02x}")).collect();
    let lock = m.paths.lock_dir.join(format!("{id}.lock"));
    let _ = std::fs::remove_file(&lock);
    std::fs::create_dir(&lock).unwrap();
    let out = latch(&m, &["mcp", "call", "google.read"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("io error"), "{err}");
    assert_eq!(p.calls.load(Ordering::SeqCst), 1);
}

/// Whatever a provider says of its new tokens, they are stored: the old refresh token is used up
/// by then.
#[tokio::test]
async fn new_tokens_are_kept_whatever_is_said_of_them() {
    for (said, lasts) in [
        (r#""expires_in":100000000000000000"#, Some(i64::MAX)),
        (r#""expires_in":18446744073709551615"#, Some(i64::MAX)),
        (r#""expires_in":"3600""#, Some(3_600_000)),
        (r#""expires_in":3600.0"#, Some(3_600_000)),
        (r#""expires_in":"soon""#, None),
        (r#""expires_in":-1"#, None),
        (r#""expires_in":1e999"#, None),
        (r#""expires_in":{"s":3600}"#, None),
        (r#""expires_in":3600,"expires_in":3600"#, None),
        (
            r#""scope":["a","b"],"token_type":7,"expires_in":3600"#,
            Some(3_600_000),
        ),
        (r#""scope":"\ud800""#, None),
    ] {
        let p = provider(Rules::default()).await;
        let m = machine(&p, "/mcp");
        m.login(&p, None, None).await.unwrap();
        let body = format!(r#"{{"access_token":"at-9","refresh_token":"rt-9",{said}}}"#);
        p.rules.lock().unwrap().on_refresh = Some((200, String::leak(body)));
        let before = now_unix_ms();
        assert_eq!(m.refresh().await.unwrap(), b"at-9", "{said}");
        let tokens = m.tokens().unwrap();
        assert_eq!(tokens.refresh_token.as_deref(), Some("rt-9"), "{said}");
        let now = now_unix_ms();
        match (tokens.expires_at_ms, lasts) {
            (Some(end), Some(ms)) => {
                let right = before.saturating_add(ms)..=now.saturating_add(ms);
                assert!(right.contains(&end), "{said}: {end}");
            }
            (end, lasts) => assert_eq!(end, lasts, "{said}"),
        }
        assert_eq!(tokens.token_type, "Bearer", "{said}");
    }
}

/// An empty refresh token is none: the one that was stored may still work.
#[tokio::test]
async fn an_empty_new_refresh_token_does_not_replace_the_stored_one() {
    let p = provider(Rules {
        on_refresh: Some((200, r#"{"access_token":"at-9","refresh_token":""}"#)),
        ..Rules::default()
    })
    .await;
    let m = machine(&p, "/mcp");
    m.login(&p, None, None).await.unwrap();
    assert_eq!(m.refresh().await.unwrap(), b"at-9");
    let stored = m.tokens().unwrap().refresh_token;
    assert_eq!(stored.as_deref(), Some("rt-1"));
}

/// A list holds no tokens, whatever its items are.
#[tokio::test]
async fn a_list_is_not_read_as_new_tokens() {
    for said in [
        r#"["invalid_grant","gone"]"#,
        r#" ["at-9","rt-9",3600,"Bearer","s"]"#,
    ] {
        let p = provider(Rules {
            on_refresh: Some((200, said)),
            ..Rules::default()
        })
        .await;
        let m = machine(&p, "/mcp");
        m.login(&p, None, None).await.unwrap();
        assert!(m.refresh().await.is_err(), "{said}");
        let stored = m.tokens().unwrap().refresh_token;
        assert_eq!(stored.as_deref(), Some("rt-1"), "{said}");
    }
}

/// A parser's error quotes what it can't read.
#[tokio::test]
async fn a_sign_in_answer_that_cannot_be_read_is_not_quoted() {
    let p = provider(Rules {
        on_sign_in: Some(r#"{"access_token":["at-SECRET"]}"#),
        ..Rules::default()
    })
    .await;
    let m = machine(&p, "/mcp");
    let err = m.login(&p, None, None).await.unwrap_err().to_string();
    assert!(
        err.contains("can't be read") && !err.contains("SECRET"),
        "{err}"
    );
}

#[tokio::test]
async fn a_login_without_a_refresh_token_is_told_apart() {
    for rules in [
        Rules {
            no_refresh_token: true,
            ..Rules::default()
        },
        Rules {
            extra: Some(("refresh_token", "")),
            ..Rules::default()
        },
    ] {
        let p = provider(rules).await;
        let m = machine(&p, "/mcp");
        m.login(&p, None, None).await.unwrap();
        // Before that, `latch doctor` says less: the server may have turned down one call only.
        store(&m, |tokens| tokens.expires_at_ms = Some(0));
        for text in failed(&m, true).await {
            assert!(
                text.contains("the provider gave no refresh token"),
                "{text}"
            );
        }
        // Nothing was asked of the provider.
        assert_eq!(p.seen.lock().unwrap().len(), 1);
    }
}

/// Logged without `RUST_LOG`, and once: an agent may try again and again.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_refresh_is_logged_once_and_told_to_the_caller() {
    for (answer, exit) in [
        (r#"{"error":"invalid_grant"}"#, 10),
        (r#"{"error":"invalid_request"}"#, 1),
    ] {
        let p = provider(Rules {
            on_refresh: Some((400, answer)),
            ..Rules::default()
        })
        .await;
        let m = machine(&p, "/mcp");
        m.login(&p, None, None).await.unwrap();
        store(&m, |tokens| tokens.expires_at_ms = Some(1));
        for logged in [1, 0] {
            let out = latch(&m, &["mcp", "list", "google"]);
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            assert_eq!(out.status.code(), Some(exit), "{err}");
            assert_eq!(
                err.matches("warning: the login for 'google'").count(),
                logged,
                "{err}"
            );
            let told = err
                .lines()
                .filter(|l| l.contains("latch login google"))
                .count();
            assert_eq!(told, 1, "{err}");
            assert!(!err.contains("at-1") && !err.contains("rt-1"), "{err}");
        }
    }
}

/// A refresh's result in words without a secret.
fn result(renewed: Result<Vec<u8>, CustodyError>) -> String {
    match renewed {
        Ok(_) => "renewed".to_owned(),
        Err(
            CustodyError::AuthRequired { why: Some(why), .. }
            | CustodyError::NotRenewed { why, .. },
        ) => match why {
            NotRenewed::Refused { status, code } => format!("refused, HTTP {status}, {code}"),
            NotRenewed::NoRefreshToken => "not tried, as there is no refresh token".to_owned(),
            NotRenewed::NoAnswer => "no answer".to_owned(),
            NotRenewed::Blocked => "not sent, as the address is blocked".to_owned(),
            NotRenewed::Unusable => "answered without a usable token".to_owned(),
        },
        Err(_) => "not sent".to_owned(),
    }
}

/// A failed sign-in in words without a secret: the provider's own may hold the code it was sent.
fn not_signed_in(err: &CustodyError) -> String {
    let text = err.to_string();
    let status = text
        .strip_prefix("OAuth error: token exchange failed (HTTP ")
        .and_then(|rest| rest.get(..3))
        .filter(|status| status.bytes().all(|b| b.is_ascii_digit()));
    match (status, err) {
        (Some(status), _) => format!("the provider refused the code, HTTP {status}"),
        (None, CustodyError::Http(_)) => "a request got no answer".to_owned(),
        (None, CustodyError::OAuth(_)) => {
            "it was denied, not finished in time, or answered in a way latch can't read".to_owned()
        }
        (None, _) => "something failed on this machine".to_owned(),
    }
}

/// The status of an MCP `initialize` with the stored access token.
async fn accepted(m: &Machine) -> String {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    let sent = client
        .post(&m.resource)
        .bearer_auth(m.tokens().unwrap().access_token)
        .header("accept", "application/json, text/event-stream")
        .json(&serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "latch", "version": "0"},
            },
        }))
        .send()
        .await;
    sent.map_or_else(
        |_| "no answer".to_owned(),
        |r| format!("HTTP {}", r.status()),
    )
}

/// Renews a new login with the name it was for, then without it. In this order: a refresh token
/// works once, and a provider may end the login over a request it refuses.
async fn prove(m: &Machine) -> Vec<(&'static str, String)> {
    let tokens = m.tokens().unwrap();
    let given = tokens.refresh_token.is_some_and(|t| !t.is_empty());
    let minutes = tokens.expires_at_ms.map(|at| (at - now_unix_ms()) / 60_000);
    let mut report = vec![
        (
            "refresh token given",
            if given { "yes" } else { "no" }.to_owned(),
        ),
        (
            "access token lasts",
            minutes.map_or("not said".to_owned(), |m| format!("{m} min")),
        ),
        ("the login was for", tokens.resource.unwrap_or_default()),
        ("server's answer to the first token", accepted(m).await),
        ("refresh with `resource`", result(m.refresh().await)),
        (
            "server's answer to the token stored then",
            accepted(m).await,
        ),
    ];
    forget_resource(m);
    report.push(("refresh without `resource`", result(m.refresh().await)));
    report
}

#[tokio::test]
async fn the_proof_tells_what_a_provider_wants() {
    let said = |report: &[(&str, String)], what: &str| {
        let (_, said) = report.iter().find(|(name, _)| *name == what).unwrap();
        said.clone()
    };
    for (rules, given, with, without) in [
        (
            Rules {
                wants_resource: true,
                ..Rules::default()
            },
            "yes",
            "renewed",
            "refused, HTTP 400, invalid_request",
        ),
        (Rules::default(), "yes", "renewed", "renewed"),
        (
            Rules {
                no_refresh_token: true,
                ..Rules::default()
            },
            "no",
            "not tried, as there is no refresh token",
            "not tried, as there is no refresh token",
        ),
    ] {
        let p = provider(rules).await;
        let m = machine(&p, "/mcp");
        m.login(&p, None, None).await.unwrap();
        let report = prove(&m).await;
        assert_eq!(said(&report, "refresh token given"), given);
        assert_eq!(said(&report, "refresh with `resource`"), with);
        assert_eq!(said(&report, "refresh without `resource`"), without);
        let all = format!("{report:?}");
        assert!(!all.contains("at-") && !all.contains("rt-"), "{all}");
    }
}

#[tokio::test]
async fn the_proof_quotes_nothing_of_a_refused_sign_in() {
    for (rules, want) in [
        (
            Rules {
                busy: Some("code c%2fo SECRET"),
                ..Rules::default()
            },
            "HTTP 200",
        ),
        (
            Rules {
                secret: Some("wanted"),
                ..Rules::default()
            },
            "HTTP 401",
        ),
        (
            Rules {
                denies: Some("SECRET"),
                ..Rules::default()
            },
            "denied",
        ),
    ] {
        let p = provider(rules).await;
        let err = machine(&p, "/mcp").login(&p, None, None).await.unwrap_err();
        let said = not_signed_in(&err);
        assert!(said.contains(want) && !said.contains("SECRET"), "{said}");
    }
}

#[tokio::test]
#[ignore = "signs in to a real provider"]
async fn against_a_real_provider() {
    let url = std::env::var("LATCH_LIVE_URL")
        .unwrap_or_else(|_| "https://aws-mcp.us-east-1.api.aws/mcp?oauth=initialize".to_owned());
    let m = Machine::new(&url, OAuthStaticConfig::default());
    println!("Sign in for {url} (latch calls it \"google\" here).");
    let mut store = Store::open(&m.paths.db_file).unwrap();
    let login = run_interactive_login(
        &mut store,
        &m.key,
        &m.account,
        &m.resource,
        &m.oauth,
        None,
        &InteractiveBrowserPrompt,
        false,
        Some(&m.paths),
    )
    .await
    .map(drop);
    let report = match &login {
        Ok(()) => prove(&m).await,
        Err(_) => Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&m.dir);
    for (what, said) in report {
        println!("{what}: {said}");
    }
    if let Err(e) = login {
        println!("not signed in: {}", not_signed_in(&e));
        panic!("nothing was proved");
    }
}
