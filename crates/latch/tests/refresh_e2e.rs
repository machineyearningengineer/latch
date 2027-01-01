//! Renewing a login: what a refresh names, and what latch says when it fails.
//!
//! `against_a_real_provider` does it once with a real provider, in a folder of its own:
//!
//! ```text
//! cargo test --workspace --test refresh_e2e -- --ignored --nocapture against_a_real_provider
//! ```
//!
//! It opens the browser for one sign-in, at AWS unless `LATCH_LIVE_URL` names another MCP server,
//! and prints no token.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Output};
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
    let json = serde_json::to_string(&m.tokens().unwrap()).unwrap();
    assert!(!json.contains("\"resource\""));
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

/// The access token's text and the refresh token's are in no answer latch repeats.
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
            "HTTP 400, TOKEN_EXPIRED",
        ),
        (
            403,
            r#"{"error":"USER_CREDENTIALS_CHANGED"}"#,
            true,
            "HTTP 403, USER_CREDENTIALS_CHANGED",
        ),
        // Codes latch doesn't know, and none: as before.
        (400, r#"{"error":"odd"}"#, true, "HTTP 400, odd"),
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
            "HTTP 400, INVALID_REQUEST",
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
        // Never repeated.
        (
            400,
            r#"{"error":"at-1 rt-1"}"#,
            true,
            "HTTP 400, [redacted] [redacted]",
        ),
        (200, r#"{"access_token":["at-9"]}"#, false, "no token in it"),
    ] {
        let p = provider(Rules::default()).await;
        let m = machine(&p, "/mcp");
        m.login(&p, None, None).await.unwrap();
        assert_eq!(doctor(&m), "");

        p.rules.lock().unwrap().on_refresh = Some((status, body));
        let err = m.refresh().await.unwrap_err();
        let needs_login = matches!(err, CustodyError::AuthRequired { .. });
        assert_eq!(needs_login, login, "{body}: {err}");
        let err = err.to_string();
        let told = doctor(&m);
        for text in [&err, &told] {
            assert!(text.contains(said), "{body}: {text}");
            assert!(text.contains("latch login google"), "{text}");
            assert!(!text.contains("at-") && !text.contains("rt-"), "{text}");
            assert_eq!(
                text.contains("if this goes on") || text.contains("If this goes on"),
                !login
            );
        }

        // Once it is renewed, by any build, or signed in again, there is nothing to say.
        p.rules.lock().unwrap().on_refresh = None;
        m.refresh().await.unwrap();
        assert_eq!(doctor(&m), "");
    }
}

#[tokio::test]
async fn a_login_without_a_refresh_token_is_told_apart() {
    let p = provider(Rules {
        no_refresh_token: true,
        ..Rules::default()
    })
    .await;
    let m = machine(&p, "/mcp");
    m.login(&p, None, None).await.unwrap();
    let err = m.refresh().await.unwrap_err();
    let why = Some(NotRenewed::NoRefreshToken);
    assert!(matches!(&err, CustodyError::AuthRequired { why: w, .. } if *w == why));
    for text in [err.to_string(), doctor(&m)] {
        assert!(
            text.contains("the provider gave no refresh token"),
            "{text}"
        );
    }
    // Nothing was asked of the provider.
    assert_eq!(p.seen.lock().unwrap().len(), 1);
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
            NotRenewed::Refused { status, code, .. } => {
                let code = code.unwrap_or_else(|| "no error code".to_owned());
                format!("refused, HTTP {status}, {code}")
            }
            NotRenewed::NoRefreshToken => "not tried, as there is no refresh token".to_owned(),
            NotRenewed::Unusable => "answered without a token".to_owned(),
        },
        Err(CustodyError::Http(_)) => "no answer".to_owned(),
        Err(_) => "not sent".to_owned(),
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
            "refused, HTTP 400, INVALID_REQUEST",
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
    login.unwrap();
    for (what, said) in report {
        println!("{what}: {said}");
    }
}
