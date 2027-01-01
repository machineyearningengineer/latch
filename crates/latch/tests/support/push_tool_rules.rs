//! A push and the rules on a route's tools, between versions that know of them and ones that do not.
//! For `push_e2e.rs`.

use latch::config::UserConfig;
use latch::store::Store;
use serde_json::{Value, json};

use super::raw_mcp::{Laptop, Server, call};
use super::{Paired, URL, log_in, older_hub, push, push_single_route_to_hub, send};

const RULES: &str = r#"
blocked_tools = ["drop"]
gate_tools = ["send"]
require_env = ["CI"]
allow_destructive = true
ungated_listing = ["send"]
ungated_operations.send = ["list"]
ungated_limits.send = { per_day = 5 }

[[argument_rules]]
name = "env"
tool = "deploy"
argument = "env"
allow = ["test"]

[[argument_rules]]
name = "region"
path = "/v1"
argument = "region"
match = ["eu-*"]
"#;

/// Gives the laptop's route `linear` every kind of rule.
fn rule(team: &Paired) -> Value {
    let mut cfg = UserConfig::load(&team.paths.config_file).unwrap();
    let route = cfg.routes.get_mut("linear").unwrap();
    let mut all = serde_json::to_value(&*route).unwrap();
    let rules = serde_json::to_value(toml::from_str::<toml::Table>(RULES).unwrap()).unwrap();
    all.as_object_mut()
        .unwrap()
        .extend(rules.as_object().unwrap().clone());
    *route = serde_json::from_value(all).unwrap();
    cfg.save(&team.paths.config_file).unwrap();
    rules
}

fn on_hub(team: &Paired) -> Value {
    let cfg = team.hub.state.current_config();
    serde_json::to_value(cfg.route("linear").unwrap()).unwrap()
}

/// As `latch add linear --hub team` does it.
async fn add_key(team: &Paired) -> Result<(), String> {
    let spec = json!({"key": "linear", "url": URL, "credential_kind": "api-key",
        "secret_value": "sk"});
    let spec = serde_json::from_value(spec).unwrap();
    push_single_route_to_hub(&team.paths, &team.mk, "team", spec)
        .await
        .map(|_| ())
}

fn assert_has(route: &Value, rules: &Value) {
    for (name, want) in rules.as_object().unwrap() {
        assert_eq!(&route[name], want, "{name}");
    }
}

#[tokio::test]
async fn a_push_carries_every_rule_and_an_older_one_loses_none() {
    let team = Paired::new("rules").await;
    log_in(&team.paths, &team.mk, "linear", "login");
    let rules = rule(&team);
    let report = push(&team.paths, &team.mk, false, false).await;
    assert_eq!(report.oauth_handed_off, ["linear"]);
    assert_has(&on_hub(&team), &rules);
    assert_eq!(on_hub(&team)["tool_rules_complete"], true);

    // As 0.4.0 sends it, which knows of blocked tools only.
    let older = json!({"routes": [{"key": "linear", "kind": "http", "url": URL,
        "blocked_tools": ["more"], "credential_kind": "api-key", "secret_value": "sk"}]});
    let reply = send(&team, &older).await;
    assert_eq!(reply["results"][0]["action"], "update", "{reply}");
    let route = on_hub(&team);
    assert_eq!(route["blocked_tools"], json!(["drop", "more"]));
    assert_eq!(route["tool_rules_complete"], json!(null));
    let mut kept = rules.clone();
    kept.as_object_mut().unwrap().remove("blocked_tools");
    assert_has(&route, &kept);

    // And this version says again what they are.
    push(&team.paths, &team.mk, false, false).await;
    assert_has(&on_hub(&team), &kept);
    assert_eq!(on_hub(&team)["tool_rules_complete"], true);
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// It would take the login and send the calls that the route's rules refuse here.
#[tokio::test]
async fn an_older_hub_is_sent_no_route_with_rules() {
    let team = Paired::new("norules").await;
    let Paired { paths, mk, .. } = &team;
    older_hub::as_an_older_hub(&team).await;
    let account = log_in(paths, mk, "linear", "login");
    rule(&team);

    let push =
        |dry_run, keep| super::push_routes_to_hub(paths, mk, "team", &[], dry_run, keep, false);
    let mut refusals = Vec::new();
    for (dry_run, keep) in [(false, false), (true, false), (false, true)] {
        refusals.push(push(dry_run, keep).await.unwrap_err());
    }
    refusals.push(add_key(&team).await.unwrap_err());
    // Before anyone signs in.
    let login = tokio::process::Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(["login", "linear", "--hub", "team"])
        .env("LATCH_HOME", &paths.root)
        .env("LATCH_MASTER_KEY_FILE", paths.root.join("master.key"))
        .output()
        .await
        .unwrap();
    assert!(!login.status.success());
    refusals.push(String::from_utf8(login.stderr).unwrap());
    for refusal in refusals {
        assert!(
            refusal.contains("tool rules of linear. Nothing was changed"),
            "{refusal}"
        );
    }

    assert!(team.on_hub("linear").is_none());
    assert!(team.hub.state.current_config().routes.is_empty());
    let laptop = Store::open(&paths.db_file).unwrap();
    assert!(laptop.get_secret(account).unwrap().is_some());
    assert_eq!(fences(&team), 0);
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// `latch add --hub` names a route this laptop may have no config for.
#[tokio::test]
async fn a_key_put_on_the_hub_leaves_its_rules() {
    let team = Paired::new("keyrules").await;
    log_in(&team.paths, &team.mk, "linear", "login");
    let rules = rule(&team);
    push(&team.paths, &team.mk, false, false).await;
    let mut cfg = UserConfig::load(&team.paths.config_file).unwrap();
    cfg.routes.remove("linear");
    cfg.save(&team.paths.config_file).unwrap();
    add_key(&team).await.unwrap();
    assert_has(&on_hub(&team), &rules);
    assert_eq!(on_hub(&team)["tool_rules_complete"], true);
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// Each rule holds calls back that the other lets through.
#[tokio::test]
async fn a_push_with_another_rule_of_the_same_name_changes_nothing() {
    let team = Paired::new("rulename").await;
    log_in(&team.paths, &team.mk, "linear", "login");
    rule(&team);
    push(&team.paths, &team.mk, false, false).await;
    let (route, login) = (on_hub(&team), team.on_hub("linear"));

    for other in [
        json!({"allow": ["test", "prod"]}),
        json!({"tool": null, "path": "/v1"}),
    ] {
        let mut sent =
            json!({"name": "env", "tool": "deploy", "argument": "env", "allow": ["test"]});
        sent.as_object_mut()
            .unwrap()
            .extend(other.as_object().unwrap().clone());
        for dry_run in [true, false] {
            let request = json!({"dry_run": dry_run, "routes": [
                {"key": "new", "url": URL, "tool_rules": {}},
                {"key": "linear", "url": "https://other.example", "credential_kind": "api-key",
                 "secret_value": "sk", "tool_rules": {"argument_rules": [sent]}}]});
            let reply = send(&team, &request).await.to_string();
            assert!(
                reply.contains("another argument rule named 'env'"),
                "{reply}"
            );
        }
        assert_eq!(on_hub(&team), route);
        assert_eq!(team.on_hub("linear"), login);
        assert!(team.hub.state.current_config().route("new").is_none());
    }
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// What becomes of the credential says nothing of the rules.
#[tokio::test]
async fn a_hub_that_keeps_its_login_takes_the_rules() {
    let team = Paired::new("keptrules").await;
    log_in(&team.paths, &team.mk, "linear", "login");
    let rules = rule(&team);
    push(&team.paths, &team.mk, false, false).await;
    let login = team.on_hub("linear");
    let send = async |more: Value| {
        let mut route = json!({"key": "linear", "kind": "http", "url": URL,
            "credential_kind": "api-key", "secret_value": "sk"});
        route
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let reply = send(&team, &json!({"no_replace": true, "routes": [route]})).await;
        assert_eq!(reply["results"][0]["kept_other"], true, "{reply}");
        assert_eq!(team.on_hub("linear"), login);
        reply["results"][0]["action"].clone()
    };

    // As 0.4.0 sends it: it may have rules that it does not say.
    assert_eq!(send(json!({"blocked_tools": ["drop"]})).await, "update");
    assert_eq!(on_hub(&team)["tool_rules_complete"], json!(null));
    let mut now = rules.clone();
    now["ungated_listing"] = json!(["drop", "send"]);
    assert_eq!(send(json!({"tool_rules": now})).await, "update");
    assert_has(&on_hub(&team), &now);
    assert_eq!(on_hub(&team)["tool_rules_complete"], true);
    assert_eq!(send(json!({"tool_rules": now})).await, "unchanged");
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// A proxy that runs on while its Hub is put back to an older version, which would send a raw call
/// to a tool that its route blocks. Everything else goes there as before.
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_that_was_put_back_is_sent_no_raw_call() {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    let team = Paired::new("oldraw").await;
    let upstream = Server::start().await;
    let route = async |path: &str| {
        let url = format!("http://{}{path}", upstream.addr);
        let route = json!({"key": "mcp", "url": url, "allow_loopback": true,
            "allow_unpriced": true, "tool_rules": {"allow_destructive": true}});
        send(&team, &json!({"routes": [route]})).await;
    };
    route("/api").await;
    let newer = std::sync::Arc::new(AtomicUsize::new(usize::MAX));
    older_hub::relay(&team, newer.clone()).await;
    let (paths, mk) = (team.paths.clone(), team.mk.clone());
    let laptop = Laptop::over(paths, mk, "team", &[]).await;
    let look = call("look", &json!({}));
    assert_eq!(laptop.post(&look).await.0, 200);

    newer.store(0, Relaxed);
    let before = upstream.seen().len();
    let (status, why) = laptop.post(&look).await;
    assert_eq!(status, 403, "{why}");
    assert!(
        why.contains("0.4.0") && why.contains("Update latch there"),
        "{why}"
    );
    assert_eq!(upstream.seen().len(), before);
    let bare = look.replace(r#""jsonrpc":"2.0","#, "");
    let bom = format!("\u{feff}{look}");
    let log = r#"{"at":1,"jsonrpc":"2.0","method":"tools/call"}"#;
    let gzip = ("content-encoding", "gzip");
    let text = ("content-type", "text/plain");
    let form = ("content-type", "application/x-www-form-urlencoded");
    let named = ("mcp-method", "tools/call");
    // What an updated Hub refuses too where the route has tools.
    let unclear = [
        ("/", None, log),
        ("/", Some(gzip), "zip"),
        ("/", Some(text), "[INFO] started"),
        ("/", Some(text), &bom),
        ("/", Some(form), "method=tools%2Fcall&name=look"),
        ("/", Some(named), ""),
        ("/?method=tools%2Fcall&name=look", None, ""),
    ];
    let post = async |(path, header, body): (&str, Option<(&str, &str)>, &str)| {
        let headers = header.as_slice();
        laptop.send(http::Method::POST, path, headers, body).await
    };
    for sent in unclear
        .into_iter()
        .chain([("/v1/x", None, r#"{"model":"m"}"#)])
    {
        let (status, why) = post(sent).await;
        assert_eq!(status, 200, "{sent:?}: {why}");
        let got = upstream.seen().pop().unwrap();
        assert_eq!((got.path, &*got.body), (format!("/api{}", sent.0), sent.2));
    }

    // Where the route is known to have tools, nothing goes that could hide a call.
    route("/mcp").await;
    let before = upstream.seen().len();
    for sent in unclear.into_iter().chain([("/", None, &*bare)]) {
        let (status, why) = post(sent).await;
        assert_eq!(status, 403, "{sent:?}: {why}");
        assert!(why.contains("Update latch there"), "{why}");
    }
    let list = r#"{"id":1,"jsonrpc":"2.0","method":"tools/list"}"#;
    assert_eq!(post(("/", None, list)).await.0, 200);
    assert_eq!(upstream.seen().len(), before);
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// It said that it keeps rules, and is an older version by the time it gets them.
#[tokio::test]
async fn a_push_to_a_hub_that_was_put_back_loses_no_rule() {
    let team = Paired::new("rulesback").await;
    log_in(&team.paths, &team.mk, "linear", "login");
    let rules = rule(&team);
    let newer = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(1));
    older_hub::relay(&team, newer.clone()).await;
    let why = super::push_routes_to_hub(&team.paths, &team.mk, "team", &[], false, false, false)
        .await
        .unwrap_err();
    assert!(why.contains("would not keep the tool rules"), "{why}");
    assert!(team.hub.state.current_config().routes.is_empty());
    assert_eq!(fences(&team), 0);
    newer.store(1, std::sync::atomic::Ordering::Relaxed);
    add_key(&team).await.unwrap();
    assert_has(&on_hub(&team), &rules);
    let _ = std::fs::remove_dir_all(&team.tmp);
}

fn fences(team: &Paired) -> i64 {
    let db = rusqlite::Connection::open(&team.paths.db_file).unwrap();
    db.query_row("SELECT count(*) FROM custody_fences", [], |r| r.get(0))
        .unwrap()
}

/// The Hub refuses the push anyway, but a login is not held up for it.
#[tokio::test]
async fn a_rule_conflict_is_found_before_a_login_is_fenced() {
    let team = Paired::new("rulefence").await;
    log_in(&team.paths, &team.mk, "linear", "login");
    rule(&team);
    push(&team.paths, &team.mk, false, false).await;
    log_in(&team.paths, &team.mk, "linear", "another");
    let mut cfg = UserConfig::load(&team.paths.config_file).unwrap();
    cfg.routes.get_mut("linear").unwrap().argument_rules[0].allow = Vec::new();
    cfg.routes.get_mut("linear").unwrap().argument_rules[0].matches = vec!["prod".to_owned()];
    cfg.save(&team.paths.config_file).unwrap();
    // A fence leaves its mark even when it ends.
    let db = rusqlite::Connection::open(&team.paths.db_file).unwrap();
    db.execute_batch(
        "CREATE TABLE fenced (n); CREATE TRIGGER note AFTER INSERT ON custody_fences
         BEGIN INSERT INTO fenced VALUES (1); END;",
    )
    .unwrap();
    let why = super::push_routes_to_hub(&team.paths, &team.mk, "team", &[], false, false, false)
        .await
        .unwrap_err();
    assert!(why.contains("another argument rule named 'env'"), "{why}");
    let marks: i64 = db
        .query_row("SELECT count(*) FROM fenced", [], |r| r.get(0))
        .unwrap();
    assert_eq!((marks, fences(&team)), (0, 0));
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// The Hub took the login, but its answer was lost. By the time it is sent again, the route has
/// another rule here, and another credential and URL there.
#[tokio::test]
async fn a_repeated_transfer_brings_its_new_rules() {
    let team = Paired::new("ruleagain").await;
    log_in(&team.paths, &team.mk, "linear", "login");
    let id = uuid::Uuid::now_v7();
    let transfer = async |rules: Value| {
        let route = json!({"key": "linear", "kind": "http", "url": URL, "transfer_id": id,
            "credential_kind": "oauth2", "secret_value": "login", "tool_rules": rules});
        let reply = send(&team, &json!({"routes": [route]})).await;
        assert_eq!(reply["results"][0]["decided"], "took", "{reply}");
        reply["results"][0]["action"].clone()
    };
    let first = json!({"blocked_tools": ["drop"]});
    assert_eq!(transfer(first.clone()).await, "create");
    let other = "https://other.example";
    let key = json!({"key": "linear", "kind": "http", "url": other, "credential_kind": "api-key",
        "secret_value": "sk", "tool_rules": first});
    send(&team, &json!({"routes": [key]})).await;
    let login = team.on_hub("linear");

    let now = json!({"blocked_tools": ["drop"], "gate_tools": ["send"], "allow_destructive": true});
    assert_eq!(transfer(now.clone()).await, "update");
    let route = on_hub(&team);
    assert_eq!(route["gate_tools"], json!(["send"]));
    // It frees nothing, and the rest is as it was.
    assert_eq!(route["allow_destructive"], json!(null));
    assert_eq!(
        (&route["url"], &route["tool_rules_complete"]),
        (&json!(other), &json!(true))
    );
    assert_eq!(team.on_hub("linear"), login);
    assert_eq!(transfer(now).await, "unchanged");
    let _ = std::fs::remove_dir_all(&team.tmp);
}
