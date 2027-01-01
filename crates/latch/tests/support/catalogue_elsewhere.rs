//! A listed service on other machines: pushed to a Hub, moved with home, and not added away from it.
//! For `catalogue_e2e.rs`.

use http::StatusCode;
use latch::config::UserConfig;
use latch::pipe::http_proxy::ProxyBody;
use latch::store::Store;
use serde_json::{Value, json};

use super::machines::Net;
use super::paired::{Paired, ask};

use super::{Fake, Home};

/// The machine whose state is in `paths`, where `mine` is listed at an address that does not say
/// it is an MCP server.
fn listed_on(paths: &latch::config::StatePaths, fake: &Fake, latch: &Value) -> Home {
    let mut home = Home::new(fake);
    home.env.state.clone_from(&paths.root);
    home.env.key = paths.master_key_override.clone().unwrap();
    std::fs::create_dir_all(home.services()).unwrap();
    let mut entry = fake.entry("com.example/mine");
    entry["remotes"][0]["url"] = format!("{}/tools", fake.url).into();
    entry["_meta"]["io.github.machineyearningengineer.latch/service"] = latch.clone();
    home.list("mine", &entry);
    home
}

fn add(home: &Home) {
    let (added, shown) = home.at_terminal("y", &["add", "mine", "--no-open"]);
    assert!(added, "{shown}");
}

/// No catalogue is left: not the folder, and no registry answers.
fn delete_sources(home: &mut Home) {
    std::fs::remove_dir_all(home.services()).unwrap();
    home.registry = "http://127.0.0.1:1".to_owned();
}

fn route(config: &std::path::Path) -> Value {
    let config = UserConfig::load(config).unwrap();
    serde_json::to_value(&config.routes["mine"]).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_service_is_pushed_whole_after_its_sources_are_gone() {
    let (fake, team) = (Fake::new(), Paired::start("").await);
    let latch = json!({"scopes": ["read"], "gateTools": ["send"]});
    let mut home = listed_on(&team.on_disk().0, &fake, &latch);
    add(&home);
    delete_sources(&mut home);
    let (pushed, said) = home.run(&["push", "team", "mine"]);
    assert!(pushed, "{said}");

    let on_hub = team.hub.state.current_config();
    let on_hub = serde_json::to_value(on_hub.route("mine").unwrap()).unwrap();
    assert_eq!(on_hub["url"], format!("{}/tools", fake.url));
    assert_eq!(on_hub["mcp"], true);
    assert_eq!(on_hub["gate_tools"], json!(["send"]));
    assert_eq!(on_hub["tool_rules_complete"], true);
    assert!(fake.asked_for("/v0.1/").is_empty(), "asked the registry");

    // The login went too: the Hub renews it, and calls with it. It holds the tool to its rule.
    let mut client = team.dial().await;
    for (tool, want, text) in [
        ("find", StatusCode::OK, "found it"),
        ("send", StatusCode::FORBIDDEN, "gate_tools"),
    ] {
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": {}}});
        let body = ProxyBody::full(call.to_string());
        let mut request = team.signed(&team.lease, "POST", "/v1/up/mine", body);
        let json = http::HeaderValue::from_static("application/json");
        request.headers_mut().insert("content-type", json);
        let (status, said) = ask(&mut client, request).await;
        assert!(status == want && said.contains(text), "{status} {said}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_service_does_not_take_the_hubs_key_of_its_name() {
    let (fake, team) = (Fake::new(), Paired::start("").await);
    *fake.open.lock().unwrap() = true;
    *fake.metadata.lock().unwrap() = 404;
    let (paths, key) = team.on_disk();
    let other = json!({"key": "mine", "url": "https://other.example", "credential_kind": "api-key",
        "secret_value": "sk-hush"});
    let other = serde_json::from_value(other).unwrap();
    latch::hub::custody_sync_client::push_single_route_to_hub(&paths, &key, "team", other)
        .await
        .unwrap();
    let on_hub = || {
        let hub = &team.hub.state;
        let store = Store::open(&hub.db_path).unwrap();
        let account = store.get_account(hub.hub_owner_id, "mine").unwrap();
        let sealed = store.get_secret(account.unwrap().id).unwrap().unwrap();
        let routes = serde_json::to_value(hub.current_config().routes).unwrap();
        (routes, sealed.ciphertext)
    };
    let before = on_hub();

    let mut home = listed_on(&paths, &fake, &json!({"gateTools": ["send"]}));
    add(&home);
    delete_sources(&mut home);
    let (pushed, said) = home.run(&["push", "team", "mine"]);
    assert!(!pushed && said.contains("credential for 'mine'"), "{said}");
    assert_eq!(on_hub(), before);
}

#[test]
fn a_service_moves_with_home_and_none_is_added_away_from_it() {
    let (fake, net) = (Fake::new(), Net::new());
    for name in ["old", "new"] {
        net.machine(name);
        net.enroll(name);
    }
    let latch = json!({"scopes": ["read"], "gateTools": ["send"]});
    let home = listed_on(&net.paths("old"), &fake, &latch);
    add(&home);
    let whole = route(&net.paths("old").config_file);
    assert_eq!(whole["mcp"], true);
    assert_eq!(whole["gate_tools"], json!(["send"]));
    assert_eq!(whole["oauth"]["requested_scope"], "read");
    assert_eq!(whole["description"], "Finds things.");

    let said = net.ok("old", &["home", "move", "me@new"]);
    assert!(said.contains("home is now me@new"), "{said}");
    assert_eq!(route(&net.paths("new").config_file), whole);
    for name in ["old", "new"] {
        let said = net.ok(name, &["mcp", "call", "mine.find"]);
        assert!(said.contains("found it"), "{name}: {said}");
    }

    // Away from home a service is not even looked up, and the routes left here are not the list.
    home.list("more", &fake.entry("com.example/more"));
    let (before, asked) = (home.config(), fake.seen.lock().unwrap().len());
    for args in [
        &["add", "more"][..],
        &["add", "com.example/more"],
        &["add", "more", "--as", "one"],
        &["mcp", "export"],
        &["mcp", "export", "--include", "mine"],
    ] {
        let (ran, said) = home.run(args);
        assert!(
            !ran && said.contains("the logins are on me@new"),
            "{args:?}: {said}"
        );
    }
    assert_eq!(home.config(), before);
    assert_eq!(fake.seen.lock().unwrap().len(), asked);
    assert!(
        net.ok("new", &["mcp", "export", "--include", "mine"])
            .contains("/tools")
    );
}
