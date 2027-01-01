use super::*;
use serde_json::json;

fn route(toml: &str) -> HubRouteConfig {
    let toml = format!("key = 'mcp'\nurl = 'https://api.example/mcp'\n{toml}");
    toml::from_str(&toml).unwrap()
}

fn push(more: serde_json::Value) -> PushRouteSpec {
    let mut spec = json!({"key": "mcp", "url": "https://api.example/mcp"});
    let more = more.as_object().unwrap().clone();
    spec.as_object_mut().unwrap().extend(more);
    serde_json::from_value(spec).unwrap()
}

const RULED: &str = "blocked_tools = ['a']
gate_tools = ['b']
require_env = ['CI']
allow_destructive = true
ungated_listing = ['b']
tool_rules_complete = true
[[argument_rules]]
name = 'env'
tool = 'deploy'
argument = 'env'
allow = ['test']
";

/// It knows nothing of the rules it leaves out, so it takes none away. But those it has and did
/// not send may be more, so the Hub sends no calls until it knows.
#[test]
fn an_older_push_keeps_every_rule_and_leaves_the_route_unknown() {
    let on_hub = route(RULED);
    let pushed_now = merge(&on_hub, &push(json!({"blocked_tools": ["c"]})));
    let mut want = on_hub.tool_rules();
    want.blocked_tools.push("c".to_owned());
    assert_eq!(pushed_now.tool_rules(), want);
    assert!(!pushed_now.tool_rules_complete);
    assert!(check_known(&on_hub).is_ok());
    let (status, why) = check_known(&pushed_now).unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(why.contains("Push 'mcp' again"), "{why}");
    assert!(!pushed(&push(json!({}))).tool_rules_complete);
}

#[test]
fn a_push_adds_rules_and_says_what_goes_through() {
    let on_hub = route(RULED);
    let rules = json!({
        "gate_tools": ["d"],
        "argument_rules": [
            {"name": "env", "tool": "deploy", "argument": "env", "allow": ["test"]},
            {"name": "new", "tool": "deploy", "argument": "region", "allow": ["eu"]},
        ],
    });
    let after = merge(&on_hub, &push(json!({"tool_rules": rules})));
    assert_eq!(after.blocked_tools, ["a"]);
    assert_eq!(after.gate_tools, ["b", "d"]);
    assert_eq!(after.require_env, ["CI"]);
    assert!(!after.allow_destructive && after.ungated_listing.is_empty());
    let names: Vec<_> = after
        .argument_rules
        .iter()
        .map(|r| (&*r.name, r.allow.len()))
        .collect();
    assert_eq!(names, [("env", 1), ("new", 1)]);
    assert!(after.tool_rules_complete);
}

/// As from `latch add --hub` on a laptop without the route.
#[test]
fn a_push_without_rules_to_tell_leaves_the_hubs_as_they_are() {
    let spec = push(json!({"tool_rules_unchanged": true}));
    for known in [route(RULED), route("blocked_tools = ['a']")] {
        let after = merge(&known, &spec);
        assert_eq!(after.tool_rules(), known.tool_rules());
        assert_eq!(after.tool_rules_complete, known.tool_rules_complete);
    }
    assert!(pushed(&spec).tool_rules_complete, "a new route has none");
}

#[test]
fn a_rule_from_a_later_version_counts_as_lost() {
    let spec = push(json!({"tool_rules": {"gate_tools": ["b"], "night_only": ["b"]}}));
    let route = pushed(&spec);
    assert_eq!(route.gate_tools, ["b"]);
    assert!(!route.tool_rules_complete);
}

/// The same push does the same to the rules, whichever credential the Hub goes on with.
#[test]
fn a_hub_that_keeps_its_credential_still_takes_the_rules() {
    let on_hub = route(RULED);
    let more = json!({"tool_rules": {"gate_tools": ["d"]}});
    let specs = [push(more.clone()), push(json!({"blocked_tools": ["c"]}))];
    for spec in &specs {
        let after = rules_only(&on_hub, spec, false);
        assert!(!differs(&after, &merge(&on_hub, spec)));
        assert!(differs(&after, &on_hub));
    }
    assert!(!rules_only(&on_hub, &specs[1], false).tool_rules_complete);
    assert!(!differs(
        &on_hub,
        &rules_only(
            &on_hub,
            &push(json!({"blocked_tools": ["a"], "tool_rules_unchanged": true})),
            false
        )
    ));

    // Said of another address, or by a push that was called off, it only holds more back.
    let mut elsewhere = push(more.clone());
    elsewhere.url = "https://other.example/mcp".to_owned();
    let incomplete = route(&RULED.replace("tool_rules_complete = true", ""));
    for (spec, late) in [(elsewhere, false), (push(more), true)] {
        let after = rules_only(&incomplete, &spec, late);
        assert_eq!(after.url, on_hub.url);
        assert_eq!(after.gate_tools, ["b", "d"]);
        assert!(after.allow_destructive && !after.tool_rules_complete);
    }
}

#[test]
fn two_rules_with_one_name_are_refused() {
    let cfg = HubConfig {
        routes: vec![route(RULED)],
        ..HubConfig::default()
    };
    let rule = |more: serde_json::Value| {
        let mut rule =
            json!({"name": "env", "tool": "deploy", "argument": "env", "allow": ["test"]});
        rule.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        rule
    };
    let check = |rules: serde_json::Value| {
        check_names(
            &cfg,
            &[push(json!({"tool_rules": {"argument_rules": rules}}))],
        )
    };
    assert!(check(json!([rule(json!({}))])).is_ok());
    for other in [
        json!({"allow": ["test", "prod"]}),
        json!({"tool": null, "path": "/v1"}),
    ] {
        let (status, why) = check(json!([rule(other)])).unwrap_err();
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(
            why.contains("'mcp' has another argument rule named 'env'"),
            "{why}"
        );
    }
    let new = |allow: &str| rule(json!({"name": "new", "allow": [allow]}));
    assert!(check(json!([new("a"), new("b")])).is_err());
}

#[test]
fn a_push_says_whether_the_route_is_an_mcp_server() {
    let after = |here: &str, sent: serde_json::Value| merge(&route(here), &push(sent)).mcp;
    assert_eq!(after("", json!({"mcp": true})), Some(true));
    assert_eq!(after("mcp = false", json!({})), Some(false));
    assert_eq!(after("mcp = false", json!({"mcp": true})), Some(true));
    // The Hub's operator said so, and it holds calls back.
    assert_eq!(after("mcp = true", json!({"mcp": false})), Some(true));
}

/// A rule means that the route has tools, and so does `mcp` or its URL. Nothing else does.
#[test]
fn only_a_route_with_tools_is_read_closely() {
    let of = |url: &str, more: &str| {
        let toml = format!("key = 'openai'\nurl = '{url}'\n{more}");
        toml::from_str::<HubRouteConfig>(&toml).unwrap()
    };
    let (api, mcp) = ("https://api.openai.com/v1", "https://mcp.example");
    for (route, want) in [
        (of(api, ""), Care::Plain),
        (of(mcp, "mcp = false"), Care::Plain),
        (of(mcp, ""), Care::Strict),
        (of(api, "mcp = true"), Care::Strict),
        (of(mcp, "mcp = false\ngate_tools = ['a']"), Care::Strict),
    ] {
        assert_eq!(care(&route), want, "{}", route.url);
        // A preset of the same host says nothing of its rules.
        assert!(check_known(&route).is_err());
    }
    let told = of(api, "tool_rules_complete = true");
    assert!(check_known(&told).is_ok());
    let cfg = HubConfig {
        routes: vec![told, route("")],
        ..HubConfig::default()
    };
    assert_eq!(not_known(&cfg), ["mcp"]);
}
