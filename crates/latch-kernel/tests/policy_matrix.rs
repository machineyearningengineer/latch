//! SEAM C3's policy matrix: every vector S2 publishes in
//! `seam/v1/suite/policy-matrix.json` must hold for `browser::decide`.
#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::panic)]

use latch_kernel::browser::{
    BrowserVerdict, Class, DenyReason, Facts, GateKind, Level, LoginKind, decide,
};
use serde_json::Value;

const MATRIX: &str = include_str!("../../../seam/v1/suite/policy-matrix.json");

fn level(name: &str) -> Level {
    match name {
        "strict" => Level::Strict,
        "default" => Level::Default,
        "trusted" => Level::Trusted,
        other => panic!("unknown level {other}"),
    }
}

fn class(name: &str) -> Class {
    match name {
        "read" => Class::Read,
        "navigate" => Class::Navigate,
        "input" => Class::Input,
        "submit" => Class::Submit,
        "login" => Class::Login,
        "pay" => Class::Pay,
        "send" => Class::Send,
        "delete" => Class::Delete,
        "unknown" => Class::Unknown,
        other => panic!("unknown class {other}"),
    }
}

fn verdict(expect: &Value) -> BrowserVerdict {
    match (
        expect["type"].as_str(),
        expect.get("kind"),
        expect.get("reason"),
    ) {
        (Some("allow"), None, None) => BrowserVerdict::Allow,
        (Some("gate"), Some(kind), None) => BrowserVerdict::Gate(match kind.as_str() {
            Some("ask") => GateKind::Ask,
            Some("human_step") => GateKind::HumanStep,
            other => panic!("unknown gate kind {other:?}"),
        }),
        (Some("deny"), None, Some(reason)) => BrowserVerdict::Deny(match reason.as_str() {
            Some("policy") => DenyReason::Policy,
            Some("cap_exceeded") => DenyReason::CapExceeded,
            other => panic!("unknown deny reason {other:?}"),
        }),
        _ => panic!("unknown verdict {expect}"),
    }
}

fn facts(given: &serde_json::Map<String, Value>) -> Facts {
    let mut f = Facts::default();
    for (key, value) in given {
        let flag = || value.as_bool().unwrap_or_else(|| panic!("{key}: {value}"));
        match key.as_str() {
            "site_granted" => f.site_granted = flag(),
            "standing_grant" => f.standing_grant = flag(),
            // Provider history alone never changes an answer: only a
            // standing grant does.
            "approved_before" => {
                flag();
            }
            "adapter" => f.adapter = flag(),
            "password_field" => f.password_field = flag(),
            "type_switch" => f.type_switch = flag(),
            "login" => {
                f.login = match value.as_str() {
                    Some("restore") => LoginKind::Restore,
                    Some("credentials") => LoginKind::Credentials,
                    other => panic!("login {other:?}"),
                }
            }
            "relaxed" => f.relaxed = flag(),
            "over_cap" => f.over_cap = flag(),
            "caps_lifted" => f.caps_lifted = flag(),
            "cap_currency_differs" => f.cap_currency_differs = flag(),
            other => panic!("given key {other} is not modelled"),
        }
    }
    f
}

#[test]
fn every_policy_matrix_vector_holds() {
    let matrix: Value = serde_json::from_str(MATRIX).expect("policy-matrix.json");
    let cases = matrix["cases"].as_array().expect("cases");
    assert!(cases.len() >= 69, "only {} cases", cases.len());
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let decision = decide(
            level(case["level"].as_str().expect("level")),
            class(case["class"].as_str().expect("class")),
            &facts(case["given"].as_object().expect("given")),
        );
        assert_eq!(decision.verdict, verdict(&case["expect"]), "{name}");
        let standing = case
            .get("approval_grants_standing")
            .is_some_and(|v| v.as_bool().expect("approval_grants_standing"));
        assert_eq!(
            decision.approval_grants_standing, standing,
            "{name}: standing"
        );
    }
}

#[test]
fn precedence_matches_the_published_order() {
    let matrix: Value = serde_json::from_str(MATRIX).expect("policy-matrix.json");
    let rule = |name: &str| match name {
        "allow" => BrowserVerdict::Allow,
        "ask" => BrowserVerdict::Gate(GateKind::Ask),
        "human_step" => BrowserVerdict::Gate(GateKind::HumanStep),
        "deny" => BrowserVerdict::Deny(DenyReason::Policy),
        other => panic!("rule {other}"),
    };
    for case in matrix["precedence_cases"]
        .as_array()
        .expect("precedence_cases")
    {
        let rules: Vec<BrowserVerdict> = case["rules"]
            .as_array()
            .expect("rules")
            .iter()
            .map(|r| rule(r.as_str().expect("rule")))
            .collect();
        let expect = rule(case["expect"].as_str().expect("expect"));
        // In both orders, so "the last rule wins" cannot pass.
        for combined in [
            rules.iter().copied().reduce(BrowserVerdict::stricter),
            rules.iter().rev().copied().reduce(BrowserVerdict::stricter),
        ] {
            assert_eq!(combined, Some(expect), "{case}");
        }
    }
    // Every ordered pair follows the published order.
    let order: Vec<BrowserVerdict> = matrix["precedence"]
        .as_array()
        .expect("precedence")
        .iter()
        .map(|r| rule(r.as_str().expect("rule")))
        .collect();
    for (i, a) in order.iter().enumerate() {
        for (j, b) in order.iter().enumerate() {
            let stronger = if i <= j { *a } else { *b };
            assert_eq!(a.stricter(*b), stronger, "{a:?} vs {b:?}");
        }
    }
    let never: Vec<Class> = matrix["never_standing"]
        .as_array()
        .expect("never_standing")
        .iter()
        .map(|c| class(c.as_str().expect("class")))
        .collect();
    for c in [
        Class::Read,
        Class::Navigate,
        Class::Input,
        Class::Submit,
        Class::Login,
        Class::Pay,
        Class::Send,
        Class::Delete,
        Class::Unknown,
    ] {
        assert_eq!(c.never_standing(), never.contains(&c), "{c:?}");
    }
}
