use super::*;
use crate::canonical::{CanonicalPath, HttpMethod, RouteKey, ToolName};
use crate::policy::{MethodMatcher, RouteMatcher, ToolAnnotations, ToolMatcher};
use crate::request::AllowedHeaders;

fn one_of(values: &[&str]) -> ArgumentCheck {
    ArgumentCheck::OneOf(
        values
            .iter()
            .map(|v| ArgumentValue::Text((*v).to_owned()))
            .collect(),
    )
}

fn rule(path: &[&str], check: ArgumentCheck, http: bool) -> ArgumentRule {
    ArgumentRule {
        name: "env".to_owned(),
        matcher: if http {
            RuleMatcher::Http {
                route: RouteMatcher::Any,
                methods: MethodMatcher::Any,
                path_prefix: CanonicalPath::parse("/deploy").unwrap(),
            }
        } else {
            RuleMatcher::McpTool {
                route: RouteMatcher::Any,
                tool: ToolMatcher::Exact(ToolName::parse("deploy").unwrap()),
                require_read_only: false,
                reject_destructive: false,
                require_destructive: false,
            }
        },
        argument: path.iter().map(|p| (*p).to_owned()).collect(),
        check,
        optional: false,
    }
}

fn mcp(rule: &ArgumentRule, tool: &str, payload: &str) -> bool {
    let target = RequestTarget::McpTool {
        route: RouteKey::parse("ci").unwrap(),
        tool: ToolName::parse(tool).unwrap(),
        annotations: ToolAnnotations::default(),
    };
    rule.permits(&RequestFrame::new(target, payload.as_bytes()))
}

fn http(rule: &ArgumentRule, path: &str, query: Option<&str>) -> bool {
    let target = RequestTarget::Http {
        route: RouteKey::parse("ci").unwrap(),
        method: HttpMethod::Get,
        path: CanonicalPath::parse(path).unwrap(),
    };
    rule.permits(&RequestFrame::http(
        target,
        query,
        &AllowedHeaders::empty(),
        b"",
    ))
}

#[test]
fn an_mcp_argument_must_be_one_of_the_allowed_values() {
    let r = rule(&["env"], one_of(&["test", "staging"]), false);
    assert!(mcp(&r, "deploy", r#"{"env":"test"}"#));
    assert!(mcp(
        &r,
        "deploy",
        r#"{"x":[{"env":"prod"}],"env":"\u0074est"}"#
    ));
    assert!(mcp(&r, "other", r#"{"env":"prod"}"#), "another tool");
    for refused in [
        r#"{"env":"prod"}"#,
        r#"{"env":"Test"}"#,
        r#"{"env":["test"]}"#,
        r#"{"env":{"env":"test"}}"#,
        r#"{"env":null}"#,
        r#"{"env":"test","env":"prod"}"#,
        r#"{"env":"test","\u0065nv":"prod"}"#,
        r#"{"env":"test","ENV":"prod"}"#,
        r#"{"Env":"test"}"#,
        r#"{"env":"test","x":{"a":1,"a":2}}"#,
        r#"{"env":"test"} {}"#,
        "{}",
        "[]",
        "null",
        "",
    ] {
        assert!(!mcp(&r, "deploy", refused), "{refused}");
    }
}

#[test]
fn an_optional_argument_may_be_left_out_but_not_be_wrong() {
    let mut r = rule(&["input", "env"], one_of(&["test"]), false);
    assert!(!mcp(&r, "deploy", r#"{"input":{}}"#));
    r.optional = true;
    assert!(mcp(&r, "deploy", r#"{"input":{}}"#));
    assert!(mcp(&r, "deploy", "{}"));
    assert!(mcp(&r, "deploy", r#"{"input":{"env":"test"}}"#));
    for refused in [
        r#"{"input":{"env":"prod"}}"#,
        r#"{"input":{"env":null}}"#,
        r#"{"input":{"ENV":"test"}}"#,
        r#"{"input":"env"}"#,
        r#"{"input":null}"#,
        "nonsense",
    ] {
        assert!(!mcp(&r, "deploy", refused), "{refused}");
    }
}

#[test]
fn json_types_are_not_converted() {
    let check = ArgumentCheck::OneOf(BTreeSet::from([
        ArgumentValue::Integer(5),
        ArgumentValue::Boolean(true),
    ]));
    let r = rule(&["n"], check.clone(), false);
    assert!(mcp(&r, "deploy", r#"{"n":5}"#));
    assert!(mcp(&r, "deploy", r#"{"n":true}"#));
    for refused in [
        "\"5\"",
        "5.0",
        "6",
        "\"true\"",
        "false",
        "18446744073709551615",
    ] {
        assert!(
            !mcp(&r, "deploy", &format!("{{\"n\":{refused}}}")),
            "{refused}"
        );
    }
    let r = rule(&["n"], check, true);
    assert!(http(&r, "/deploy", Some("n=5")));
    assert!(http(&r, "/deploy", Some("n=true")));
    assert!(!http(&r, "/deploy", Some("n=05")));
    assert!(!http(&r, "/deploy", Some("n=false")));
}

#[test]
fn a_query_argument_must_appear_once_and_plainly() {
    let r = rule(&["env"], one_of(&["test", "a b"]), true);
    for allowed in ["env=test", "x=1&env=test&y", "%65nv=t%65st", "env=a%20b"] {
        assert!(http(&r, "/deploy", Some(allowed)), "{allowed}");
    }
    assert!(http(&r, "/status", Some("env=prod")), "another path");
    for refused in [
        "env=prod",
        "env",
        "env=",
        "env=test&env=prod",
        "env=test&env=test",
        "env=test&ENV=prod",
        "env=test&env[]=prod",
        "env=test&env%5B0%5D=prod",
        "env=test&+env=prod",
        "env=test;env=prod",
        "x=1;env=prod&env=test",
        "env=a+b",
        "env=%FF",
        "%FF=1&env=test",
        "",
    ] {
        assert!(!http(&r, "/deploy", Some(refused)), "{refused}");
    }
    assert!(!http(&r, "/deploy", None));
    let nested = rule(&["env", "x"], one_of(&["test"]), true);
    assert!(!http(&nested, "/deploy", Some("env=test")));
}

#[test]
fn patterns_stay_inside_what_they_name() {
    let m = |p: &str, v: &str| ArgumentPattern::parse(p).unwrap().matches(v);
    let host = "https://*.example.com/**";
    assert!(m(host, "https://api.example.com/v1/x?y=1"));
    assert!(m(host, "https://api.example.com/"));
    for refused in [
        "https://evil.com/.example.com/",
        "https://evil.com?.example.com/",
        "https://evil.com#.example.com/",
        "https://evil.com\\.example.com/",
        "https://u:p@evil.com:1.example.com/",
        "https://evil.com%2F.example.com/",
        "https://api.example.com",
        "https://api.example.com/\n",
        "https://api.example.com/a/../b",
        "https://api.example.com/a/%2E./b",
        "http://api.example.com/",
    ] {
        assert!(!m(host, refused), "{refused}");
    }
    assert!(m("acme/*", "acme/latch") && m("acme/*", "acme/"));
    assert!(!m("acme/*", "acme/..") && !m("acme/*", "acme/a/b"));
    assert!(!m("acme/**", "acme/../other") && !m("acme/**", "acme/.."));
    assert!(m("release-*-x", "release--x-x") && !m("release-*-x", "release-x"));
    assert!(m("a.c", "a.c") && !m("a.c", "abc") && !m("a.c", "a.cd"));
    assert!(m("**", "") && m("**", "é/ü"));
    assert_eq!(ArgumentPattern::parse(""), Err(ArgumentPatternError::Empty));
    assert_eq!(
        ArgumentPattern::parse("a***"),
        Err(ArgumentPatternError::Stars)
    );
}

#[test]
fn a_pattern_rule_takes_only_text() {
    let check = ArgumentCheck::Matches(BTreeSet::from([
        ArgumentPattern::parse("feature/*").unwrap()
    ]));
    let r = rule(&["branch"], check.clone(), false);
    assert!(mcp(&r, "deploy", r#"{"branch":"feature/x"}"#));
    assert!(!mcp(&r, "deploy", r#"{"branch":"main"}"#));
    assert!(!mcp(&r, "deploy", r#"{"branch":1}"#));
    let r = rule(&["branch"], check, true);
    assert!(http(&r, "/deploy", Some("branch=feature%2Fx")));
    assert!(!http(&r, "/deploy", Some("branch=main")));
}

#[test]
fn a_pattern_keeps_its_text() {
    assert_eq!(ArgumentPattern::parse("a/*").unwrap().as_str(), "a/*");
}

/// PHP puts `_` for a space, a dot and a `[` that stays open, and ends a name at a NUL.
#[test]
fn a_query_name_that_php_reads_as_the_argument_is_unclear() {
    for (argument, names) in [
        (
            "read_only",
            "read.only read%20only read+only read[only %20READ.only read.only[] read.only[0][x]",
        ),
        ("read.only", "read_only read%20only read[only %09Read.only"),
        ("read only", "read_only read.only"),
        ("a_b_c", "a[b.c a[b[c a.b[c"),
        ("env", "env%00 env%00x %20env%00[y] env[]%00 %09env env%09"),
        ("env\0x", "ENV%00x"),
        ("a.b[c.d]", "a_b[c.d] a%20B[c.d]"),
        ("a.Σ", "a_Σ"),
        ("env_", "env%20 env. env["),
    ] {
        let check = one_of(&["test"]);
        let rule = rule(&[argument], check, true);
        let once = format!("{}=test", argument.replace(' ', "%20").replace('\0', "%00"));
        assert!(http(&rule, "/deploy", Some(&once)), "{once}");
        for name in names.split(' ') {
            let query = format!("{name}=test");
            assert!(!http(&rule, "/deploy", Some(&query)), "{query}");
            let twice = format!("{once}&{name}=prod");
            assert!(!http(&rule, "/deploy", Some(&twice)), "{twice}");
        }
        for other in [
            "readonly",
            "read-only",
            "env.x",
            "x.env",
            "a[b]c",
            "a[b_c.d]",
            "a_b[c_d]",
            "x%00env",
        ] {
            let query = format!("{once}&{other}=prod");
            assert!(http(&rule, "/deploy", Some(&query)), "{query}");
        }
    }
}

/// The value is one the rule allows, so only the spelling is refused.
#[test]
fn an_allowed_query_value_is_refused_under_an_unclear_spelling() {
    let env = rule(&["env"], one_of(&["test", "a+b"]), true);
    assert!(http(&env, "/deploy", Some("env=test")));
    assert!(http(&env, "/deploy", Some("env=a%2Bb")));
    for query in ["env[]=test", "env[0]=test", "ENV=test", "env=a+b"] {
        assert!(!http(&env, "/deploy", Some(query)), "{query}");
    }
}
