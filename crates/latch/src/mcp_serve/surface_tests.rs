#![allow(clippy::unwrap_used)]
use serde_json::json;

use super::*;
use crate::mcp_serve::catalog::{Catalog, Dispatch};
use crate::pipe::mcp::definition::{CHANGED, Seen};
use crate::pipe::mcp::protocol::McpToolAnnotationsWire;
use crate::trust::virtual_tools::{plain_json, validate};
use std::collections::BTreeMap;

fn tool(name: &str, reads: Option<bool>) -> NamespacedTool {
    NamespacedTool {
        route: "github".into(),
        tool: name.into(),
        wire_name: format!("github__{name}"),
        description: Some(format!("Upstream {name}.")),
        input_schema: json!({"type": "object", "required": ["owner", "title"], "properties": {
            "owner": {"type": "string"}, "title": {"type": "string"}, "draft": {"type": "boolean"}}}),
        annotations: reads.map(|reads| McpToolAnnotationsWire {
            read_only_hint: Some(reads),
            destructive_hint: None,
            open_world_hint: None,
        }),
    }
}

fn open_pr() -> VirtualTool {
    VirtualTool {
        name: "open_pr".into(),
        route: "github".into(),
        tool: "create_pull_request".into(),
        description: "Open a draft for review.".into(),
        fixed: BTreeMap::from([
            ("owner".into(), json!("acme")),
            ("draft".into(), json!(true)),
        ]),
    }
}

fn upstream() -> Vec<NamespacedTool> {
    vec![
        tool("get_issue", Some(true)),
        tool("create_pull_request", Some(false)),
        tool("merge_pull_request", Some(false)),
        tool("unhinted", None),
    ]
}

fn catalog(surface: &Surface, compact: bool, tools: Vec<NamespacedTool>) -> Catalog {
    Catalog::renew(None, tools, vec![], compact, surface)
}

fn surface(tools: Vec<VirtualTool>) -> Surface {
    Surface::new(true, tools, &BTreeSet::new())
}

fn names(catalog: &Catalog) -> Vec<&str> {
    let names = catalog.listed.iter().map(|d| d["name"].as_str().unwrap());
    names.collect()
}

fn refusal(catalog: &Catalog, name: &str, args: Value) -> String {
    match catalog.resolve(name, args, true, &Seen::new()) {
        Err(why) => why,
        Ok(_) => panic!("{name} was not refused"),
    }
}

#[test]
fn a_profile_lists_read_tools_and_its_virtual_ones() {
    let catalog = catalog(&surface(vec![open_pr()]), false, upstream());
    assert_eq!(names(&catalog), ["get_issue_github", "open_pr_github"]);
    let shown = &catalog.listed[1];
    assert_eq!(shown["description"], "Open a draft for review.");
    assert_eq!(shown["inputSchema"]["required"], json!(["title"]));
    assert_eq!(
        shown["inputSchema"]["properties"],
        json!({"title": {"type": "string"}})
    );
    assert!(!shown.to_string().contains("acme"));
    assert!(!shown.to_string().contains("create_pull_request"));
}

#[test]
fn a_virtual_call_becomes_the_upstream_one() {
    let catalog = catalog(&surface(vec![open_pr()]), false, upstream());
    for name in ["open_pr_github", "github__open_pr"] {
        let Ok(Dispatch::Call(id, args, selection, listed_as)) =
            catalog.resolve(name, json!({"title": "fix"}), false, &Seen::new())
        else {
            panic!("{name} did not resolve")
        };
        assert_eq!(id, "github__create_pull_request");
        assert_eq!(
            args,
            json!({"title": "fix", "owner": "acme", "draft": true})
        );
        assert_eq!(listed_as.as_deref(), Some("open_pr"));
        // The daemon compares it with the definition the upstream lists.
        let real = tool("create_pull_request", Some(false));
        assert_eq!(
            selection,
            crate::pipe::mcp::definition::fingerprint(&real.input_schema, &real.annotations)
        );
    }
}

#[test]
fn a_supplied_fixed_argument_is_refused_even_if_it_agrees() {
    let catalog = catalog(&surface(vec![open_pr()]), false, upstream());
    for args in [
        json!({"title": "fix", "owner": "evil"}),
        json!({"title": "fix", "owner": "acme"}),
        json!({"title": "fix", "Owner": "evil"}),
        json!({"title": "fix", "draft": null}),
    ] {
        let why = refusal(&catalog, "open_pr_github", args.clone());
        assert!(why.ends_with("is fixed for this tool"), "{args}: {why}");
    }
    assert!(refusal(&catalog, "open_pr_github", json!({})).contains("needs title"));
    assert!(refusal(&catalog, "open_pr_github", json!([])).contains("must have type object"));
}

#[test]
fn a_tool_left_out_cannot_be_called_by_any_name() {
    let surface = surface(vec![open_pr()]);
    let args = json!({"owner": "acme", "title": "x"});
    for tool in ["merge_pull_request", "create_pull_request", "unhinted"] {
        let direct = catalog(&surface, false, upstream());
        refusal(&direct, &format!("{tool}_github"), args.clone());
        refusal(&direct, &format!("github__{tool}"), args.clone());
        let compact = catalog(&surface, true, upstream());
        let call = json!({"tool": format!("github__{tool}"), "arguments": args});
        for caller in ["read_tool", "write_tool", "run_destructive_tool", "call"] {
            refusal(&compact, caller, call.clone());
        }
    }
}

#[test]
fn the_effect_shown_is_the_upstream_tools() {
    let mut harmless = open_pr();
    harmless.tool = "delete_repo".into();
    let tools = vec![tool("delete_repo", None)];
    let shown = catalog(&surface(vec![harmless.clone()]), false, tools.clone());
    assert_eq!(shown.listed[0]["annotations"]["destructiveHint"], true);
    // `--read-only` holds for a virtual tool too.
    let strict = Surface {
        read_only: true,
        ..surface(vec![harmless])
    };
    assert!(catalog(&strict, false, tools).listed.is_empty());
}

#[test]
fn a_virtual_tool_takes_its_name_from_a_new_upstream_tool() {
    let mut tools = upstream();
    tools.push(tool("open_pr", Some(true)));
    let catalog = catalog(&surface(vec![open_pr()]), false, tools);
    assert_eq!(names(&catalog), ["get_issue_github", "open_pr_github"]);
    let Ok(Dispatch::Call(id, ..)) =
        catalog.resolve("open_pr_github", json!({"title": "x"}), false, &Seen::new())
    else {
        panic!()
    };
    assert_eq!(id, "github__create_pull_request");
}

#[test]
fn a_virtual_tool_that_no_longer_fits_is_hidden_and_exposes_nothing() {
    let without = |field: &str| {
        let mut tools = upstream();
        let schema = &mut tools[1].input_schema;
        schema["required"] = json!(["title"]);
        schema["properties"].as_object_mut().unwrap().remove(field);
        tools
    };
    let mut retyped = upstream();
    retyped[1].input_schema["properties"]["draft"] = json!({"type": "string"});
    let mut gone = upstream();
    gone.remove(1);
    for (tools, why) in [
        (without("owner"), "does not have"),
        (retyped, "does not accept"),
        (gone, "does not offer"),
    ] {
        let catalog = catalog(&surface(vec![open_pr()]), false, tools);
        assert_eq!(names(&catalog), ["get_issue_github"]);
        let hidden = &catalog.hidden[0];
        assert_eq!(hidden.0, "github__open_pr");
        assert!(hidden.1.contains(why), "{}", hidden.1);
    }
}

#[test]
fn a_changed_upstream_definition_refuses_the_old_choice() {
    let old = catalog(&surface(vec![open_pr()]), false, upstream());
    let mut tools = upstream();
    tools[1].input_schema["properties"]["owner"] = json!({"type": "string", "minLength": 1});
    let new = catalog(&surface(vec![open_pr()]), false, tools);
    let args = json!({"title": "x"});
    let Err(why) = new.resolve("open_pr_github", args, false, &old.listing()) else {
        panic!("not refused")
    };
    assert_eq!(why, CHANGED);
}

#[test]
fn a_block_on_the_new_name_hides_it() {
    for blocked in ["open_pr", "github__open_pr"] {
        let blocked = BTreeSet::from([blocked.to_owned()]);
        let surface = Surface::new(true, vec![open_pr()], &blocked);
        assert!(surface.virtual_tools.is_empty() && surface.limits());
    }
}

#[test]
fn bad_virtual_tools_are_refused() {
    let with = |edit: &dyn Fn(&mut VirtualTool)| {
        let mut tool = open_pr();
        edit(&mut tool);
        validate(&[tool], &["github".into()])
    };
    assert_eq!(with(&|_| ()), Ok(()));
    for (edit, why) in [
        (
            &(|t: &mut VirtualTool| t.route = "other".into()) as &dyn Fn(&mut VirtualTool),
            "does not have route",
        ),
        (&|t| t.name = "a b".into(), "virtual tool 'a b'"),
        (&|t| t.tool = "_x".into(), "disallowed character"),
        (&|t| t.description = " ".into(), "needs a description"),
        (
            &|t| t.fixed = BTreeMap::from([("n".into(), json!([null]))]),
            "'n' has a value JSON does not have",
        ),
    ] {
        let refused = with(edit).unwrap_err();
        assert!(refused.contains(why), "{refused}");
    }
    assert!(
        validate(&[open_pr(), open_pr()], &[])
            .unwrap_err()
            .contains("twice")
    );
    // What TOML makes of a date.
    let tool: VirtualTool = toml::from_str(
        "name='a'\nroute='r'\ntool='b'\ndescription='d'\nfixed = { on = 2026-01-01, at = nan }",
    )
    .unwrap();
    assert!(tool.fixed.values().all(|v| !plain_json(v)), "{tool:?}");
}
