#![allow(clippy::unwrap_used)]
use super::*;

fn tool(route: &str, name: &str, description: &str) -> NamespacedTool {
    NamespacedTool {
        route: route.into(),
        tool: name.into(),
        wire_name: format!("{route}__{name}"),
        description: Some(description.into()),
        input_schema: json!({"type":"object","properties":{"id":{"type":"string"}}}),
        annotations: None,
    }
}

fn compact(tools: Vec<NamespacedTool>) -> Catalog {
    Catalog::new(tools, true, false)
}

fn rows(catalog: &Catalog, args: Value) -> Vec<Value> {
    let Ok(Dispatch::Search(found)) = catalog.resolve(SEARCH, args, false, &catalog.changed())
    else {
        panic!("not a search")
    };
    serde_json::from_str(found["content"][0]["text"].as_str().unwrap()).unwrap()
}

fn names(catalog: &Catalog, query: &str) -> Vec<String> {
    rows(catalog, json!({"query":query}))
        .iter()
        .filter_map(|row| row["name"].as_str().map(str::to_owned))
        .collect()
}

#[test]
fn a_plain_question_finds_the_tool_it_describes() {
    let catalog = compact(vec![
        tool("git", "list_branches", "List branches in a repository"),
        tool("git", "create_issue", "Create an issue in a repository"),
        tool("git", "search_repositories", "Find a repository"),
        tool("mail", "send_message", "Send this message to a person"),
        tool("mail", "purge_caches", "Empty stored copies"),
        tool("db", "run_query", "Run SQL against a database"),
        tool("jar", "get_cookie", "Read one from the jar"),
        tool("git", "list_tags", "List tags"),
        tool("auth", "log_in", "Start a session"),
    ]);
    for (query, first) in [
        ("create an issue", "git__create_issue"),
        ("create issues", "git__create_issue"),
        ("branch", "git__list_branches"),
        ("what is in the cache", "mail__purge_caches"),
        ("queries", "db__run_query"),
        ("cookies", "jar__get_cookie"),
        ("this repository", "git__search_repositories"),
        // Two tools are named `list` and one `cookie`, so `cookie` says more.
        ("list cookies", "jar__get_cookie"),
        // `in` names a tool but is only filler here.
        ("in the database", "db__run_query"),
        ("ookie", "jar__get_cookie"),
    ] {
        assert_eq!(names(&catalog, query)[0], first, "{query}");
    }
    // Weak matches are left out once something fits well.
    assert_eq!(names(&catalog, "send message"), ["mail__send_message"]);
    assert_eq!(
        names(&catalog, "create an issue"),
        ["git__create_issue"],
        "only the filler word matches elsewhere"
    );
}

#[test]
fn the_first_five_matches_carry_a_schema_and_a_large_one_costs_no_row() {
    let mut tools: Vec<_> = (0..8)
        .map(|i| tool("real", &format!("page_{i}"), "A page"))
        .collect();
    let schemas = |tools: &[NamespacedTool]| -> Vec<bool> {
        rows(&compact(tools.to_vec()), json!({"query":"page"}))
            .iter()
            .map(|row| row.get("inputSchema").is_some())
            .collect()
    };
    let mut expected = [true, true, true, true, true, false, false, false];
    assert_eq!(schemas(&tools), expected);

    let fields: serde_json::Map<_, _> = (0..400)
        .map(|i| (format!("field_{i}"), json!({"type":"string"})))
        .collect();
    tools[1].input_schema = json!({"type":"object","properties":fields});
    expected[1] = false;
    assert_eq!(schemas(&tools), expected);
    let alone = rows(&compact(tools), json!({"query":"real__page_1"}));
    assert!(alone[0]["inputSchema"].is_object());
}

#[test]
fn pages_cover_every_tool_once_even_with_a_note() {
    let tools: Vec<_> = (0..150)
        .map(|i| tool("real", &format!("page_{i:03}"), &"long text ".repeat(20)))
        .collect();
    let catalog = Catalog::renew(None, tools, vec!["slow".into()], true, false);
    let mut seen = Vec::new();
    let mut offset = Some(0);
    while let Some(at) = offset {
        let page = rows(&catalog, json!({"offset":at}));
        assert_eq!(page[0]["unavailable"].is_array(), at == 0);
        seen.extend(
            page.iter()
                .filter_map(|r| r["name"].as_str().map(str::to_owned)),
        );
        offset = page.last().unwrap()["nextOffset"].as_u64();
    }
    assert_eq!(seen.len(), 150);
    seen.dedup();
    assert_eq!(seen.len(), 150);

    // A later page counts from the view its first page came from.
    let search = |args: Value| starts_search(&json!({"name":SEARCH,"arguments":args}));
    assert!(search(json!({"query":"page"})) && search(json!({"offset":0})));
    assert!(!search(json!({"offset":40})));
}

#[test]
fn a_route_that_stops_answering_keeps_its_tools_and_is_named() {
    let first = compact(vec![
        tool("busy", "get_page", "A page"),
        tool("ok", "ping", ""),
    ]);
    let missing = vec!["busy".to_owned(), "slow".to_owned()];
    let next = Catalog::renew(
        Some(&first),
        vec![tool("ok", "ping", "")],
        missing,
        true,
        false,
    );
    let found = rows(&next, json!({"query":"page"}));
    assert_eq!(found[0]["unavailable"], json!(["busy", "slow"]));
    assert_eq!(found[1]["name"], "busy__get_page");
    assert!(next.instructions().contains("Routes: busy, ok, slow."));
    let none = rows(&next, json!({"query":"zebra"}));
    assert_eq!(none[0]["routes"], json!(["busy", "ok", "slow"]));
    // Once it answers again, what it lists is the truth.
    let last = Catalog::renew(
        Some(&next),
        vec![tool("ok", "ping", "")],
        vec![],
        true,
        false,
    );
    assert!(names(&last, "page").is_empty());
}

#[test]
fn search_is_offered_while_every_route_is_starting() {
    for compact in [true, false] {
        let waiting = Catalog::renew(None, vec![], vec!["slow".into()], compact, false);
        assert_eq!(waiting.listed.len(), 1);
        assert_eq!(waiting.listed[0]["name"], SEARCH);
        assert!(waiting.instructions().contains("slow"));
    }
    assert!(Catalog::new(vec![], false, false).listed.is_empty());
}

#[test]
fn a_changed_tool_is_refused_until_a_search_shows_its_schema() {
    let call = json!({"tool":"real__get_page","arguments":{}});
    let refused = |catalog: &Catalog| matches!(catalog.resolve(WRITE, call.clone(), false, &catalog.changed()), Err(why) if why == CHANGED);
    let others = || (0..6).map(|i| tool("real", &format!("other_{i}"), "Other"));
    let old = compact(others().chain([tool("real", "get_page", "")]).collect());
    let mut page = tool("real", "get_page", "");
    page.input_schema["properties"]["url"] = json!({"type":"string"});
    let tools: Vec<_> = others().chain([page]).collect();
    let fresh = Catalog::renew(Some(&old), tools.clone(), vec![], true, false);
    assert!(!refused(&old) && refused(&fresh));
    // Neither another search nor browsing shows the new schema.
    names(&fresh, "other");
    rows(&fresh, json!({}));
    // The refusal outlives another refresh.
    let fresh = Catalog::renew(Some(&fresh), tools, vec![], true, false);
    assert!(refused(&fresh));
    // A call that arrived before the search answered is still refused.
    let earlier = fresh.changed();
    names(&fresh, "page");
    assert!(!refused(&fresh));
    assert!(fresh.resolve(WRITE, call.clone(), false, &earlier).is_err());
}
