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

/// Rows of a search, and the definitions it delivers.
fn search(catalog: &Catalog, args: Value) -> (Vec<Value>, Seen) {
    let Ok(Dispatch::Search(found, seen)) = catalog.resolve(SEARCH, args, false, &Seen::new())
    else {
        panic!("not a search")
    };
    let text = found["content"][0]["text"].as_str().unwrap();
    assert!(crate::mcp_serve::limit::bound(&mut json!({"result":found})));
    (serde_json::from_str(text).unwrap(), seen)
}

fn rows(catalog: &Catalog, args: Value) -> Vec<Value> {
    search(catalog, args).0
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
    for large in [0, 1] {
        let mut tools = tools.clone();
        tools[large].input_schema = json!({"type":"object","properties":fields});
        expected = [true, true, true, true, true, false, false, false];
        expected[large] = false;
        assert_eq!(schemas(&tools), expected);
    }
    tools[1].input_schema = json!({"type":"object","properties":fields});
    let alone = rows(&compact(tools), json!({"query":"real__page_1"}));
    assert!(alone[0]["inputSchema"].is_object());
}

#[test]
fn pages_cover_every_tool_once_even_with_a_note() {
    let tools: Vec<_> = (0..150)
        .map(|i| tool("real", &format!("page_{i:03}"), &"long text ".repeat(20)))
        .collect();
    let catalog = Catalog::renew(None, tools, vec!["slow".into()], true, &Surface::default());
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
        &Surface::default(),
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
        &Surface::default(),
    );
    assert!(names(&last, "page").is_empty());
}

#[test]
fn search_is_offered_while_every_route_is_starting() {
    for compact in [true, false] {
        let waiting = Catalog::renew(
            None,
            vec![],
            vec!["slow".into()],
            compact,
            &Surface::default(),
        );
        assert_eq!(waiting.listed.len(), 1);
        assert_eq!(waiting.listed[0]["name"], SEARCH);
        assert!(waiting.instructions().contains("slow"));
    }
    assert!(Catalog::new(vec![], false, false).listed.is_empty());
}

#[test]
fn a_tool_that_differs_from_what_the_client_received_is_refused() {
    let call = json!({"tool":"real__get_page","arguments":{}});
    let refused = |catalog: &Catalog, seen: &Seen| matches!(catalog.resolve(WRITE, call.clone(), false, seen), Err(why) if why == CHANGED);
    let others = || (0..6).map(|i| tool("real", &format!("other_{i}"), "Other"));
    let old = compact(others().chain([tool("real", "get_page", "")]).collect());
    let seen = search(&old, json!({"query":"real__get_page"})).1;
    assert_eq!(seen.len(), 1);
    assert!(!refused(&old, &seen));

    // It goes away, then comes back different.
    let gone = Catalog::renew(
        Some(&old),
        others().collect(),
        vec![],
        true,
        &Surface::default(),
    );
    let mut page = tool("real", "get_page", "");
    page.input_schema["properties"]["url"] = json!({"type":"string"});
    let tools: Vec<_> = others().chain([page]).collect();
    let back = Catalog::renew(Some(&gone), tools, vec![], true, &Surface::default());
    assert!(refused(&back, &seen));
    // Browsing shows no schema, so it settles nothing.
    assert!(search(&back, json!({})).1.is_empty());
    let shown = search(&back, json!({"query":"real__get_page"})).1;
    assert!(!refused(&back, &shown));

    // Listed directly, `tools/list` is what delivers definitions.
    let direct = Catalog::new(vec![tool("a", "b", "")], false, false);
    assert!(direct.listing().contains_key("a__b"));
    assert!(back.listing().is_empty());
}

#[test]
fn a_page_never_continues_in_another_catalog() {
    let tools = |from: usize| -> Vec<_> {
        (from..150)
            .map(|i| tool("real", &format!("page_{i:03}"), &"long text ".repeat(20)))
            .collect()
    };
    let first = compact(tools(1));
    let next = rows(&first, json!({})).last().unwrap()["nextOffset"].clone();
    let page = |catalog: &Catalog, offset: &Value| {
        catalog
            .resolve(SEARCH, json!({"offset":offset}), false, &Seen::new())
            .map(|_| ())
    };
    let same = Catalog::renew(Some(&first), tools(1), vec![], true, &Surface::default());
    page(&same, &next).unwrap();
    let changed = Catalog::renew(Some(&same), tools(0), vec![], true, &Surface::default());
    assert!(page(&changed, &next).unwrap_err().contains("Search again"));
    let next = rows(&changed, json!({})).last().unwrap()["nextOffset"].clone();
    page(&changed, &next).unwrap();
    // A whole number written as a float is the same place.
    let float = json!(next.as_f64().unwrap());
    page(&changed, &float).unwrap();
    assert!(page(&first, &float).is_err());
    assert!(!starts_search(
        &json!({"name":SEARCH,"arguments":{"offset":45.0}})
    ));
    assert!(page(&first, &next).is_err());
}

#[test]
fn one_tool_with_a_large_schema_and_description_arrives_whole() {
    let mut large = tool("real", "large", &"\u{1f600}\"".repeat(2_000));
    let fields: serde_json::Map<_, _> = (0..440)
        .map(|i| (format!("field_{i}"), json!({"type":"string"})))
        .collect();
    large.input_schema = json!({"type":"object","properties":fields});
    // `search` checks that the reply was not cut. Nor is it with many silent routes to name.
    let silent = (0..200)
        .map(|i| format!("{i:03}{}", "r".repeat(61)))
        .collect();
    let catalog = Catalog::renew(None, vec![large], silent, true, &Surface::default());
    let (mut found, seen) = search(&catalog, json!({"query":"real__large"}));
    let note = found.remove(0);
    assert_eq!(note["unavailable"][20], "and 180 more");
    assert_eq!(
        found[0]["inputSchema"]["properties"]
            .as_object()
            .unwrap()
            .len(),
        440
    );
    assert!(found[0]["description"].as_str().unwrap().len() > 500);
    assert_eq!(seen.len(), 1);
}

#[test]
fn an_exact_name_wins_over_the_same_name_in_another_case() {
    let catalog = compact(vec![
        tool("real", "getItem", ""),
        tool("real", "getitem", ""),
        tool("real", "find_post", ""),
    ]);
    assert_eq!(names(&catalog, "real__getitem"), ["real__getitem"]);
    assert_eq!(names(&catalog, "real__getItem"), ["real__getItem"]);
    assert_eq!(names(&catalog, "REAL__GETITEM").len(), 2);
    assert_eq!(names(&catalog, "findPost")[0], "real__find_post");
}

#[test]
fn a_short_name_that_comes_to_mean_another_tool_is_refused() {
    let direct = |route: &str, name: &str| Catalog::new(vec![tool(route, name, "")], false, false);
    let old = direct("foo_bar", "get");
    let new = direct("bar", "get_foo");
    assert_eq!(old.listed[0]["name"], new.listed[0]["name"]);
    let call = |catalog: &Catalog, seen: &Seen| {
        catalog
            .resolve("get_foo_bar", json!({}), false, seen)
            .map(|_| ())
    };
    call(&old, &old.listing()).unwrap();
    assert_eq!(call(&new, &old.listing()).unwrap_err(), CHANGED);
    let mut seen = old.listing();
    seen.extend(new.listing());
    call(&new, &seen).unwrap();
}

/// Tools that no longer fit the direct list keep the names a client was shown before a switch.
#[test]
fn a_client_shown_a_direct_list_keeps_its_names_as_tools_are_added() {
    let tools: Vec<_> = (0..30)
        .map(|i| tool("real", &format!("page_{i}"), ""))
        .collect();
    assert!(Catalog::renew(None, tools.clone(), vec![], false, &Surface::default()).compact);
    let catalog = Catalog::renew(None, tools, vec![], Layout::Direct, &Surface::default());
    assert!(!catalog.compact);
    let seen = catalog.listing();
    assert!(
        catalog
            .resolve("page_1_real", json!({}), false, &seen)
            .is_ok()
    );
}
