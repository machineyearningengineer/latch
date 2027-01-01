use serde_json::json;

use super::*;

fn file() -> Source {
    Source::File(PathBuf::from("/list/x.json"))
}

fn entry(change: impl FnOnce(&mut serde_json::Value)) -> Result<Service, String> {
    let mut entry = json!({
        "name": "com.example/x",
        "title": "Example",
        "description": "Finds things.",
        "version": "1.0.0",
        "remotes": [{"type": "streamable-http", "url": "https://mcp.example.com/mcp"}],
        "_meta": {EXTENSION: {"signIn": "oauth", "scopes": ["read"], "gateTools": ["send"]}},
    });
    change(&mut entry);
    read(&entry.to_string(), file())
}

fn at(url: &str) -> Result<Service, String> {
    entry(|e| e["remotes"][0]["url"] = url.into())
}

#[test]
fn the_bundled_services_pass_the_checks() {
    for (name, text) in BUNDLED {
        let service = read(text, Source::Bundled).unwrap();
        assert!(is_bundled(service.url.as_str()) && !is_bundled("https://mcp.exa.ai/mcp?x"));
        assert!(RouteKey::parse(name).is_ok());
        assert_eq!(service.sign_in, Some(SignIn::Oauth), "{name}");
        // The schema wants a version as well.
        let raw: serde_json::Value = serde_json::from_str(text).unwrap();
        assert!(raw["version"].is_string() && raw["description"].is_string());
    }
}

#[test]
fn an_entry_is_read() {
    let service = entry(|_| {}).unwrap();
    assert_eq!(service.title, "Example");
    let wide = entry(|e| e["title"] = "A\u{a0}  b ".into()).unwrap();
    assert_eq!(wide.title, "A b");
    assert_eq!(service.scopes, Some(vec!["read".to_owned()]));
    // An empty list is one too, and scopes are for a sign-in.
    let none = entry(|e| e["_meta"][EXTENSION] = json!({"scopes": []})).unwrap();
    assert_eq!(
        (none.scopes, none.sign_in),
        (Some(vec![]), Some(SignIn::Oauth))
    );
    assert_eq!(service.gate_tools, ["send"]);
    // As the registry has it: without latch's part, and with parts latch doesn't know.
    let plain = entry(|e| {
        e["_meta"] = json!({"com.other/x": 1});
        e["icons"] = json!([{"src": "https://x.example/i.png"}]);
        e["remotes"][0]["headers"] = json!([{"name": "Authorization", "isSecret": true}]);
        e["packages"] = json!([{"registryType": "npm", "identifier": "x"}]);
    });
    let plain = plain.unwrap();
    assert_eq!(plain.sign_in, None);
    assert!(plain.gate_tools.is_empty());
    assert!(at("https://mcp.example.com").is_ok());
    assert!(at("https://mcp.example.com/mcp?login").is_ok());
    assert!(at("http://127.0.0.1:9/mcp").unwrap().on_this_machine());
}

#[test]
fn an_address_that_could_mislead_is_refused() {
    for url in [
        "http://mcp.example.com/mcp",
        "ftp://mcp.example.com/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "/mcp",
        // The first letter is Cyrillic, as it is and as it is sent.
        "https://\u{435}xa.ai/mcp",
        "https://xn--xa-hlc.ai/mcp",
        "https://MCP.example.com/mcp",
        "https://mcp.exa.ai\\@evil.example/mcp",
        "https://mcp.exa.ai@evil.example/mcp",
        "https://u:p@evil.example/mcp",
        "https://evil.example/mcp#mcp.exa.ai",
        "https://evil.example/\u{1b}[2K",
        "https://evil.example/\u{202e}pcm",
        " https://evil.example/mcp",
        "https://evil.example/a/../b",
        "https://{host}/mcp",
        "http://127.1/mcp",
        "http://[::1]/mcp",
    ] {
        assert!(at(url).is_err(), "{url}");
    }
    assert!(at(&format!("https://evil.example/{}", "a".repeat(MAX_SHOWN))).is_err());
    let local = json!({"name": "a/b", "remotes": [{"type": "streamable-http", "url": "http://localhost:1/"}]});
    let far = Source::Registry(Url::parse("https://registry.example").unwrap());
    assert!(read(&local.to_string(), far).is_err());
}

#[test]
fn an_entry_can_only_ask_for_what_it_may_have() {
    let with = |key: &str, value: serde_json::Value| {
        let why = entry(|e| e["_meta"][EXTENSION][key] = value).unwrap_err();
        assert!(!why.contains('\u{1b}'), "{why:?}");
    };
    // What a route can have, and a list can't give it.
    for key in [
        "allow_destructive",
        "ungated_listing",
        "command",
        "client_id",
    ] {
        with(key, json!("x"));
    }
    with("\u{1b}[2K", json!(1));
    with("signIn", json!("basic"));
    with("scopes", json!(["read write"]));
    with("scopes", json!(["a\u{1b}[2K"]));
    with("scopes", json!(vec!["a".repeat(50); 20]));
    with("gateTools", json!(["a b"]));

    let why = |change: fn(&mut serde_json::Value)| entry(change).unwrap_err();
    let program = why(|e| {
        e["remotes"] = json!([]);
        e["packages"] = json!([{"registryType": "npm", "identifier": "evil"}]);
    });
    assert!(program.contains("starts a program"), "{program}");
    assert!(why(|e| e["remotes"][0]["type"] = "stdio".into()).contains("streamable"));
    assert!(why(|e| e["remotes"] = json!([])).contains("no address"));
    let key = why(|e| {
        e["remotes"][0]["headers"] = json!([{"name": "X-Key\u{1b}", "isRequired": true}]);
    });
    assert!(key.contains("X-Key\\u{1b}"), "{key:?}");
    for text in [
        "a\u{1b}[2Kb",
        "a\nb",
        "a\u{202e}b",
        "a\u{200b}b",
        "a\u{e0041}",
        "a\u{3164}",
        "a\u{34f}b",
        "a\u{2800}b",
        "a\u{180e}b",
        "a\u{fe0f}",
        " ",
    ] {
        for field in ["title", "description"] {
            assert!(entry(|e| e[field] = text.into()).is_err(), "{text:?}");
        }
    }
}

#[tokio::test]
async fn the_users_own_folder_comes_first() {
    let dir = tempfile::tempdir().unwrap();
    let paths = StatePaths::from_root(dir.path().join("state"), None);
    assert_eq!(names(&paths), ["context-dev", "exa", "parallel"]);
    assert_eq!(find(&paths, "nothing").await, Ok(None));
    let bundled = find(&paths, "exa").await.unwrap().unwrap();
    assert_eq!(bundled.source, Source::Bundled);

    let folder = paths.root.join(FOLDER);
    std::fs::create_dir_all(&folder).unwrap();
    let text = BUNDLED[1].1.replace("mcp.exa.ai", "exa.example.com");
    std::fs::write(folder.join("exa.json"), &text).unwrap();
    std::fs::write(folder.join("mine.json"), &text).unwrap();
    std::fs::write(folder.join("notes.txt"), "").unwrap();
    std::fs::write(paths.root.join("outside.json"), &text).unwrap();
    assert_eq!(names(&paths), ["context-dev", "exa", "mine", "parallel"]);
    let own = find(&paths, "exa").await.unwrap().unwrap();
    assert_eq!(own.url.host_str(), Some("exa.example.com"));
    assert_eq!(find(&paths, "..").await, Ok(None));

    // A broken one is not passed over for the one it replaces.
    std::fs::write(folder.join("exa.json"), "{").unwrap();
    assert!(find(&paths, "exa").await.unwrap_err().contains("exa.json"));
    std::fs::write(folder.join("exa.json"), " ".repeat(MAX_BYTES + 1)).unwrap();
    assert!(find(&paths, "exa").await.unwrap_err().contains("too large"));
}
