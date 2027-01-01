#![allow(clippy::unwrap_used)]
use super::*;
use crate::custody::new_url::same_url;

const OLD: &str = "https://old.example/mcp";
const NEW: &str = "https://new.example/mcp";

/// A machine whose route `web` has a login saved for [`OLD`].
struct Here {
    _dir: tempfile::TempDir,
    paths: StatePaths,
    key: MasterKey,
    account: [u8; 16],
}

fn config(kind: &str, url: &str) -> String {
    format!("[routes.web]\nkind = \"{kind}\"\nurl = \"{url}\"\n")
}

impl Here {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_root(dir.path().join("s"), None);
        paths.ensure_dirs().unwrap();
        std::fs::write(&paths.config_file, config("oauth2", OLD)).unwrap();
        let key = MasterKey::generate().unwrap();
        let mut store = Store::open(&paths.db_file).unwrap();
        let account = store.upsert_account(&UpsertAccount {
            owner_id: store.ensure_local_owner(1).unwrap(),
            route_key: "web",
            kind: "oauth2",
            destination_origin: "https://old.example",
            issuer: None,
            token_origin: None,
            config_json: "{}",
            now_ms: 1,
        });
        let account = account.unwrap().id;
        let sealed = key.seal(&account, b"login").unwrap();
        store.replace_secret(account, &sealed, 1).unwrap();
        Self {
            _dir: dir,
            paths,
            key,
            account,
        }
    }

    /// Restores a bundle with the config `text` and no login. What it asks about.
    fn restore(&self, text: &str, replace: bool) -> Vec<NewUrl> {
        let bundle = LocalCloneBundle {
            version: 1,
            created_at_ms: 1,
            config_toml: text.to_owned(),
            presets: BTreeMap::new(),
            static_secrets: Vec::new(),
            oauth_routes: vec!["web".to_owned()],
            oauth_secrets: Vec::new(),
            transfers: HashMap::new(),
        };
        let report = apply_local_bundle(&self.paths, &self.key, &bundle, replace);
        report.unwrap().url_kept
    }

    fn url(&self) -> Option<String> {
        let config = UserConfig::load(&self.paths.config_file).unwrap();
        config.routes.get("web")?.url.clone()
    }
}

/// A login held for a move that was not confirmed can come back, and then goes to the route's URL.
#[test]
fn a_held_login_counts_as_saved() {
    let here = Here::new();
    let there = Destination {
        id: "there".to_owned(),
        hub_alias: None,
    };
    let mut store = Store::open(&here.paths.db_file).unwrap();
    store.fence(&[here.account], &there, 2).unwrap();
    assert!(store.get_secret(here.account).unwrap().is_none());
    assert_eq!(here.restore(&config("oauth2", NEW), false).len(), 1);
    assert_eq!(here.url().as_deref(), Some(OLD));
}

/// An import brings a URL and no login, as a bundle does.
#[test]
fn an_imported_url_is_asked_about() {
    let here = Here::new();
    let file = here.paths.root.join("mcporter.json");
    let import = |server: serde_json::Value| {
        let servers = serde_json::json!({"mcpServers": {"web": server}});
        std::fs::write(&file, servers.to_string()).unwrap();
        crate::import::import_mcporter(&here.paths, &file).unwrap()
    };
    let asked = |report: crate::import::ImportReport| {
        assert_eq!(report.imported, [""; 0]);
        assert_eq!(report.url_kept.len(), 1);
        assert_eq!(report.url_kept[0].offered, NEW);
    };
    let new = serde_json::json!({"baseUrl": NEW});
    asked(import(new.clone()));
    assert_eq!(here.url().as_deref(), Some(OLD));
    let store = Store::open(&here.paths.db_file).unwrap();
    let owner = store.ensure_local_owner(1).unwrap();
    let account = store.get_account(owner, "web").unwrap().unwrap();
    assert_eq!(account.destination_origin, "https://old.example");
    // Its own URL is no other one.
    let same = import(serde_json::json!({"baseUrl": OLD}));
    assert_eq!((same.imported.len(), same.url_kept.len()), (1, 0));

    let there = Destination {
        id: "there".to_owned(),
        hub_alias: None,
    };
    let mut store = Store::open(&here.paths.db_file).unwrap();
    store.fence(&[here.account], &there, 2).unwrap();
    asked(import(new.clone()));
    assert_eq!(here.url().as_deref(), Some(OLD));
    // Nor through a route with no URL at all.
    import(serde_json::json!({"command": "true"}));
    asked(import(new));
    assert_eq!(here.url(), None);
}

/// A route that was not taken is no more in use by default than before.
#[test]
fn a_refused_import_leaves_the_default_routes() {
    let other = "[routes.other]\nkind = \"http\"\nurl = \"https://other.example\"\n";
    // What is there, what an import that is refused `web` and brings `more` makes of it, and a yes.
    for (had, refused, yes) in [
        (
            &["other"][..],
            &["other", "more"][..],
            &["other", "more", "web"][..],
        ),
        (&["web"], &["web", "more"], &["web", "more"]),
        // All of them.
        (&[], &["more", "web"], &["more", "web"]),
    ] {
        let here = Here::new();
        let list = format!("[defaults]\nroutes = {had:?}\n");
        let text = config("oauth2", OLD) + other + &list;
        std::fs::write(&here.paths.config_file, text).unwrap();
        let defaults = || {
            let now = UserConfig::load(&here.paths.config_file).unwrap();
            now.defaults.routes
        };
        let file = here.paths.root.join("mcporter.json");
        let import = |servers: serde_json::Value| {
            let servers = serde_json::json!({ "mcpServers": servers });
            std::fs::write(&file, servers.to_string()).unwrap();
            crate::import::import_mcporter(&here.paths, &file).unwrap()
        };
        let web = serde_json::json!({"baseUrl": NEW});
        // On its own it changes nothing, and a yes to it leaves all of them all.
        let alone = import(serde_json::json!({"web": web})).url_kept.remove(0);
        assert_eq!(defaults(), had);
        if had.is_empty() {
            alone.take(&here.paths).unwrap();
            assert_eq!(defaults(), had);
            std::fs::write(&here.paths.config_file, config("oauth2", OLD) + other).unwrap();
        }
        let more = serde_json::json!({"baseUrl": "https://more.example"});
        let report = import(serde_json::json!({"web": web, "more": more}));
        assert_eq!(defaults(), refused);
        report.url_kept[0].take(&here.paths).unwrap();
        assert_eq!(defaults(), yes);
        assert_eq!(here.url().as_deref(), Some(NEW));
        if had.is_empty() {
            // `web` is in none of them once the config has lost it.
            std::fs::write(&here.paths.config_file, other).unwrap();
            let report = import(serde_json::json!({"web": web, "more": more}));
            assert_eq!(report.url_kept.len(), 1);
            assert_eq!(defaults(), ["more"]);
        }
    }
    // A restore adds none to a list that is there, so a yes to it doesn't either.
    let here = Here::new();
    let text = config("oauth2", OLD) + other + "[defaults]\nroutes = [\"other\"]\n";
    std::fs::write(&here.paths.config_file, text).unwrap();
    let new = here.restore(&config("oauth2", NEW), false).remove(0);
    new.take(&here.paths).unwrap();
    let now = UserConfig::load(&here.paths.config_file).unwrap();
    assert_eq!(now.defaults.routes, ["other"]);
}

/// Two bundles could else bring the new URL first and its use of the login after.
#[test]
fn a_new_url_is_asked_about_whatever_kind_it_comes_as() {
    let here = Here::new();
    let oidc = "[oidc_exchange.web]\nprovider = \"gcp\"\naudience = \"//iam.googleapis.com/x\"\ngrant = \"g\"\n";
    let with_oidc = config("http", NEW) + oidc;
    for text in [&config("http", NEW), &with_oidc, &config("oauth2", NEW)] {
        assert_eq!(here.restore(text, false).len(), 1, "{text}");
        assert_eq!(here.url().as_deref(), Some(OLD), "{text}");
    }
    // Nor through a route with no URL at all.
    let stdio = "[routes.web]\nkind = \"stdio\"\ncommand = \"true\"\n";
    assert_eq!(here.restore(stdio, false).len(), 0);
    assert_eq!(here.restore(&config("oauth2", NEW), false).len(), 1);
    assert_eq!(here.url(), None);
}

/// The store has only the origin the login was for, so another path there may be a new one.
#[test]
fn an_unknown_old_url_is_asked_about() {
    let here = Here::new();
    std::fs::write(&here.paths.config_file, "not toml").unwrap();
    let other_path = config("oauth2", "https://old.example/other");
    let kept = here.restore(&other_path, true);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].kept, "https://old.example");
    assert_eq!(here.url(), None);
}

#[test]
fn only_another_url_is_asked_about() {
    let same = [
        (OLD, OLD),
        ("https://old.example", "https://OLD.example:443/"),
        ("HTTP://old.example:80/a?b=c", "http://old.example/a?b=c"),
        ("not a url", "not a url"),
    ];
    for (own, offered) in same {
        assert!(same_url(own, offered), "{own} {offered}");
    }
    let other = [
        (OLD, NEW),
        (OLD, "https://old.example/mcp/"),
        (OLD, "https://old.example/MCP"),
        (OLD, "https://old.example/mcp?a=b"),
        (OLD, "https://old.example:8443/mcp"),
        (OLD, "http://old.example/mcp"),
        (OLD, "https://user@old.example/mcp"),
        ("not a url", OLD),
        ("not a url", "Not a url"),
    ];
    for (own, offered) in other {
        assert!(!same_url(own, offered), "{own} {offered}");
    }
}

/// A key sent as a login is refused, so its route comes without one.
#[test]
fn a_refused_key_brings_no_url_for_a_held_login() {
    let here = Here::new();
    let there = Destination {
        id: "there".to_owned(),
        hub_alias: None,
    };
    let mut store = Store::open(&here.paths.db_file).unwrap();
    store.fence(&[here.account], &there, 2).unwrap();
    std::fs::write(&here.paths.config_file, "").unwrap();
    let key = r#"{"value":"k","header_name":"authorization","header_prefix":""}"#;
    let bundle = LocalCloneBundle {
        version: 1,
        created_at_ms: 1,
        config_toml: config("oauth2", NEW),
        presets: BTreeMap::new(),
        static_secrets: Vec::new(),
        oauth_routes: vec!["web".to_owned()],
        oauth_secrets: vec![ClonedSecretEntry {
            route_key: "web".to_owned(),
            kind: "oauth2".to_owned(),
            destination_origin: "https://new.example".to_owned(),
            issuer: None,
            token_origin: None,
            config_json: "{}".to_owned(),
            secret_value: key.to_owned(),
        }],
        transfers: HashMap::from([("web".to_owned(), Uuid::now_v7())]),
    };
    let report = apply_local_bundle(&here.paths, &here.key, &bundle, false).unwrap();
    assert_eq!(report.url_kept.len(), 1, "{report:?}");
    assert_eq!(here.url(), None);
}

/// Taking a new URL waits for another command, and keeps what that one changed.
#[test]
fn a_yes_waits_for_a_command_that_changes_the_config() {
    let here = Here::new();
    let new = here.restore(&config("oauth2", NEW), false).remove(0);
    let lock = ConfigLock::take(&here.paths).unwrap();
    std::thread::scope(|scope| {
        let taking = scope.spawn(|| new.take(&here.paths));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!taking.is_finished(), "it did not wait");
        let other = "[routes.other]\nkind = \"http\"\nurl = \"https://other.example\"\n";
        std::fs::write(&here.paths.config_file, config("oauth2", OLD) + other).unwrap();
        drop(lock);
        taking.join().unwrap().unwrap();
    });
    assert_eq!(here.url().as_deref(), Some(NEW));
    let now = UserConfig::load(&here.paths.config_file).unwrap();
    assert!(now.routes.contains_key("other"));
}

fn api_key(route: &str) -> ClonedSecretEntry {
    ClonedSecretEntry {
        route_key: route.to_owned(),
        kind: "api-key".to_owned(),
        destination_origin: "https://new.example".to_owned(),
        issuer: None,
        token_origin: None,
        config_json: "{}".to_owned(),
        secret_value: r#"{"value":"k","header_name":"authorization","header_prefix":""}"#
            .to_owned(),
    }
}

/// The new URL is saved, and then the restore fails before the key that came with it is stored.
#[test]
fn a_held_login_does_not_come_back_with_a_new_url() {
    let here = Here::new();
    let there = Destination {
        id: "there".to_owned(),
        hub_alias: None,
    };
    let mut store = Store::open(&here.paths.db_file).unwrap();
    let held = store.fence(&[here.account], &there, 2).unwrap().remove(0);
    let bundle = LocalCloneBundle {
        version: 1,
        created_at_ms: 1,
        config_toml: config("api-key", NEW),
        // No file can have this name.
        presets: BTreeMap::from([("x\0.toml".to_owned(), String::new())]),
        static_secrets: vec![api_key("web")],
        oauth_routes: Vec::new(),
        oauth_secrets: Vec::new(),
        transfers: HashMap::new(),
    };
    let said = apply_local_bundle(&here.paths, &here.key, &bundle, false).unwrap_err();
    assert_eq!(here.url().as_deref(), Some(NEW));
    // The other machine answers that it did not take the login.
    let settled = store.settle_fence(here.account, held.transfer_id, Decision::Refused, 3);
    assert!(!settled.unwrap(), "the login was still held");
    assert!(store.get_secret(here.account).unwrap().is_none());
    for part in [
        "'web' has its new URL, but no key or login",
        "The login of 'web' held for a move is deleted too",
    ] {
        assert!(said.contains(part), "no {part} in: {said}");
    }
}

/// The person said yes to one URL, not to what the route has had since.
#[test]
fn a_yes_does_not_undo_a_change_made_meanwhile() {
    let here = Here::new();
    let new = here.restore(&config("oauth2", NEW), false).remove(0);
    let third = "https://third.example/mcp";
    std::fs::write(&here.paths.config_file, config("oauth2", third)).unwrap();
    let said = new.take(&here.paths).unwrap_err();
    assert_eq!(said, "route 'web' was changed meanwhile");
    assert_eq!(here.url().as_deref(), Some(third));
}
