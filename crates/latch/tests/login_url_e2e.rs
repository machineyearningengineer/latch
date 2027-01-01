//! A sign-in can take minutes. Its login is stored only if the route still has the URL it was for.
#![allow(clippy::unwrap_used)]

use std::fs::{File, TryLockError};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use latch::add::{AddApiKeySpec, add_api_key_route};
use latch::config::UserConfig;
use latch::store::Store;

#[path = "support/oauth_provider.rs"]
mod oauth_provider;
use oauth_provider::{CLIENT, Machine, Rules, provider, resource, static_client};

const NOT_STORED: &str = "OAuth error: the login was not stored: ";

/// An import can give the route another URL while the sign-in waits for the person: nothing is saved
/// for the route yet, so it has nothing to ask about.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_is_not_stored_for_a_url_it_was_not_made_for() {
    let provider = provider(Rules::default()).await;
    let mut machine = Machine::new(&resource(&provider), static_client());
    // As the store has it until a command reads an edit by hand.
    machine.account.kind = "http".to_owned();
    machine.account.destination_origin = "https://old.example".to_owned();
    let import = |url: &str| {
        let servers = serde_json::json!({"mcpServers": {"google": {
            "baseUrl": url, "auth": "oauth", "oauthClientId": CLIENT,
        }}});
        let (paths, file) = (machine.paths.clone(), machine.dir.join("mcporter.json"));
        move || {
            std::fs::write(&file, servers.to_string()).unwrap();
            let report = latch::import::import_mcporter(&paths, &file).unwrap();
            assert_eq!(report.imported, ["google"]);
        }
    };
    let said = machine.login_while(&provider, import("https://new.example/mcp"));
    let said = said.await;
    assert!(machine.tokens().is_none(), "stored for the new URL");
    let said = said.unwrap_err().to_string();
    assert!(
        said.contains(&format!("{NOT_STORED}the URL of 'google' changed")),
        "{said}"
    );

    let file = machine.paths.config_file.clone();
    let broken = move || std::fs::write(&file, "key = \"hush\" oops").unwrap();
    let said = machine.login_while(&provider, broken).await.unwrap_err();
    assert!(machine.tokens().is_none());
    let said = said.to_string();
    assert!(
        said.contains(&format!("{NOT_STORED}the config can't be read. Correct "))
            && !said.contains("hush"),
        "{said}"
    );

    // The same URL is no change, however it is written.
    std::fs::remove_file(&machine.paths.config_file).unwrap();
    let same = machine.resource.replace("http://", "HTTP://");
    machine.login_while(&provider, import(&same)).await.unwrap();
    assert!(machine.tokens().is_some());
    // What the import changed stays: the next one compares with it.
    let config = UserConfig::load(&machine.paths.config_file).unwrap();
    let store = Store::open(&machine.paths.db_file).unwrap();
    let row = store.get_account(machine.account.owner_id, "google");
    let row = row.unwrap().unwrap();
    let route = serde_json::to_string(&config.routes["google"]).unwrap();
    assert!(route.contains(&same), "{route}");
    assert_eq!(row.config_json, route);
    assert_eq!(row.kind, "oauth2");
    assert_eq!(row.destination_origin, provider.url);
    assert_eq!(row.issuer, Some(provider.url.clone()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_does_not_replace_a_key_added_meanwhile() {
    let provider = provider(Rules::default()).await;
    let machine = Machine::new(&resource(&provider), static_client());
    let (paths, key) = (machine.paths.clone(), machine.key.clone());
    let spec = AddApiKeySpec {
        route_key: "google".to_owned(),
        url: Some(machine.resource.clone()),
        preset: None,
        header_name: None,
        header_prefix: None,
    };
    let add = move || add_api_key_route(&paths, &key, &spec, "added".to_owned().into()).unwrap();
    let said = machine.login_while(&provider, add).await;
    let said = said.unwrap_err().to_string();
    assert!(
        said.contains(&format!("{NOT_STORED}'google' stopped using OAuth")),
        "{said}"
    );
    assert!(
        said.ends_with("set its kind to \"oauth2\", then log in again"),
        "{said}"
    );
    let store = Store::open(&machine.paths.db_file).unwrap();
    let stored = store.get_secret(machine.account.id).unwrap().unwrap();
    let stored = machine.key.unseal(&machine.account.id, &stored.ciphertext);
    let stored = String::from_utf8(stored.unwrap().as_slice().to_vec()).unwrap();
    assert!(stored.contains("added"), "{stored}");
}

/// The command a person runs, not only what it calls.
// Linux only: on a Mac nothing but `LATCH_NO_OPEN` would keep it out of the browser of whoever
// runs the test.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn the_login_command_checks_the_url_again() {
    use latch::custody::AuthPrompt as _;
    use oauth_provider::Approves;
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader};

    let provider = provider(Rules::default()).await;
    let app = latch_kernel::brand::APP_NAME.to_ascii_uppercase();
    for moves in [true, false] {
        let machine = Machine::new(&resource(&provider), static_client());
        let mut login = tokio::process::Command::new(env!("CARGO_BIN_EXE_latch"))
            .args(["login", "google"])
            .env_clear()
            .env("LATCH_NO_OPEN", "1")
            .env("PATH", &machine.dir)
            .env("HOME", &machine.dir)
            .env(format!("{app}_HOME"), &machine.paths.root)
            .env(format!("{app}_MASTER_KEY_FILE"), machine.dir.join("k"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stderr = BufReader::new(login.stderr.take().unwrap());
        let mut line = String::new();
        while !line.contains("/authorize?") {
            line.clear();
            assert_ne!(stderr.read_line(&mut line).await.unwrap(), 0, "no address");
        }
        let file = machine.paths.config_file.clone();
        let person = Approves::while_running(&provider, move || {
            let mut config = UserConfig::load(&file).unwrap();
            if moves {
                config.routes.get_mut("google").unwrap().url = Some("https://new.example".into());
            }
            config.save(&file).unwrap();
        });
        person.present_auth_url("google", line.trim()).unwrap();
        let mut said = String::new();
        stderr.read_to_string(&mut said).await.unwrap();
        let code = login.wait().await.unwrap().code();
        let store = Store::open(&machine.paths.db_file).unwrap();
        let stored = store.get_secret(machine.account.id).unwrap().is_some();
        assert_eq!((code, stored), (Some(i32::from(moves)), !moves), "{said}");
        assert_eq!(said.contains("the URL of 'google' changed"), moves);
    }
}

/// A stand-in for the browser opener notes what it was given.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn no_browser_is_opened_when_that_is_turned_off() {
    use std::os::unix::fs::PermissionsExt as _;
    use tokio::io::{AsyncBufReadExt as _, BufReader};

    let set = std::env::var_os("LATCH_NO_OPEN").is_some();
    assert!(set, "cargo sets it for every test, from .cargo/config.toml");
    let provider = provider(Rules::default()).await;
    let login = ["login", "google"].as_slice();
    let web = ["add", "api", "--web"].as_slice();
    for (args, setting, opens) in [
        (login, None, true),
        (login, Some("0"), true),
        (login, Some("1"), false),
        (web, None, true),
        (web, Some("1"), false),
    ] {
        let machine = Machine::new(&resource(&provider), static_client());
        let opener = machine.dir.join("xdg-open");
        let opened = machine.dir.join("opened");
        let script = format!("#!/bin/sh\necho \"$1\" > {}\n", opened.display());
        std::fs::write(&opener, script).unwrap();
        std::fs::set_permissions(&opener, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut latch = tokio::process::Command::new(env!("CARGO_BIN_EXE_latch"));
        latch
            .args(args)
            .env_clear()
            .env("PATH", &machine.dir)
            .env("HOME", &machine.dir)
            .env("LATCH_HOME", &machine.paths.root)
            .env("LATCH_MASTER_KEY_FILE", machine.dir.join("k"))
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        if let Some(setting) = setting {
            latch.env("LATCH_NO_OPEN", setting);
        }
        let mut latch = latch.spawn().unwrap();
        let mut stderr = BufReader::new(latch.stderr.take().unwrap());
        let mut line = String::new();
        while !line.starts_with("  http://") {
            line.clear();
            assert_ne!(stderr.read_line(&mut line).await.unwrap(), 0, "no address");
        }
        // The opener starts right after the address is printed.
        let wait = std::time::Duration::from_secs(if opens { 20 } else { 1 });
        let noted = tokio::time::timeout(wait, async {
            while std::fs::read_to_string(&opened).unwrap_or_default() != line.trim_start() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        });
        assert_eq!(noted.await.is_ok(), opens, "{args:?} {setting:?}");
        assert_eq!(opened.exists(), opens, "{args:?} {setting:?}");
    }
}

/// One that is changing the config has read that nothing is stored for the route.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_waits_for_a_command_that_changes_the_config() {
    let provider = provider(Rules::default()).await;
    let machine = Machine::new(&resource(&provider), static_client());
    let paths = machine.paths.clone();
    let changing = move || {
        let lock = std::fs::File::create(paths.lock_dir.join("config.lock")).unwrap();
        lock.lock().unwrap();
        let file = paths.config_file.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let mut config = UserConfig::load(&file).unwrap();
            config.routes.get_mut("google").unwrap().url = Some("https://new.example".to_owned());
            config.save(&file).unwrap();
            drop(lock);
        });
    };
    let said = machine.login_while(&provider, changing).await;
    assert!(machine.tokens().is_none(), "stored for the new URL");
    assert!(said.unwrap_err().to_string().contains("changed"));
}

/// Else a command could change the URL after the check, and find nothing stored to ask about.
#[tokio::test(flavor = "multi_thread")]
async fn the_config_stays_as_it_is_until_the_login_is_stored() {
    let provider = provider(Rules::default()).await;
    let machine = Machine::new(&resource(&provider), static_client());
    let (paths, seen) = (machine.paths.clone(), Arc::clone(&provider.seen));
    let (tell, told) = mpsc::channel();
    let other = move || {
        let lock = File::create(paths.lock_dir.join("config.lock")).unwrap();
        lock.lock().unwrap();
        let (db, seen, tell) = (paths.db_file.clone(), Arc::clone(&seen), tell.clone());
        std::thread::spawn(move || {
            let pause = || std::thread::sleep(Duration::from_millis(10));
            let taken = || match lock.try_lock() {
                Ok(()) => lock.unlock().map(|()| false).unwrap(),
                Err(TryLockError::WouldBlock) => true,
                Err(TryLockError::Error(e)) => panic!("{e}"),
            };
            // From the code exchange on, the login writes nothing but what it stores.
            while seen.lock().unwrap().is_empty() {
                pause();
            }
            let db = rusqlite::Connection::open(db).unwrap();
            db.execute_batch("BEGIN IMMEDIATE").unwrap();
            lock.unlock().unwrap();
            let start = Instant::now();
            while !taken() && start.elapsed() < Duration::from_secs(3) {
                pause();
            }
            std::thread::sleep(Duration::from_millis(300));
            tell.send(taken()).unwrap();
            db.execute_batch("ROLLBACK").unwrap();
        });
    };
    machine.login_while(&provider, other).await.unwrap();
    assert!(told.recv().unwrap(), "let go before the login was stored");
    assert!(machine.tokens().is_some());
}

/// A provider may repeat what it was sent, and the URL is in that.
#[tokio::test]
async fn a_refusal_that_repeats_the_url_is_shown_without_it() {
    let provider = provider(Rules::default()).await;
    let url = resource(&provider).replace("http://", "HTTP://") + "?key=abc123";
    let read = url.replace("HTTP://", "http://");
    let form: String = url::form_urlencoded::byte_serialize(url.as_bytes()).collect();
    let busy = format!("not {url} or {read} or {form} now").leak();
    provider.rules.lock().unwrap().busy = Some(busy);
    let machine = Machine::new(&url, static_client());
    let said = machine.login(&provider, None, None).await.unwrap_err();
    let said = said.to_string();
    let hidden = "not [redacted] or [redacted] or [redacted] now";
    assert!(said.contains(hidden), "{said}");

    // The browser can bring such an error back too.
    let form = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let denied = form(&format!("\u{1b}[31mno {url} or {read} or {}", form(&url)));
    provider.rules.lock().unwrap().denies = Some(denied.leak());
    let said = machine.login(&provider, None, None).await.unwrap_err();
    assert_eq!(
        said.to_string(),
        "OAuth error: authorization error: [31mno [redacted] or [redacted] or [redacted]"
    );
    provider.rules.lock().unwrap().denies = None;

    let mut machine = machine;
    machine.oauth.redirect_url = Some("http://me:abc123@[".to_owned());
    let said = machine.login(&provider, None, None).await.unwrap_err();
    let said = said.to_string();
    assert!(
        said.contains("invalid redirect_url") && !said.contains("abc123"),
        "{said}"
    );
}

#[tokio::test]
async fn a_server_that_offers_no_login_is_named_without_its_secrets() {
    let provider = provider(Rules::default()).await;
    // Nothing listens there.
    let machine = Machine::new("http://me:hush@127.0.0.1:1/mcp?key=hush", static_client());
    let said = machine.login(&provider, None, None).await.unwrap_err();
    let said = said.to_string();
    assert!(
        said.contains("http://***@127.0.0.1:1/mcp?key=***"),
        "{said}"
    );
    assert!(!said.contains("hush"), "{said}");
}
