//! A sign-in can take minutes. Its login is stored only if the route still has the URL it was for.
#![allow(clippy::unwrap_used)]

use latch::config::UserConfig;

#[path = "support/oauth_provider.rs"]
mod oauth_provider;
use oauth_provider::{CLIENT, Machine, Rules, provider, resource, static_client};

/// An import can give the route another URL while the sign-in waits for the person: nothing is saved
/// for the route yet, so it has nothing to ask about.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_is_not_stored_for_a_url_it_was_not_made_for() {
    let provider = provider(Rules::default()).await;
    let machine = Machine::new(&resource(&provider), static_client());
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
    assert!(said.contains("the URL of 'google' changed"), "{said}");

    let file = machine.paths.config_file.clone();
    let broken = move || std::fs::write(&file, "key = \"hush\" oops").unwrap();
    let said = machine.login_while(&provider, broken).await.unwrap_err();
    assert!(machine.tokens().is_none());
    let said = said.to_string();
    assert!(
        said.contains("can't be read") && !said.contains("hush"),
        "{said}"
    );

    // The same URL is no change, however it is written.
    std::fs::remove_file(&machine.paths.config_file).unwrap();
    let same = machine.resource.replace("http://", "HTTP://");
    machine.login_while(&provider, import(&same)).await.unwrap();
    assert!(machine.tokens().is_some());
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
