//! What a push leaves behind when the Hub can't take it, or has already: nothing on the Hub, and
//! every login in use on the laptop.
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;

use latch::config::{StatePaths, UserConfig};
use latch::custody::crypto::{MasterKey, load_or_create_master_key};
use latch::custody::oauth::now_unix_ms;
use latch::hub::custody_sync::{
    CredentialKind, LocalPushReport, PushRouteSpec, push_routes_to_hub, push_single_route_to_hub,
};
use latch::hub::server::{RunningHub, start_hub_server};
use latch::pipe::tunnel::pair_with_hub;
use latch::store::custody_moves::Decision;
use latch::store::queries_custody::MOVES_DDL;
use latch::store::{AccountRow, Store, UpsertAccount};

#[path = "support/older_hub.rs"]
mod older_hub;
#[path = "support/push_kept_url.rs"]
mod push_kept_url;
#[path = "support/push_tool_rules.rs"]
mod push_tool_rules;
#[path = "support/raw_mcp.rs"]
mod raw_mcp;

const URL: &str = "https://mcp.example";

/// Adds the route if it is new, and stores a login for it.
fn log_in(paths: &StatePaths, mk: &MasterKey, route: &str, token: &str) -> [u8; 16] {
    let mut cfg = UserConfig::load(&paths.config_file).unwrap_or_default();
    if !cfg.routes.contains_key(route) {
        let new = format!("[routes.{route}]\nkind = \"oauth2\"\nurl = \"{URL}\"\n");
        cfg.routes
            .extend(toml::from_str::<UserConfig>(&new).unwrap().routes);
        cfg.save(&paths.config_file).unwrap();
    }
    let mut store = Store::open(&paths.db_file).unwrap();
    let account = store
        .upsert_account(&UpsertAccount {
            owner_id: store.ensure_local_owner(1).unwrap(),
            route_key: route,
            kind: "oauth2",
            destination_origin: URL,
            issuer: None,
            token_origin: None,
            config_json: "{}",
            now_ms: 1,
        })
        .unwrap();
    let sealed = mk.seal(&account.id, token.as_bytes()).unwrap();
    store
        .put_or_cas_secret(account.id, None, &sealed, 1)
        .unwrap()
        .stored()
        .unwrap();
    account.id
}

/// A Hub with no routes, and the laptop of its owner paired with it as `team`.
struct Paired {
    tmp: PathBuf,
    hub_toml: PathBuf,
    hub: RunningHub,
    paths: StatePaths,
    mk: MasterKey,
}

impl Paired {
    async fn new(tag: &str) -> Self {
        // Unix socket paths must stay short, and a Mac's temp folder is long.
        let short_id = &uuid::Uuid::now_v7().simple().to_string()[24..];
        let tmp = PathBuf::from(format!("/tmp/lpush-{tag}-{short_id}"));
        let hub_state = tmp.join("hub-state");
        std::fs::create_dir_all(&hub_state).unwrap();
        let hub_toml = tmp.join("hub.toml");
        std::fs::write(
            &hub_toml,
            "[hub]\nbind = \"127.0.0.1:0\"\n[[members]]\nsubject = \"alice\"\nrole = \"owner\"\nroutes = [\"*\"]\n",
        )
        .unwrap();
        let hub = start_hub_server(
            hub_state.clone(),
            hub_toml.clone(),
            Some("127.0.0.1:0".parse().unwrap()),
            Some(&hub_state.join("master.key")),
        )
        .await
        .unwrap();
        let (_, code) = hub
            .state
            .pairings
            .lock()
            .unwrap()
            .create_slot(
                "alice".to_owned(),
                "owner".to_owned(),
                &hub.state.hub_pk(),
                now_unix_ms(),
                Some("111-222"),
            )
            .unwrap();
        let home = tmp.join("alice");
        let key_file = home.join("master.key");
        let paths = StatePaths::from_root(home.clone(), Some(key_file.clone()));
        pair_with_hub(
            &format!("{code}@127.0.0.1:{}", hub.addr.port()),
            &paths,
            Some("team"),
            Some(&hub.cert_pem),
        )
        .await
        .unwrap();
        let mk = load_or_create_master_key(&home, Some(&key_file)).unwrap();
        Self {
            tmp,
            hub_toml,
            hub,
            paths,
            mk,
        }
    }

    /// The Hub's account for a route, and its secret in the clear.
    fn on_hub(&self, route: &str) -> Option<(AccountRow, String)> {
        let state = &self.hub.state;
        let store = Store::open(&state.db_path).unwrap();
        let account = store.get_account(state.hub_owner_id, route).unwrap()?;
        let sealed = store.get_secret(account.id).unwrap()?.ciphertext;
        let plain = state.master_key.unseal(&account.id, &sealed).unwrap();
        Some((
            account,
            String::from_utf8(plain.as_slice().to_vec()).unwrap(),
        ))
    }
}

/// A Hub that can't read or replace `hub.toml` stores nothing of a push that adds a route, and the
/// laptop's login stays in use.
#[tokio::test]
async fn a_hub_that_cannot_save_the_route_takes_no_login() {
    let team = Paired::new("roconf").await;
    let Paired {
        tmp,
        hub_toml,
        paths,
        mk,
        ..
    } = &team;
    let account = log_in(paths, mk, "linear", "rt-1");
    let push = || push_routes_to_hub(paths, mk, "team", &[], false, false, false);
    let laptop = Store::open(&paths.db_file).unwrap();
    // A directory can't be read or replaced as a file, whoever runs this.
    let aside = tmp.join("aside.toml");
    std::fs::rename(hub_toml, &aside).unwrap();
    std::fs::create_dir(hub_toml).unwrap();
    let err = push().await.unwrap_err();
    assert!(err.contains("it stored nothing"), "{err}");
    assert!(err.contains("It works here as before"), "{err}");
    assert!(laptop.get_secret(account).unwrap().is_some(), "{err}");
    assert!(
        team.on_hub("linear").is_none(),
        "the hub kept a login with no route"
    );
    assert!(team.hub.state.current_config().routes.is_empty());
    let left = std::fs::read_dir(tmp).unwrap().flatten();
    let left = left.filter(|e| e.file_name().to_string_lossy().contains(".tmp"));
    assert_eq!(left.count(), 0, "a temporary file was left behind");

    // The same push works once the Hub can save the route.
    std::fs::remove_dir(hub_toml).unwrap();
    std::fs::rename(&aside, hub_toml).unwrap();
    assert_eq!(push().await.unwrap().oauth_handed_off, ["linear"]);
    assert!(laptop.get_secret(account).unwrap().is_none());
    assert!(team.on_hub("linear").unwrap().1.contains("rt-1"));
    assert!(std::fs::read_to_string(hub_toml).unwrap().contains(URL));

    // A login for a route hub.toml already has leaves the file alone.
    log_in(paths, mk, "linear", "rt-2");
    std::fs::rename(hub_toml, &aside).unwrap();
    std::fs::create_dir(hub_toml).unwrap();
    let replaced = push_routes_to_hub(paths, mk, "team", &[], false, false, true).await;
    assert_eq!(replaced.unwrap().oauth_handed_off, ["linear"]);
    assert!(team.on_hub("linear").unwrap().1.contains("rt-2"));
    let _ = std::fs::remove_dir_all(tmp);
}

/// A push changes its own routes in `hub.toml` and nothing else an operator wrote there.
#[tokio::test]
async fn a_push_keeps_what_an_operator_wrote_in_hub_toml() {
    let team = Paired::new("keeps").await;
    let push = || push_routes_to_hub(&team.paths, &team.mk, "team", &[], false, false, false);
    let on_disk = || std::fs::read_to_string(&team.hub_toml).unwrap();
    let start = on_disk();
    let written = format!(
        "# Owned by the platform team.\n{start}note = \"on call: bob\"\n\n[[routes]]\nkey = \"linear\"\nurl = \"https://old.example\" # moves in May\ngate_methods = [\"DELETE\"]\ntool_rules_complete = true\n\n[[routes.argument_rules]] # EU only\nname = \"region\"\nargument = \"region\"\nallow = [\"eu\"]\n"
    );
    std::fs::write(&team.hub_toml, &written).unwrap();

    log_in(&team.paths, &team.mk, "linear", "rt-1");
    push().await.unwrap();
    let moved = written.replace("https://old.example", URL);
    assert_eq!(on_disk(), moved);

    log_in(&team.paths, &team.mk, "notion", "rt-2");
    push().await.unwrap();
    let both = on_disk();
    assert!(both.starts_with(&moved), "{both}");
    assert!(both.contains("key = \"notion\""), "{both}");
    let routes = team.hub.state.current_config().routes;
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].gate_methods, ["DELETE"]);
    assert_eq!(routes[0].argument_rules.len(), 1);
    assert!(routes[1].argument_rules.is_empty());
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// While `hub.toml` has a mistake in it, a push that needs to change it stores nothing and leaves
/// the operator's text alone.
#[tokio::test]
async fn a_push_does_not_replace_a_hub_toml_with_a_mistake_in_it() {
    let team = Paired::new("mistake").await;
    let push = || push_routes_to_hub(&team.paths, &team.mk, "team", &[], false, false, false);
    let good = std::fs::read_to_string(&team.hub_toml).unwrap();
    let broken = format!("{good}[[webhooks]]\nsecret_inline = \"made-up-value\" oops\n");
    std::fs::write(&team.hub_toml, &broken).unwrap();

    let account = log_in(&team.paths, &team.mk, "linear", "rt-1");
    let err = push().await.unwrap_err();
    assert!(err.contains("it stored nothing"), "{err}");
    assert!(err.contains("hub reload"), "{err}");
    assert!(!err.contains("made-up-value"), "{err}");
    assert_eq!(std::fs::read_to_string(&team.hub_toml).unwrap(), broken);
    assert!(team.on_hub("linear").is_none());
    let laptop = Store::open(&team.paths.db_file).unwrap();
    assert!(laptop.get_secret(account).unwrap().is_some());

    std::fs::write(&team.hub_toml, &good).unwrap();
    assert_eq!(push().await.unwrap().oauth_handed_off, ["linear"]);
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// A transfer the Hub has already decided changes nothing when it comes again: by then the route
/// may have another credential, for another URL.
#[tokio::test]
async fn a_repeated_transfer_leaves_a_newer_credential_alone() {
    let team = Paired::new("again").await;
    let push = |kind, url: &str, secret: &str, transfer_id| {
        let spec = PushRouteSpec {
            key: "linear".to_owned(),
            kind: "http".to_owned(),
            url: url.to_owned(),
            auth_header: None,
            auth_prefix: None,
            budget_micros: None,
            allow_unpriced: false,
            allow_loopback: false,
            blocked_tools: Vec::new(),
            credential_kind: kind,
            secret_value: Some(secret.to_owned()),
            issuer: None,
            token_origin: None,
            config_json: "{}".to_owned(),
            transfer_id,
            mcp: None,
            tool_rules: None,
            tool_rules_unchanged: false,
        };
        push_single_route_to_hub(&team.paths, &team.mk, "team", spec)
    };
    let id = Some(uuid::Uuid::now_v7());
    let other = "https://other.example";
    push(CredentialKind::Oauth2, URL, "login", id)
        .await
        .unwrap();
    assert_eq!(team.on_hub("linear").unwrap().0.kind, "oauth2");
    push(CredentialKind::ApiKey, other, "key", None)
        .await
        .unwrap();

    let again = push(CredentialKind::Oauth2, URL, "login", id)
        .await
        .unwrap();
    assert_eq!(again.results[0].decided, Some(Decision::Took));
    let (account, secret) = team.on_hub("linear").unwrap();
    assert_eq!((account.kind.as_str(), secret.as_str()), ("api-key", "key"));
    assert_eq!(team.hub.state.current_config().routes[0].url, other);
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// A push fences only what it sends, and gives every login back when the Hub refuses the push,
/// also when there are more than one request may name.
#[tokio::test]
async fn a_refused_push_gives_every_login_back() {
    let team = Paired::new("many").await;
    let Paired { paths, mk, .. } = &team;
    let mut accounts = Vec::new();
    for n in 0..65 {
        let route = format!("r{n}");
        accounts.push(log_in(paths, mk, &route, "rt"));
    }
    let stored = || {
        let store = Store::open(&paths.db_file).unwrap();
        let stored = |id: &&[u8; 16]| store.get_secret(**id).unwrap().is_some();
        accounts.iter().filter(stored).count()
    };
    let push = || push_routes_to_hub(paths, mk, "team", &[], false, false, false);
    let err = push().await.unwrap_err();
    assert!(err.contains("maximum 64 routes"), "{err}");
    assert_eq!(stored(), 65, "{err}");

    // The route of the last account now runs a command, which is not pushed.
    let mut cfg = UserConfig::load(&paths.config_file).unwrap();
    let route = cfg.routes.get_mut("r64").unwrap();
    (route.kind, route.url, route.command) = ("mcp".to_owned(), None, Some("true".to_owned()));
    cfg.save(&paths.config_file).unwrap();
    let report = push().await.unwrap();
    assert_eq!(report.oauth_handed_off.len(), 64);
    assert!(report.oauth_not_moved.is_empty(), "{report:?}");
    assert_eq!(stored(), 1);
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// An API key on a route whose kind was changed to `oauth2` never moves, and is never held, so a
/// revoke meanwhile finds it as a key. Named, it is refused. Otherwise the rest goes without it.
#[tokio::test]
async fn an_api_key_is_not_pushed_as_a_login() {
    let team = Paired::new("key").await;
    let Paired { paths, mk, .. } = &team;
    let key = r#"{"value":"k","header_name":"authorization","header_prefix":""}"#;
    let account = log_in(paths, mk, "linear", key);
    log_in(paths, mk, "notion", "rt-1");
    let named = ["linear".to_owned()];
    let runs = [(true, false), (true, true), (false, true), (false, false)];
    for (dry_run, keep) in runs {
        let err = push_routes_to_hub(paths, mk, "team", &named, dry_run, keep, true).await;
        assert!(err.unwrap_err().contains("has an API key"));
        let report = push_routes_to_hub(paths, mk, "team", &[], dry_run, keep, true).await;
        let report = report.unwrap();
        let [left_out] = &report.oauth_not_moved[..] else {
            panic!("{report:?}")
        };
        assert_eq!(left_out.route, "linear");
        assert!(left_out.reason.contains("has an API key"), "{left_out:?}");
        let sent: Vec<_> = report.response.results.iter().map(|r| &r.key).collect();
        assert_eq!(sent, ["notion"]);
        assert_eq!(team.on_hub("notion").is_some(), !dry_run);

        let store = Store::open(&paths.db_file).unwrap();
        // Held and put back, it would have a new time.
        let row = store.get_secret(account).unwrap().unwrap();
        assert_eq!(row.rotated_at_ms, 1);
    }
    assert!(team.on_hub("linear").is_none());
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// Holds the route's login for `destination`, as a push leaves it when nothing answers.
fn hold(paths: &StatePaths, account: [u8; 16], destination: &str) {
    let db = rusqlite::Connection::open(&paths.db_file).unwrap();
    db.execute_batch(MOVES_DDL).unwrap();
    let id = uuid::Uuid::now_v7();
    db.execute(
        "INSERT INTO custody_fences SELECT account_id, ?2, ?3, 'team', ciphertext, 1 FROM account_secrets WHERE account_id = ?1",
        rusqlite::params![account.as_slice(), id.as_bytes(), destination],
    )
    .unwrap();
    db.execute("DELETE FROM account_secrets", []).unwrap();
}

/// A credential put on the Hub directly, as by `latch login --hub` and `latch add --hub`, replaces
/// a login held here for that Hub: the push that settles the hold must not bring it back.
#[tokio::test]
async fn a_held_login_does_not_replace_a_newer_credential_on_the_hub() {
    let team = Paired::new("held").await;
    let Paired { paths, mk, .. } = &team;
    let hub = team.hub.state.hub_pk_b64();
    let laptop = Store::open(&paths.db_file).unwrap();
    let owner = laptop.ensure_local_owner(1).unwrap();
    let held = || laptop.fences(owner).unwrap().len();
    let direct = |kind, url: &str| {
        let spec = serde_json::json!({
            "key": "linear", "url": url, "credential_kind": kind, "secret_value": "newer",
        });
        let spec = serde_json::from_value(spec).unwrap();
        push_single_route_to_hub(paths, mk, "team", spec)
    };
    for kind in [CredentialKind::Oauth2, CredentialKind::ApiKey] {
        let account = log_in(paths, mk, "linear", "older");
        hold(paths, account, &hub);
        // One the Hub refuses changes nothing.
        direct(kind, "ftp://mcp.example").await.unwrap_err();
        assert_eq!(held(), 1);
        direct(kind, URL).await.unwrap();

        let routes = ["linear".to_owned()];
        push_routes_to_hub(paths, mk, "team", &routes, false, false, false)
            .await
            .unwrap();
        assert_eq!(team.on_hub("linear").unwrap().1, "newer", "{kind}");
        assert_eq!(held(), 0);
        assert!(laptop.get_secret(account).unwrap().is_none());
    }

    // The answer to `direct` is lost, so the login is still held under the same transfer.
    let account = log_in(paths, mk, "linear", "older");
    hold(paths, account, &hub);
    let db = rusqlite::Connection::open(&paths.db_file).unwrap();
    db.execute_batch("CREATE TABLE unanswered AS SELECT * FROM custody_fences")
        .unwrap();
    direct(CredentialKind::Oauth2, URL).await.unwrap();
    db.execute_batch("INSERT INTO custody_fences SELECT * FROM unanswered; DROP TABLE unanswered")
        .unwrap();
    assert_eq!(held(), 1);
    let routes = ["linear".to_owned()];
    let push = || push_routes_to_hub(paths, mk, "team", &routes, false, false, false);
    let first = push().await;
    assert!(laptop.get_secret(account).unwrap().is_none(), "{first:?}");
    first.unwrap();
    push().await.unwrap();
    assert_eq!(team.on_hub("linear").unwrap().1, "newer");

    // Another machine may have taken this one, so it stays held.
    let account = log_in(paths, mk, "linear", "older");
    hold(paths, account, "another-hub");
    direct(CredentialKind::Oauth2, URL).await.unwrap();
    assert_eq!(held(), 1);
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// Pairs one more laptop of the Hub's owner.
async fn another_laptop(team: &Paired) -> (StatePaths, MasterKey) {
    let state = &team.hub.state;
    let (role, now) = ("owner".to_owned(), now_unix_ms());
    let slot = state.pairings.lock().unwrap().create_slot(
        "alice".to_owned(),
        role,
        &state.hub_pk(),
        now,
        Some("333-444"),
    );
    let home = team.tmp.join("other");
    let key_file = home.join("master.key");
    let paths = StatePaths::from_root(home.clone(), Some(key_file.clone()));
    let code = format!("{}@127.0.0.1:{}", slot.unwrap().1, team.hub.addr.port());
    pair_with_hub(&code, &paths, Some("team"), Some(&team.hub.cert_pem))
        .await
        .unwrap();
    let mk = load_or_create_master_key(&home, Some(&key_file)).unwrap();
    (paths, mk)
}

/// A login held on one laptop does not replace what another laptop put on the Hub since, under a
/// transfer the Hub never saw. Both are kept, and only `--replace` replaces the Hub's.
#[tokio::test]
async fn a_held_login_does_not_replace_one_from_another_laptop() {
    let team = Paired::new("two").await;
    let Paired { paths, mk, .. } = &team;
    let (other, other_mk) = another_laptop(&team).await;
    let account = log_in(paths, mk, "linear", "older");
    hold(paths, account, &team.hub.state.hub_pk_b64());

    // As `latch login --hub` does it. It has another URL, which has to stay too.
    let url = "https://newer.example";
    let spec = serde_json::json!({
        "key": "linear", "url": url, "credential_kind": "oauth2", "secret_value": "newer",
    });
    let spec = serde_json::from_value(spec).unwrap();
    push_single_route_to_hub(&other, &other_mk, "team", spec)
        .await
        .unwrap();

    // The same push again, as a script that retries would run it, changes nothing either.
    let laptop = Store::open(&paths.db_file).unwrap();
    for _ in 0..2 {
        let report = push(paths, mk, false, false).await;
        assert_kept(&report);
        assert_eq!(team.on_hub("linear").unwrap().1, "newer");
        assert_eq!(team.hub.state.current_config().routes[0].url, url);
        assert!(laptop.get_secret(account).unwrap().is_some(), "{report:?}");
    }
    // Nor do two at once: the second waits for the first, which ends the hold.
    hold(paths, account, &team.hub.state.hub_pk_b64());
    let both = tokio::join!(push(paths, mk, false, false), push(paths, mk, false, false));
    assert_kept(&both.0);
    assert_kept(&both.1);
    assert_eq!(team.on_hub("linear").unwrap().1, "newer");

    let report = push(paths, mk, false, true).await;
    assert_eq!(report.oauth_handed_off, ["linear"]);
    assert_eq!(team.on_hub("linear").unwrap().1, "older");
    assert!(laptop.get_secret(account).unwrap().is_none());
    let _ = std::fs::remove_dir_all(&team.tmp);
}

async fn push(paths: &StatePaths, mk: &MasterKey, keep: bool, replace: bool) -> LocalPushReport {
    push_routes_to_hub(paths, mk, "team", &[], false, keep, replace)
        .await
        .unwrap()
}

/// The Hub kept its credential for `linear`, and the push says so.
fn assert_kept(report: &LocalPushReport) {
    assert!(report.oauth_handed_off.is_empty(), "{report:?}");
    assert!(report.oauth_kept_local.is_empty(), "{report:?}");
    assert_eq!(report.oauth_not_moved.len(), 1, "{report:?}");
    let kept = &report.oauth_not_moved[0];
    assert_eq!(kept.route, "linear");
    assert!(kept.reason.contains("may be newer"), "{kept:?}");
    let advice = "To replace it, add `--replace`.";
    assert!(kept.reason.ends_with(advice), "{kept:?}");
}

/// Puts a login on the Hub from one more laptop, as `latch login --hub` does.
async fn log_in_to_hub(team: &Paired, secret: &str) {
    let spec = serde_json::json!({
        "key": "linear", "url": URL, "credential_kind": "oauth2", "secret_value": secret,
    });
    let spec = serde_json::from_value(spec).unwrap();
    push_single_route_to_hub(&team.paths, &team.mk, "team", spec)
        .await
        .unwrap();
}

/// Without `--replace`, no login replaces one on the Hub: not one in use here, a copy, or one
/// taken back. A dry run says so too.
#[tokio::test]
async fn a_login_replaces_one_on_the_hub_only_if_asked() {
    let team = Paired::new("ask").await;
    let Paired { paths, mk, .. } = &team;
    log_in_to_hub(&team, "newer").await;
    let account = log_in(paths, mk, "linear", "older");
    let laptop = Store::open(&paths.db_file).unwrap();
    let works_here = || laptop.get_secret(account).unwrap().is_some();
    for keep in [false, true] {
        assert_kept(&push(paths, mk, keep, false).await);
        let dry = push_routes_to_hub(paths, mk, "team", &[], true, keep, false).await;
        assert_kept(&dry.unwrap());
        assert_eq!(team.on_hub("linear").unwrap().1, "newer", "{keep}");
        assert!(works_here());
    }

    hold(paths, account, &team.hub.state.hub_pk_b64());
    let app = latch_kernel::brand::APP_NAME.to_ascii_uppercase();
    let taken_back = std::process::Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(["custody", "take-back", "linear", "--yes"])
        .env(format!("{app}_HOME"), &paths.root)
        .env(
            format!("{app}_MASTER_KEY_FILE"),
            paths.root.join("master.key"),
        )
        .output()
        .unwrap();
    assert!(taken_back.status.success(), "{taken_back:?}");
    assert!(works_here());
    assert_kept(&push(paths, mk, false, false).await);
    assert_eq!(team.on_hub("linear").unwrap().1, "newer");

    let report = push(paths, mk, true, true).await;
    assert_eq!(report.oauth_kept_local, ["linear"]);
    assert_eq!(team.on_hub("linear").unwrap().1, "older");
    assert!(works_here());
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// Two laptops push a login for a new route at once: the Hub takes one, and the other stays.
#[tokio::test]
async fn of_two_pushes_at_once_the_hub_takes_one() {
    let team = Paired::new("race").await;
    let (other, other_mk) = another_laptop(&team).await;
    log_in(&team.paths, &team.mk, "linear", "one");
    log_in(&other, &other_mk, "linear", "two");
    let (one, two) = tokio::join!(
        push(&team.paths, &team.mk, false, false),
        push(&other, &other_mk, false, false)
    );
    let (kept, on_hub) = if one.oauth_handed_off.is_empty() {
        (&one, "two")
    } else {
        (&two, "one")
    };
    assert_kept(kept);
    assert_eq!(team.on_hub("linear").unwrap().1, on_hub);
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// An API key replaces a key on the Hub, as every push copies it again. A login there would be
/// lost, so that takes `--replace`.
#[tokio::test]
async fn an_api_key_replaces_a_login_on_the_hub_only_if_asked() {
    let team = Paired::new("keylog").await;
    let Paired { paths, mk, .. } = &team;
    let set_kind = |kind: &str| {
        let mut cfg = UserConfig::load(&paths.config_file).unwrap();
        cfg.routes.get_mut("linear").unwrap().kind = kind.to_owned();
        cfg.save(&paths.config_file).unwrap();
        let db = rusqlite::Connection::open(&paths.db_file).unwrap();
        db.execute("UPDATE accounts SET kind = ?1", [kind]).unwrap();
    };
    log_in(paths, mk, "linear", "key");
    set_kind("api-key");
    log_in_to_hub(&team, "login").await;
    let url = std::fs::read_to_string(&team.hub_toml).unwrap();
    assert_kept(&push(paths, mk, false, false).await);
    assert_eq!(team.on_hub("linear").unwrap().1, "login");
    assert_eq!(std::fs::read_to_string(&team.hub_toml).unwrap(), url);

    for replace in [true, false] {
        let report = push(paths, mk, false, replace).await;
        assert!(report.oauth_not_moved.is_empty(), "{report:?}");
        assert!(report.response.results[0].secret_sealed);
        assert_eq!(team.on_hub("linear").unwrap().0.kind, "api-key");
    }
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// A Hub that names no versions would store any login offered to it. So one for a route that has
/// a credential there is called off first, held or not. One it took before is still settled.
#[tokio::test]
async fn an_older_hub_keeps_its_login_too() {
    let team = Paired::new("oldhub").await;
    let Paired { paths, mk, .. } = &team;
    let hub = team.hub.state.hub_pk_b64();
    let called_off = older_hub::as_an_older_hub(&team).await;
    let laptop = Store::open(&paths.db_file).unwrap();

    // A first push needs no question. Its answer is lost, so the login is still held.
    let account = log_in(paths, mk, "linear", "taken");
    hold(paths, account, &hub);
    let db = rusqlite::Connection::open(&paths.db_file).unwrap();
    db.execute_batch("CREATE TABLE unanswered AS SELECT * FROM custody_fences")
        .unwrap();
    let report = push(paths, mk, false, false).await;
    assert_eq!(report.oauth_handed_off, ["linear"]);
    assert_eq!(called_off.load(Relaxed), 0);
    db.execute_batch("INSERT INTO custody_fences SELECT * FROM unanswered")
        .unwrap();
    let report = push(paths, mk, false, false).await;
    assert_eq!(report.oauth_handed_off, ["linear"]);
    assert_eq!(called_off.load(Relaxed), 1);

    log_in_to_hub(&team, "newer").await;
    let account = log_in(paths, mk, "linear", "older");
    hold(paths, account, &hub);
    // Held, in use, and copied.
    for (n, keep) in [(2, false), (3, false), (4, true)] {
        assert_kept(&push(paths, mk, keep, false).await);
        assert_eq!(called_off.load(Relaxed), n);
        assert_eq!(team.on_hub("linear").unwrap().1, "newer");
        assert!(laptop.get_secret(account).unwrap().is_some());
    }
    let report = push(paths, mk, false, true).await;
    assert_eq!(report.oauth_handed_off, ["linear"]);
    assert_eq!(team.on_hub("linear").unwrap().1, "older");
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// Sends the Hub one custody push as it is, and returns the answer.
async fn send(team: &Paired, push: &serde_json::Value) -> serde_json::Value {
    use base64::Engine as _;
    let sess = latch::pipe::tunnel::load_sealed_hub_session(&team.paths.root, &team.mk, "team")
        .unwrap()
        .unwrap();
    let seed = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&sess.device_seed_b64);
    let seed: [u8; 32] = seed.unwrap().try_into().unwrap();
    let cert = Some(team.hub.cert_pem.as_ref());
    let reply = latch::pipe::tunnel::HubH2Client::connect(&sess.endpoint, cert)
        .await
        .unwrap()
        .send_dpop_request(
            &ed25519_dalek::SigningKey::from_bytes(&seed),
            &sess.lease_chain_b64,
            http::Method::POST,
            "/v1/custody/push",
            Some(push.to_string().into()),
            http::HeaderMap::new(),
        )
        .await
        .unwrap();
    let reply = http_body_util::BodyExt::collect(reply.into_body()).await;
    serde_json::from_slice(&reply.unwrap().to_bytes()).unwrap()
}

/// A login names what it may replace, also with `--replace`. Under a transfer that arrives late, or is held since, it
/// replaces nothing newer, and a repeat gets the same answer. One that names nothing, from an older
/// laptop or a new sign-in, is stored as before.
#[tokio::test]
async fn a_late_login_replaces_only_what_its_sender_knew_of() {
    let team = Paired::new("late").await;
    let offer = |secret: &str, replaces: serde_json::Value| {
        let id = uuid::Uuid::now_v7();
        serde_json::json!({ "replaces": replaces.as_array().map(|v| {
            serde_json::json!({ id.to_string(): v[0] })
        }).unwrap_or_else(|| serde_json::json!({})), "routes": [
            { "key": "linear", "url": URL, "credential_kind": "oauth2", "secret_value": secret,
              "transfer_id": id },
        ]})
    };
    let decided = |reply: &serde_json::Value| reply["results"][0]["decided"].clone();
    let nothing = serde_json::json!([null]);

    let late = offer("late", nothing.clone());
    let first = offer("first", nothing);
    let reply = send(&team, &first).await;
    assert_eq!(decided(&reply), "took", "{reply}");
    for _ in 0..2 {
        let reply = send(&team, &late).await;
        assert_eq!(decided(&reply), "refused", "{reply}");
        assert_eq!(reply["results"][0]["kept_other"], true, "{reply}");
        assert_eq!(team.on_hub("linear").unwrap().1, "first");
    }
    // Taken before, it stays taken, also with something newer in its place.
    let reply = send(&team, &offer("second", serde_json::Value::Null)).await;
    assert_eq!(decided(&reply), "took", "{reply}");
    let reply = send(&team, &first).await;
    assert_eq!(decided(&reply), "took", "{reply}");
    let reply = send(&team, &offer("wrong", serde_json::json!(["another"]))).await;
    assert_eq!(decided(&reply), "refused", "{reply}");
    assert_eq!(team.on_hub("linear").unwrap().1, "second");
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// A push that calls off a transfer it also offers, beside another credential, may only say that
/// it took the login if it stored it: the laptop then deletes its own.
#[tokio::test]
async fn a_login_is_taken_only_once_it_is_stored() {
    let team = Paired::new("order").await;
    let id = uuid::Uuid::now_v7();
    let push = serde_json::json!({ "cancel": [id], "routes": [
        { "key": "openai", "url": URL, "credential_kind": "api-key", "secret_value": "sk" },
        { "key": "linear", "url": URL, "credential_kind": "oauth2", "secret_value": "login",
          "transfer_id": id },
    ]});
    let reply = send(&team, &push).await;
    assert_eq!(reply["results"][1]["decided"], "took", "{reply}");
    let stored = team.on_hub("linear").map(|(_, secret)| secret);
    assert_eq!(stored.as_deref(), Some("login"), "{reply}");
    let _ = std::fs::remove_dir_all(&team.tmp);
}
