use super::crypto::MasterKey;
use super::*;
use crate::store::UpsertAccount;
use crate::store::custody_moves::{Decision, Destination, Fence};

const KEY: &[u8] = br#"{"value":"k","header_name":"authorization","header_prefix":""}"#;

fn store(kind: &str) -> (std::path::PathBuf, Store, AccountRow) {
    let root = std::env::temp_dir().join(format!("latch-revoke-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&root).unwrap();
    let store = Store::open(&root.join("db")).unwrap();
    let account = store
        .upsert_account(&UpsertAccount {
            owner_id: store.ensure_local_owner(1).unwrap(),
            route_key: "linear",
            kind,
            destination_origin: "https://mcp.example",
            issuer: None,
            token_origin: None,
            config_json: "{}",
            now_ms: 1,
        })
        .unwrap();
    (root, store, account)
}

/// Another process holds the account's token for a move.
fn hold(root: &std::path::Path, account: [u8; 16]) -> Fence {
    let to = Destination {
        id: "hub-key".to_owned(),
        hub_alias: None,
    };
    let mut other = Store::open(&root.join("db")).unwrap();
    other.fence(&[account], &to, 2).unwrap().remove(0)
}

/// A move may hold the login after revoke has read it, and be refused after revoke ended. That
/// must not bring the login back.
#[test]
fn a_move_that_starts_during_revoke_does_not_keep_the_login() {
    let (root, mut store, account) = store("oauth2");
    let key = MasterKey::generate().unwrap();
    let sealed = key.seal(&account.id, b"a login").unwrap();
    store.replace_secret(account.id, &sealed, 1).unwrap();

    let mut fence = None;
    let revoked = revoke_login(&store, &account, || {
        fence = Some(hold(&root, account.id));
        Ok(key)
    });
    assert!(revoked.unwrap());
    let transfer = fence.unwrap().transfer_id;
    let put_back = store.settle_fence(account.id, transfer, Decision::Refused, 3);
    assert!(!put_back.unwrap(), "the login was still held");
    assert!(store.get_secret(account.id).unwrap().is_none());
    std::fs::remove_dir_all(root).unwrap();
}

/// What was stored since it was read is judged for itself, so a key added meanwhile stays.
#[test]
fn a_key_added_during_revoke_stays() {
    let (root, mut store, account) = store("oauth2");
    let key = MasterKey::generate().unwrap();
    let login = key.seal(&account.id, b"a login").unwrap();
    let added = key.seal(&account.id, KEY).unwrap();
    store.replace_secret(account.id, &login, 1).unwrap();
    revoke_login(&store, &account, || {
        let mut other = Store::open(&root.join("db")).unwrap();
        other.replace_secret(account.id, &added, 2).unwrap();
        Ok(key)
    })
    .unwrap();
    let stored = store.get_secret(account.id).unwrap();
    assert_eq!(stored.unwrap().ciphertext, added);
    std::fs::remove_dir_all(root).unwrap();
}

/// Nothing is changed for a caller that saw something else, in either direction.
#[test]
fn a_login_is_ended_only_as_it_was_seen() {
    let (root, mut store, account) = store("oauth2");
    let id = account.id;
    store.replace_secret(id, b"one", 1).unwrap();
    // Put back by a move after nothing was seen, or stored since.
    assert_eq!(store.end_login(id, None, false).unwrap(), None);
    assert_eq!(store.end_login(id, Some(b"zero"), true).unwrap(), None);
    assert!(store.get_secret(id).unwrap().is_some());
    // Held since it was seen.
    hold(&root, id);
    assert_eq!(store.end_login(id, Some(b"one"), true).unwrap(), None);
    assert!(store.fence_of(id).unwrap().is_some());
    assert_eq!(store.end_login(id, None, false).unwrap(), Some(true));
    assert!(store.fence_of(id).unwrap().is_none());
    assert_eq!(store.end_login(id, None, false).unwrap(), Some(false));
    std::fs::remove_dir_all(root).unwrap();
}
