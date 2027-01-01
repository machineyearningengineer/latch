use super::*;
use crate::store::UpsertAccount;

fn store() -> (Store, [u8; 16]) {
    let store = Store::open_in_memory().unwrap();
    let owner_id = store.ensure_local_owner(1).unwrap();
    let account = store
        .upsert_account(&UpsertAccount {
            owner_id,
            route_key: "linear",
            kind: "oauth2",
            destination_origin: "https://mcp.example",
            issuer: None,
            token_origin: None,
            config_json: "{}",
            now_ms: 1,
        })
        .unwrap();
    (store, account.id)
}

fn offer(id: Uuid, account_id: [u8; 16], sealed: &[u8]) -> [Offered; 1] {
    [Offered {
        transfer_id: id,
        account_id,
        ciphertext: sealed.to_vec(),
    }]
}

/// Each transfer is decided once. A repeat, or a refusal after it, gets the same answer and
/// leaves the token alone.
#[test]
fn a_transfer_is_decided_once() {
    let (mut store, account) = store();
    let (taken, refused) = (Uuid::now_v7(), Uuid::now_v7());
    let stored = |store: &Store| store.get_secret(account).unwrap().map(|s| s.ciphertext);

    let first = store.take(&offer(taken, account, b"one"), &[], 1).unwrap();
    assert_eq!(first, [Decision::Took]);
    store
        .take(&[], &[(account, b"refreshed".to_vec())], 2)
        .unwrap();
    let again = store.take(&offer(taken, account, b"one"), &[], 3).unwrap();
    assert_eq!(again, [Decision::Took]);
    assert_eq!(store.refuse(&[taken], 4).unwrap(), [Decision::Took]);
    assert_eq!(stored(&store), Some(b"refreshed".to_vec()));

    assert_eq!(store.refuse(&[refused], 5).unwrap(), [Decision::Refused]);
    let late = store
        .take(&offer(refused, account, b"two"), &[], 6)
        .unwrap();
    assert_eq!(late, [Decision::Refused]);
    assert_eq!(stored(&store), Some(b"refreshed".to_vec()));
}

/// A build from before fences finds no token for a fenced account, so it can't refresh it.
#[test]
fn an_older_build_sees_no_fenced_token() {
    let (mut store, account) = store();
    store.take(&[], &[(account, b"one".to_vec())], 1).unwrap();
    let to = Destination {
        id: "x".to_owned(),
        hub_alias: None,
    };
    store.fence(&[account], &to, 2).unwrap();
    // The one query every build reads a token with.
    let row = store
        .conn
        .query_row(q::SELECT_ACCOUNT_SECRET, [account.as_slice()], |_| Ok(()));
    assert!(matches!(row, Err(rusqlite::Error::QueryReturnedNoRows)));
    assert_eq!(store.fence_of(account).unwrap().unwrap().ciphertext, b"one");
    // A token taken since, as when this one comes back, replaces it.
    let back = offer(Uuid::now_v7(), account, b"two");
    store.take(&back, &[], 3).unwrap();
    assert!(store.fence_of(account).unwrap().is_none());
    store.fence(&[account], &to, 4).unwrap();
    // Revoking the route drops the held token too.
    assert!(store.delete_secret(account).unwrap());
    assert!(store.fence_of(account).unwrap().is_none());
}

/// A held token comes back as held, for the same transfer, and never over a newer login.
#[test]
fn what_is_set_aside_comes_back_as_it_was() {
    let (mut store, account) = store();
    store.take(&[], &[(account, b"one".to_vec())], 1).unwrap();
    let to = Destination {
        id: "x".to_owned(),
        hub_alias: Some("hub".to_owned()),
    };
    store.fence(&[account], &to, 2).unwrap();
    let held = store.fence_of(account).unwrap();
    let old = store.set_aside(&[account]).unwrap().remove(0);
    assert!(old.was_held() && held.is_some());
    assert_eq!(store.fence_of(account).unwrap(), None);
    store.put_back(&old, 3).unwrap();
    assert_eq!(store.fence_of(account).unwrap(), held);
    assert!(store.get_secret(account).unwrap().is_none());

    store.set_aside(&[account]).unwrap();
    store.take(&[], &[(account, b"two".to_vec())], 4).unwrap();
    store.put_back(&old, 5).unwrap();
    assert_eq!(store.fence_of(account).unwrap(), None);
    let now = store.get_secret(account).unwrap().unwrap();
    assert_eq!(now.ciphertext, b"two");
}

#[test]
fn a_machine_keeps_its_id() {
    let (store, _) = store();
    let id = store.machine_id().unwrap();
    assert_eq!(store.machine_id().unwrap(), id);
}
