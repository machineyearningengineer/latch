use super::*;
use crate::local_clone::{ExportTo, LocalExportOptions, prepare_local_bundle};
use crate::store::UpsertAccount;

/// A laptop with an OAuth account per route, each holding `sealed-1`.
fn laptop(routes: &[&str]) -> (StatePaths, Vec<[u8; 16]>) {
    let root = std::env::temp_dir().join(format!("latch-moving-{}", Uuid::now_v7()));
    let paths = StatePaths::from_root(root, None);
    paths.ensure_dirs().unwrap();
    let mut store = Store::open(&paths.db_file).unwrap();
    let owner_id = store.ensure_local_owner(1).unwrap();
    let mut secrets = Vec::new();
    for route_key in routes {
        let account = store
            .upsert_account(&UpsertAccount {
                owner_id,
                route_key,
                kind: "oauth2",
                destination_origin: "https://mcp.example",
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: 1,
            })
            .unwrap();
        secrets.push((account.id, b"sealed-1".to_vec()));
    }
    store.take(&[], &secrets, 1).unwrap();
    (paths, secrets.into_iter().map(|(id, _)| id).collect())
}

fn held(paths: &StatePaths, id: [u8; 16]) -> Option<Vec<u8>> {
    let store = Store::open(&paths.db_file).unwrap();
    store.get_secret(id).unwrap().map(|s| s.ciphertext)
}

fn log_in(paths: &StatePaths, id: [u8; 16]) {
    let mut store = Store::open(&paths.db_file).unwrap();
    store.delete_secret(id).unwrap();
    store.take(&[], &[(id, b"sealed-2".to_vec())], 2).unwrap();
}

fn hub() -> Destination {
    Destination {
        id: "hub-key".to_owned(),
        hub_alias: Some("team".to_owned()),
    }
}

/// A fenced token is out of reach until its transfer is decided, also for a process that
/// starts after a crash, and each decision ends the fence its own way.
#[tokio::test]
async fn a_fence_outlives_a_crash_and_ends_by_the_decision() {
    let names = ["took", "refused", "silent"].map(str::to_owned);
    let (paths, ids) = laptop(&["took", "refused", "silent"]);
    let mut moving = Moving::lock(&paths, &names).await.unwrap();
    moving.fence(&paths, &hub()).unwrap();
    let first = moving.transfers();
    drop(moving); // The process dies here.
    assert!(ids.iter().all(|id| held(&paths, *id).is_none()));

    let mut again = Moving::lock(&paths, &names).await.unwrap();
    again.fence(&paths, &hub()).unwrap();
    assert_eq!(again.transfers(), first, "the same transfers");
    let decisions = Decisions::from([(first[0], Decision::Took), (first[1], Decision::Refused)]);
    let (moved, not_moved) = again.settle(&paths, &decisions);
    assert_eq!(moved, ["took"]);
    let routes: Vec<&str> = not_moved.iter().map(|n| n.route.as_str()).collect();
    assert_eq!(routes, ["refused", "silent"]);
    assert!(not_moved[1].reason.contains("`latch push team silent`"));
    assert_eq!(held(&paths, ids[0]), None);
    assert_eq!(held(&paths, ids[1]), Some(b"sealed-1".to_vec()));
    assert_eq!(held(&paths, ids[2]), None);
    let store = Store::open(&paths.db_file).unwrap();
    let owner = store.ensure_local_owner(1).unwrap();
    let fences = store.fences(owner).unwrap();
    assert_eq!(fences.len(), 1);
    assert_eq!(fences[0].0, "silent");
    let _ = std::fs::remove_dir_all(&paths.root);
}

/// A token held for one machine is not offered to another.
#[tokio::test]
async fn a_fenced_token_goes_to_no_other_machine() {
    let (paths, ids) = laptop(&["linear"]);
    let routes = ["linear".to_owned()];
    let mut moving = Moving::lock(&paths, &routes).await.unwrap();
    moving.fence(&paths, &hub()).unwrap();
    drop(moving);
    let other = Destination {
        id: "another".to_owned(),
        hub_alias: None,
    };
    let mut moving = Moving::lock(&paths, &routes).await.unwrap();
    moving.fence(&paths, &other).unwrap();
    assert!(moving.is_empty() && moving.offered(ids[0]).is_none());
    let (moved, not_moved) = moving.settle(&paths, &Decisions::new());
    assert!(moved.is_empty());
    assert!(not_moved[0].reason.contains("`latch push team linear`"));
    let _ = std::fs::remove_dir_all(&paths.root);
}

/// A login ends the fence. Its token stays whatever the old transfer's answer is, and moves
/// under a new ID.
#[tokio::test]
async fn a_login_replaces_a_fenced_token() {
    let (paths, ids) = laptop(&["linear"]);
    let routes = ["linear".to_owned()];
    let mut moving = Moving::lock(&paths, &routes).await.unwrap();
    moving.fence(&paths, &hub()).unwrap();
    let old = moving.transfers()[0];
    // An older build logs in: it knows no fence, and leaves it.
    let mut store = Store::open(&paths.db_file).unwrap();
    store
        .put_or_cas_secret(ids[0], None, b"sealed-2", 2)
        .unwrap()
        .stored()
        .unwrap();
    assert!(store.fence_of(ids[0]).unwrap().is_some());
    let refused = Decisions::from([(old, Decision::Refused)]);
    moving.settle(&paths, &refused);
    assert_eq!(held(&paths, ids[0]), Some(b"sealed-2".to_vec()));

    let mut moving = Moving::lock(&paths, &routes).await.unwrap();
    moving.fence(&paths, &hub()).unwrap();
    assert_ne!(moving.transfers()[0], old);
    assert_eq!(moving.offered(ids[0]).unwrap().ciphertext, b"sealed-2");
    let _ = std::fs::remove_dir_all(&paths.root);
}

/// A token revoked here while the other machine decided is gone when that one refuses it, and the
/// answer says so. A login made since is not mistaken for it.
#[tokio::test]
async fn a_refused_token_revoked_meanwhile_is_not_said_to_work() {
    let (paths, ids) = laptop(&["revoked", "again"]);
    let routes = ["revoked", "again"].map(str::to_owned);
    let mut moving = Moving::lock(&paths, &routes).await.unwrap();
    moving.fence(&paths, &hub()).unwrap();
    let refused = moving.decided(|_| Some(Decision::Refused));
    let store = Store::open(&paths.db_file).unwrap();
    store.delete_secret(ids[0]).unwrap();
    log_in(&paths, ids[1]);
    let (_, not_moved) = moving.settle(&paths, &refused);
    let [revoked, again] = &not_moved[..] else {
        panic!("{not_moved:?}")
    };
    assert!(
        revoked.reason.contains("nothing is stored here"),
        "{revoked:?}"
    );
    assert_eq!(held(&paths, ids[0]), None);
    assert!(
        again.reason.contains("The login made here since stays"),
        "{again:?}"
    );
    assert_eq!(held(&paths, ids[1]), Some(b"sealed-2".to_vec()));
    let _ = std::fs::remove_dir_all(&paths.root);
}

/// An archive's tokens: only the copy that was read is deleted, and a route whose copy stays
/// is not reported as moved.
#[tokio::test]
async fn an_archive_deletes_only_what_it_copied() {
    let names = ["gone", "login", "unread"];
    let (paths, ids) = laptop(&names);
    let routes = names.map(str::to_owned);
    let mut moving = Moving::lock(&paths, &routes).await.unwrap();
    for id in &ids[..2] {
        assert!(moving.copies(*id, b"sealed-1"));
    }
    assert!(!moving.copies([9; 16], b"sealed-1"), "it is not locked");
    // A login during the move. The generation is 1 again; the secret is not the same.
    log_in(&paths, ids[1]);
    let (moved, not_moved) = moving.delete_copied(&paths);
    assert_eq!(moved, ["gone"]);
    assert_eq!(not_moved.len(), 1);
    assert_eq!(not_moved[0].route, "login");
    assert_eq!(held(&paths, ids[0]), None);
    assert_eq!(held(&paths, ids[1]), Some(b"sealed-2".to_vec()));
    assert_eq!(held(&paths, ids[2]), Some(b"sealed-1".to_vec()));
    let _ = std::fs::remove_dir_all(&paths.root);
}

/// A copy that can't be deleted is reported as not moved, with what to do.
#[tokio::test]
async fn a_failed_delete_is_not_a_move() {
    let (paths, ids) = laptop(&["linear"]);
    let mut moving = Moving::lock(&paths, &["linear".to_owned()]).await.unwrap();
    assert!(moving.copies(ids[0], b"sealed-1"));
    let mut broken = paths.clone();
    broken.db_file.clone_from(&paths.root);
    let (moved, not_moved) = moving.delete_copied(&broken);
    assert!(moved.is_empty());
    assert!(not_moved[0].reason.contains("revoke linear"));
    let _ = std::fs::remove_dir_all(&paths.root);
}

/// An API key on a route whose kind was changed to `oauth2` is not a login. It is refused before
/// it is held, so it works here throughout.
#[tokio::test]
async fn an_api_key_does_not_move_as_a_login() {
    let (paths, ids) = laptop(&["linear"]);
    let config = "[routes.linear]\nkind = \"oauth2\"\nurl = \"https://mcp.example/mcp\"\n";
    std::fs::write(&paths.config_file, config).unwrap();
    let key = MasterKey::generate().unwrap();
    let secret = br#"{"value":"k","header_name":"authorization","header_prefix":""}"#;
    let sealed = key.seal(&ids[0], secret).unwrap();
    let mut store = Store::open(&paths.db_file).unwrap();
    store.replace_secret(ids[0], &sealed, 2).unwrap();

    let opts = LocalExportOptions {
        move_oauth: true,
        ..Default::default()
    };
    for to in [ExportTo::Archive, ExportTo::Peer(Ok(&hub()))] {
        let refused = prepare_local_bundle(&paths, &key, &opts, to).await;
        assert!(refused.err().unwrap().contains("has an API key"));
        assert!(store.fence_of(ids[0]).unwrap().is_none());
        let row = store.get_secret(ids[0]).unwrap().unwrap();
        // Held and put back, it would have a new time.
        assert_eq!((row.ciphertext, row.rotated_at_ms), (sealed.clone(), 2));
    }
    // A plain backup leaves it out, and does not call it a login.
    let copy = LocalExportOptions::default();
    let copied = prepare_local_bundle(&paths, &key, &copy, ExportTo::Archive).await;
    let (copied, _) = copied.unwrap();
    assert_eq!(copied.keys_skipped, ["linear"]);
    assert!(copied.oauth_skipped.is_empty());
    assert!(copied.bundle.static_secrets.is_empty() && copied.bundle.oauth_secrets.is_empty());
    let _ = std::fs::remove_dir_all(&paths.root);
}
