//! Hub backup and restore tests.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::store::UpsertAccount;

#[test]
fn backup_restore_roundtrip_and_wrong_passphrase_fails() {
    let base = std::env::temp_dir().join(format!("latch-dr-test-{}", uuid::Uuid::now_v7()));
    let src = base.join("src");
    let dst = base.join("dst");
    let archive = base.join("hub.dr");
    std::fs::create_dir_all(&src).unwrap();

    let mk = MasterKey::generate().unwrap();
    let mut store = Store::open(&src.join("state.db")).unwrap();
    let owner = store.ensure_local_owner(1_000).unwrap();
    let acct = store
        .upsert_account(&UpsertAccount {
            owner_id: owner,
            route_key: "openai",
            kind: "api-key",
            destination_origin: "https://api.openai.com",
            issuer: None,
            token_origin: None,
            config_json: "{}",
            now_ms: 1_000,
        })
        .unwrap();
    let ct = mk.seal(&acct.id, b"sk-dr-secret-value").unwrap();
    store
        .put_or_cas_secret(acct.id, None, &ct, 1_001)
        .unwrap()
        .stored()
        .unwrap();

    let rep = create_hub_backup(&src, &mk, "correct-horse-battery-staple", &archive).unwrap();
    assert!(rep.archive_bytes > 64);

    // Wrong passphrase must fail authentication.
    assert!(matches!(
        restore_hub_backup(&archive, "wrong-passphrase-1234", &dst),
        Err(BackupError::AuthFailed)
    ));

    // Correct passphrase restores DB, master key, and Hub Ed25519 identity intact.
    let restored = restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).unwrap();
    assert_eq!(restored.hub_public_key_hex, rep.hub_public_key_hex);

    let restored_mk =
        MasterKey::parse_hex(&std::fs::read_to_string(dst.join("master.key")).unwrap()).unwrap();
    let restored_store = Store::open(&dst.join("state.db")).unwrap();
    let restored_acct = restored_store
        .get_account(owner, "openai")
        .unwrap()
        .unwrap();
    let secret_row = restored_store
        .get_secret(restored_acct.id)
        .unwrap()
        .unwrap();
    let plain = restored_mk
        .unseal(&restored_acct.id, &secret_row.ciphertext)
        .unwrap();
    assert_eq!(plain.as_slice(), b"sk-dr-secret-value");

    let _ = std::fs::remove_dir_all(&base);
}

/// A Hub with a database and an issuer whose `ci` grant is retired.
fn hub_with_retired_grant(dir: &Path) -> MasterKey {
    let mk = MasterKey::generate().unwrap();
    Store::open(&dir.join("state.db"))
        .unwrap()
        .ensure_local_owner(1_000)
        .unwrap();
    let key = crate::oidc::IssuerKey::create(KeyBackend::Software, &mk).unwrap();
    let mut issuer = Issuer::new("https://issuer.example.com/latch", "hub-1", key, 1).unwrap();
    issuer
        .bind_grant("ci", "aws:arn:aws:iam::123456789012:role/ci", 2)
        .unwrap();
    issuer.retire_grant("ci", 3).unwrap();
    Issuer::lock(dir).unwrap().save(&issuer).unwrap();
    mk
}

#[test]
fn restore_keeps_retired_grant_names() {
    let base = tempfile::tempdir().unwrap();
    let (src, dst) = (base.path().join("src"), base.path().join("dst"));
    let archive = base.path().join("hub.dr");
    std::fs::create_dir_all(&src).unwrap();
    let mk = hub_with_retired_grant(&src);

    let rep = create_hub_backup(&src, &mk, "correct-horse-battery-staple", &archive).unwrap();
    assert!(rep.oidc_issuer);
    assert!(rep.enclave_keys.is_empty());
    let restored = restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).unwrap();
    assert!(restored.oidc_issuer);
    assert!(restored.live_grants.is_empty());

    let issuer = Issuer::load(&dst).unwrap().unwrap();
    assert_eq!(issuer.instance(), "hub-1");
    let (_, record) = issuer.grants().find(|(n, _)| *n == "ci").unwrap();
    assert_eq!(record.retired, Some(3));
    let err = issuer.check_grant("ci", "aws:arn:aws:iam::123456789012:role/ci");
    assert!(err.unwrap_err().to_string().contains("retired"));
    // The software key still unseals under the restored master key.
    let restored_mk =
        MasterKey::parse_hex(&std::fs::read_to_string(dst.join("master.key")).unwrap()).unwrap();
    let (key, _) = issuer.keys().next().unwrap();
    key.sign(&restored_mk, b"probe").unwrap();
    // `oidc init` refuses an issuer that already exists, so the retired
    // name cannot come back under a fresh issuer with the same id.
    assert!(Issuer::lock(&dst).unwrap().load().unwrap().is_some());

    // Restoring the same archive again is a no-op for the issuer, even
    // after the issuer was republished since.
    let lock = Issuer::lock(&dst).unwrap();
    let mut republished = lock.load().unwrap().unwrap();
    republished.publish(&base.path().join("site"), 99).unwrap();
    lock.save(&republished).unwrap();
    drop(lock);
    restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).unwrap();
}

#[test]
fn an_archive_without_an_issuer_never_replaces_one() {
    let base = tempfile::tempdir().unwrap();
    let (src, dst, old) = (
        base.path().join("src"),
        base.path().join("dst"),
        base.path().join("old"),
    );
    let archive = base.path().join("hub.dr");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&old).unwrap();
    let mk = MasterKey::generate().unwrap();
    Store::open(&old.join("state.db")).unwrap();
    create_hub_backup(&old, &mk, "correct-horse-battery-staple", &archive).unwrap();
    hub_with_retired_grant(&dst);

    let err = restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).unwrap_err();
    assert!(matches!(err, BackupError::IssuerConflict(_)), "{err}");
    assert!(!dst.join("master.key").exists());
    // Into an empty directory it still restores, and says it has no issuer.
    let rep = restore_hub_backup(&archive, "correct-horse-battery-staple", &src).unwrap();
    assert!(!rep.oidc_issuer);
}

#[test]
fn the_issuer_is_restored_before_anything_else() {
    use std::os::unix::fs::PermissionsExt;
    let base = tempfile::tempdir().unwrap();
    let (src, dst) = (base.path().join("src"), base.path().join("dst"));
    let archive = base.path().join("hub.dr");
    std::fs::create_dir_all(&src).unwrap();
    let mk = hub_with_retired_grant(&src);
    create_hub_backup(&src, &mk, "correct-horse-battery-staple", &archive).unwrap();
    // The issuer cannot be written: its directory is read-only.
    let oidc = dst.join("oidc");
    drop(Issuer::lock(&dst).unwrap());
    std::fs::set_permissions(&oidc, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::write(oidc.join("probe"), b"").is_ok() {
        return; // running as root: permissions cannot fail the write
    }
    assert!(restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).is_err());
    std::fs::set_permissions(&oidc, std::fs::Permissions::from_mode(0o700)).unwrap();
    for file in ["state.db", "master.key", "hub-identity.sealed"] {
        assert!(!dst.join(file).exists(), "{file} was written");
    }
}

const PASS: &str = "correct-horse-battery-staple";

fn write_archive(path: &Path, payload: &BackupPayload) {
    let plain = serde_json::to_vec(payload).unwrap();
    std::fs::write(path, seal_archive(&plain, PASS).unwrap()).unwrap();
}

fn payload(mk: &MasterKey, version: u8, issuer: Option<Issuer>) -> BackupPayload {
    BackupPayload {
        version,
        master_key_bytes: mk.as_bytes().to_vec(),
        hub_identity_seed: vec![0x11; 32],
        sqlite_db_bytes: Vec::new(),
        enrollment: None,
        oidc_issuer: issuer,
    }
}

#[test]
fn a_refused_restore_leaves_the_target_unchanged() {
    let base = tempfile::tempdir().unwrap();
    let (src, dst) = (base.path().join("src"), base.path().join("dst"));
    let archive = base.path().join("hub.dr");
    std::fs::create_dir_all(&src).unwrap();
    let mk = hub_with_retired_grant(&src);
    let issuer = Issuer::load(&src).unwrap().unwrap();
    // The issuer checks pass; the enrollment is refused after them.
    let mut bad_pin = payload(&mk, 2, Some(issuer.clone()));
    bad_pin.enrollment = Some(crate::store::presence::Enrollment::Mac {
        public: vec![1],
        wrapped: vec![2],
    });
    // The version says whether an issuer is present, so a binary that
    // predates it refuses an archive with one instead of dropping it.
    // Issuer state in a format this binary does not know.
    let mut state = serde_json::to_value(&issuer).unwrap();
    state["version"] = 99.into();
    let future: Issuer = serde_json::from_value(state).unwrap();
    let refused = [
        bad_pin,
        payload(&mk, 1, Some(issuer.clone())),
        payload(&mk, 2, None),
        payload(&mk, 3, Some(issuer)),
        payload(&mk, 2, Some(future)),
    ];
    std::fs::create_dir_all(&dst).unwrap();
    #[cfg(unix)]
    let mode = || {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o750)).unwrap();
    }
    for (i, p) in refused.iter().enumerate() {
        write_archive(&archive, p);
        let err = restore_hub_backup(&archive, PASS, &dst).unwrap_err();
        assert!(
            matches!(err, BackupError::InvalidArchive | BackupError::Oidc(_)),
            "case {i}: {err}"
        );
        #[cfg(unix)]
        assert_eq!(mode(), 0o750, "case {i}: permissions changed");
        assert!(!dst.join("oidc").join("issuer.json").exists(), "case {i}");
        for file in ["state.db", "master.key", "hub-identity.sealed"] {
            assert!(!dst.join(file).exists(), "case {i}: {file} was written");
        }
    }
    create_hub_backup(&src, &mk, PASS, &archive).unwrap();
    restore_hub_backup(&archive, PASS, &dst).unwrap();
    assert!(Issuer::load(&dst).unwrap().is_some());
}

#[test]
fn backup_reports_issuer_keys_its_master_key_cannot_open() {
    let base = tempfile::tempdir().unwrap();
    let src = base.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    let mk = hub_with_retired_grant(&src);
    // The issuer's pending key was made under another master key file.
    let other = MasterKey::generate().unwrap();
    let stray = crate::oidc::IssuerKey::create(KeyBackend::Software, &other).unwrap();
    let kid = stray.kid().to_owned();
    let issuer = Issuer::new("https://issuer.example.com/latch", "hub-1", stray, 5).unwrap();
    Issuer::lock(&src).unwrap().save(&issuer).unwrap();
    let rep = create_hub_backup(&src, &mk, PASS, &base.path().join("hub.dr")).unwrap();
    assert_eq!(rep.unusable_keys, vec![kid.clone()]);
    assert_eq!(rep.pending_key, Some((kid, KeyBackend::Software)));
}

#[test]
fn restore_refuses_the_same_key_id_with_other_material() {
    let base = tempfile::tempdir().unwrap();
    let (src, dst) = (base.path().join("src"), base.path().join("dst"));
    let archive = base.path().join("hub.dr");
    std::fs::create_dir_all(&src).unwrap();
    let mk = hub_with_retired_grant(&src);
    create_hub_backup(&src, &mk, PASS, &archive).unwrap();
    let mut state = serde_json::to_value(Issuer::load(&src).unwrap().unwrap()).unwrap();
    state["keys"][0]["key"]["material"] = "ZGFtYWdlZA==".into();
    let damaged: Issuer = serde_json::from_value(state).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    Issuer::lock(&dst).unwrap().save(&damaged).unwrap();
    let err = restore_hub_backup(&archive, PASS, &dst).unwrap_err();
    assert!(matches!(err, BackupError::IssuerConflict(_)), "{err}");
    assert!(!dst.join("master.key").exists());
}

#[test]
fn restore_notes_always_ask_for_later_retirements_and_quote_paths() {
    let rep = BackupReport {
        archive_bytes: 0,
        sqlite_bytes: 0,
        hub_public_key_hex: String::new(),
        oidc_issuer: true,
        enclave_keys: vec!["k1".to_owned()],
        live_grants: Vec::new(),
        pending_key: Some(("k2".to_owned(), KeyBackend::Software)),
        unusable_keys: Vec::new(),
    };
    let notes = restore_notes(&rep, Path::new("/srv/hub's state")).join("\n");
    assert!(
        notes.contains("retire again every grant retired since"),
        "{notes}"
    );
    assert!(notes.contains("still signs for: none"), "{notes}");
    assert!(
        notes.contains("--state-dir '/srv/hub'\\''s state'"),
        "{notes}"
    );
    // The pending software key is published and activated, not replaced.
    assert!(
        notes.contains("activate the pending software key k2"),
        "{notes}"
    );
    assert!(!notes.contains("--prepare"), "{notes}");
    let enclave_next = BackupReport {
        pending_key: Some(("k1".to_owned(), KeyBackend::Enclave)),
        ..rep
    };
    let notes = restore_notes(&enclave_next, Path::new("/srv/hub")).join("\n");
    assert!(notes.contains("rotate --prepare --replace-next"), "{notes}");
}

#[test]
fn restore_refuses_to_replace_a_different_issuer() {
    let base = tempfile::tempdir().unwrap();
    let (src, dst) = (base.path().join("src"), base.path().join("dst"));
    let archive = base.path().join("hub.dr");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    let mk = hub_with_retired_grant(&src);
    create_hub_backup(&src, &mk, "correct-horse-battery-staple", &archive).unwrap();

    let other = MasterKey::generate().unwrap();
    let key = crate::oidc::IssuerKey::create(KeyBackend::Software, &other).unwrap();
    let theirs = Issuer::new("https://issuer.example.com/latch", "hub-1", key, 9).unwrap();
    Issuer::lock(&dst).unwrap().save(&theirs).unwrap();

    let err = restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).unwrap_err();
    assert!(matches!(err, BackupError::IssuerConflict(_)), "{err}");
    assert!(!dst.join("state.db").exists());
    assert!(!dst.join("master.key").exists());
    let kept = Issuer::load(&dst).unwrap().unwrap();
    assert_eq!(kept.grants().count(), 0);
}

#[test]
fn enclave_issuer_keys_are_reported_and_never_sign_elsewhere() {
    let base = tempfile::tempdir().unwrap();
    let (src, dst) = (base.path().join("src"), base.path().join("dst"));
    let archive = base.path().join("hub.dr");
    std::fs::create_dir_all(&src).unwrap();
    let mk = hub_with_retired_grant(&src);
    // Mark the key as Enclave-held, the way a Mac Hub writes it. Its
    // material is then a wrapped blob only that Enclave can open.
    let path = src.join("oidc").join("issuer.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    state["keys"][0]["key"]["backend"] = "enclave".into();
    state["keys"][0]["key"]["material"] = "bm90LWEtd3JhcHBlZC1rZXk=".into();
    state["keys"][0]["state"] = "active".into();
    std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();

    let rep = create_hub_backup(&src, &mk, "correct-horse-battery-staple", &archive).unwrap();
    assert_eq!(rep.enclave_keys.len(), 1);
    let restored = restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).unwrap();
    assert_eq!(restored.enclave_keys, rep.enclave_keys);
    let issuer = Issuer::load(&dst).unwrap().unwrap();
    assert!(
        issuer
            .grants()
            .any(|(n, r)| n == "ci" && r.retired.is_some())
    );
    #[cfg(not(target_os = "macos"))]
    {
        let (key, _) = issuer.keys().next().unwrap();
        let err = key.sign(&mk, b"probe").unwrap_err().to_string();
        assert!(err.contains("rotate the issuer key"), "{err}");
    }
}

#[test]
fn a_folder_closed_to_new_files_still_gets_its_backup() {
    use std::os::unix::fs::PermissionsExt;
    let base = tempfile::tempdir().unwrap();
    let folder = base.path().join("closed");
    let archive = folder.join("hub.dr");
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(&archive, b"last").unwrap();
    mode(&folder, 0o500);
    let written = super::write_archive(&archive, b"new");
    mode(&folder, 0o700);
    written.unwrap();
    assert_eq!(std::fs::read(&archive).unwrap(), b"new");
    let made = std::fs::metadata(&archive).unwrap().permissions().mode();
    assert_eq!(made & 0o777, 0o600);
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
}

#[test]
fn a_share_that_cannot_sync_is_written_in_place_but_a_full_disk_is_not() {
    for e in [Errno::NOTSUP, Errno::OPNOTSUPP, Errno::INVAL, Errno::BUSY] {
        assert!(must_write_in_place(&e.into()), "{e:?}");
    }
    for e in [Errno::NOSPC, Errno::FBIG, Errno::IO] {
        assert!(!must_write_in_place(&e.into()), "{e:?}");
    }
}

/// latch reads a key in systemd's credential store before `master.key`, so the restored key
/// would not be the one it uses.
#[cfg(not(target_os = "macos"))]
#[test]
fn a_restore_beside_a_key_in_the_credential_store_changes_nothing() {
    let base = tempfile::tempdir().unwrap();
    let (src, dst) = (base.path().join("src"), base.path().join("dst"));
    for dir in [&src, &dst] {
        std::fs::create_dir(dir).unwrap();
    }
    let archive = base.path().join("hub.dr");
    let mk = hub_with_retired_grant(&src);
    create_hub_backup(&src, &mk, "correct-horse-battery-staple", &archive).unwrap();
    let stored = dst.join("master.key.cred");
    std::fs::write(&stored, "another key").unwrap();

    let refused = restore_hub_backup(&archive, "correct-horse-battery-staple", &dst);
    let said = refused.unwrap_err().to_string();
    assert!(said.contains("master.key.cred"), "{said}");
    // It did not open, so which key it holds is not known.
    assert!(said.contains("could not open"), "{said}");
    assert!(!said.contains("holds another"), "{said}");
    assert_eq!(std::fs::read_dir(&dst).unwrap().count(), 1, "it wrote");
    assert_eq!(std::fs::read_to_string(&stored).unwrap(), "another key");

    std::fs::remove_file(&stored).unwrap();
    restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).unwrap();
    let key = crate::custody::crypto::load_hub_master_key(&dst, None).unwrap();
    assert_eq!(key.as_bytes(), mk.as_bytes());
}
