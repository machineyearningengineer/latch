//! Frozen `v1` wire-format and encrypted-archive golden compatibility tests.
//!
//! These tests decode immutable, checked-in `v1` byte fixtures so future releases can never
//! silently break existing delegated `LeaseChain`s, `PortableGrant`s, or encrypted
//! `LATCH-LOCAL-V1` backup archives, or `LATCH-HUB-DR-V1` Hub backups.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use latch::config::StatePaths;
use latch::custody::crypto::MasterKey;
use latch::grant_bundle::PortableGrant;
use latch::local_clone::restore_local_backup;
use latch::store::Store;
use latch_kernel::{PublicKeyBytes, RouteKey, decode_lease_chain, encode_lease_chain};

/// Immutable v1 `LeaseChain` (root + 1 caveat, budget $1.00, read-only, route `openai`).
const GOLDEN_LEASE_CHAIN_V1: &str = "TENIMQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAWa-fjMsekUzMr2dCn99sFX1xe8aBq2mbZizn7aBDEc6URw0oaLLUh3xa7JGuN6OeZfOI1x-drIqPXUDokgZ3YoA2MMsuwMAAAFAS0wAAAAAAAAAAABWWDDtMsI7aKyo5WcC_arZ3DXWaw-jy4oCpvnKti6nBWYYUbCZIPAB0jeJebaTKLdqOHt7XXYLxp1u3IduFYAOAQEBAQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAohLiFf06qFhPGFQTbNNS-rzRlF6DjHePN3U2bQgHZ0LANjDLLsDAAABQEIPAAAAAAABAQAGAG9wZW5haQEAAPZAzBYCNf6kv3qQaxvrMx6CG3bsi2phz1nOIISRKQ7J719gJ9xGd4b5MhRVLEQ2Z5Rr2u9y10115R_qHI2F-gU";

/// Immutable `LATCH-LOCAL-V1` encrypted archive (passphrase: `"golden-passphrase-v1"`).
const GOLDEN_LOCAL_V1: &str = "TEFUQ0gtTE9DQUwtVjEAAFpaWlpaWlpaWlpaWlpaWlqlpaWlpaWlpaWlpaWKsQXHWUkJ_P-f__Ww3iA_ATDxcrdokq6mR2I9nrQS9a8kuz2JgtsvLV2DAtFdmMsu2ey2LHFuZTuK7kk7GgE5zRGRZ1ZUAd3T7sKySTkx9Y46voVOhq_lq2LFJU9Q_mDLud4GDKA9adkob6epHBLH6u9RBEJj2qaKzfJDkarILHz_9c9VMg14xaN-nZh9untX5SHBu7QvRi1aLoyx1Q6bUbcUrp9jPvO_UhjoKjhHZsIOjl5YJtLEWHpR6pGDgSm0hZvAQv6CDHHp1R8myGwVK5KhmkyPe9n9KEEp_dxUw3YXX8HNG1WFL7PBU6azs8A4S8PSygC7IKdSJmDvC5VRZWwMG5UhP7OoCPePifvtccY0dBRUYauc6Q-XTTyuiJRYegv6ydyqlB1EJUgxvyn4RisGcC6Qx7DJfUGGgBt9RS_SrsyVxD36fSVLZrmkX6yqrh54wu-Mni3wkNLEcPk8ombd1vGXJobJjji4FtXKQp-jYbNSDLky7CQK1eZKHkFgDLTrw7IUVrLFSvpMVwbgLU_s_TvT9RKeoGo4jcKK4UWY5p5N3rb_yITKtdp1flTd-RGHEhBf5w";

/// Immutable `LATCH-HUB-DR-V1` archive written before it carried the OIDC
/// issuer (passphrase: `"golden-hub-passphrase-v1"`, empty database).
const GOLDEN_HUB_DR_V1: &str = "TEFUQ0gtSFVCLURSLVYxAFpaWlpaWlpaWlpaWlpaWlqlpaWlpaWlpaWlpaU-2iSRo8v5lN6csWuQl1j6gtv3mDBprIvsK06kVZyr38bN_V3czIg7CMMbW0rtmYKRjbvsZ4e9JnTuzwoEcTwF6EPbfbRLoIFMkjQeNI1vP4NvaT-hRwZm4pk4eMI2NyxpIaVL5NLyN_VPhwfofLSwybvZDMCEtc-TZnqNu3YHusF5Kjhb5h-NC1yoHtOM5kpx1nKqCS50nbAkhedfnJNBJfVBNyyRn3wSvz8v5CO_xfAHcTj4AkAqQxRrGMXwhm1ilcitxhFN0VlAXpsWUur0XjEaI3hzXcS-hhUaZHE16pj9Ug1JX1bFI3BOUWIrZXoifNowXznid0e_kIDBm9gppez7SJgZQWgHa-a6SoTjJxKoJQPYsbiNfOQ5kN0";

#[test]
fn golden_v1_lease_chain_wire_format_is_immutable() {
    let hub_pk = PublicKeyBytes(
        SigningKey::from_bytes(&[11u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    let vm_pk = PublicKeyBytes(
        SigningKey::from_bytes(&[33u8; 32])
            .verifying_key()
            .to_bytes(),
    );

    let raw = URL_SAFE_NO_PAD.decode(GOLDEN_LEASE_CHAIN_V1).unwrap();
    let decoded = decode_lease_chain(&raw).unwrap();
    assert_eq!(
        encode_lease_chain(&decoded),
        raw,
        "re-encoding golden v1 LeaseChain must remain byte-for-byte identical"
    );

    let verified = decoded
        .verify(&hub_pk, &vm_pk, 1_700_000_000_000, |_, _| false)
        .unwrap();
    assert_eq!(verified.budget_micros(), Some(1_000_000));
    assert!(verified.read_only_only());
    assert!(
        verified
            .routes()
            .contains(&RouteKey::parse("openai").unwrap())
    );
    assert!(
        !verified
            .routes()
            .contains(&RouteKey::parse("stripe").unwrap())
    );
}

#[test]
fn golden_v1_portable_grant_json_decodes() {
    const GOLDEN_GRANT_JSON: &str = r#"{
        "version": 1,
        "jti": "01950000-0000-7000-8000-000000000002",
        "root_lease_id": "01950000-0000-7000-8000-000000000001",
        "endpoint": "https://hub.example.com:8443",
        "hub_pk_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "subject": "alice",
        "role": "owner",
        "lease_chain_b64": "AQID",
        "expires_at_ms": 4102444800000,
        "routes": ["openai"]
    }"#;
    let parsed: PortableGrant = serde_json::from_str(GOLDEN_GRANT_JSON).unwrap();
    assert_eq!(parsed.version, 1);
    assert!(parsed.holder_seed_b64.is_none());
    assert_eq!(parsed.routes, vec!["openai".to_owned()]);
}

#[test]
fn golden_v1_local_backup_archive_restores() {
    let raw = URL_SAFE_NO_PAD.decode(GOLDEN_LOCAL_V1).unwrap();
    let tmp = std::env::temp_dir().join(format!(
        "lgolden-{}",
        &uuid::Uuid::now_v7().simple().to_string()[24..]
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let arch_path = tmp.join("golden.latch");
    std::fs::write(&arch_path, &raw).unwrap();

    let paths = StatePaths::from_root(tmp.join("home"), None);
    let mk = MasterKey::from_bytes([0x42u8; 32]);
    let report =
        restore_local_backup(&arch_path, "golden-passphrase-v1", &paths, &mk, true).unwrap();
    assert_eq!(report.static_keys_sealed, 1);
    assert_eq!(report.oauth_reauth_needed, vec!["linear".to_owned()]);

    let store = Store::open(&paths.db_file).unwrap();
    let owner = store.ensure_local_owner(1_700_000_000_000).unwrap();
    let acct = store.get_account(owner, "openai").unwrap().unwrap();
    let sec = store.get_secret(acct.id).unwrap().unwrap();
    let plain = mk.unseal(&acct.id, &sec.ciphertext).unwrap();
    assert!(String::from_utf8_lossy(plain.as_slice()).contains("sk-golden-123"));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn golden_v1_hub_backup_without_an_issuer_restores() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("hub.dr");
    std::fs::write(&archive, URL_SAFE_NO_PAD.decode(GOLDEN_HUB_DR_V1).unwrap()).unwrap();
    let dst = tmp.path().join("hub");
    let report =
        latch::hub::backup::restore_hub_backup(&archive, "golden-hub-passphrase-v1", &dst).unwrap();
    assert_eq!(
        report.hub_public_key_hex,
        "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    );
    assert!(!report.oidc_issuer);
    let mk =
        MasterKey::parse_hex(&std::fs::read_to_string(dst.join("master.key")).unwrap()).unwrap();
    assert_eq!(mk.as_bytes(), &[0x24u8; 32]);
    assert!(latch::oidc::Issuer::load(&dst).unwrap().is_none());
    Store::open(&dst.join("state.db")).unwrap();
}
