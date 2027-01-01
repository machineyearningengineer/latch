//! Frozen `v1` wire-format and encrypted-archive golden compatibility tests.
//!
//! These tests decode immutable, checked-in `v1` byte fixtures so future releases can never
//! silently break existing delegated `LeaseChain`s, `PortableGrant`s, or encrypted
//! `LATCH-LOCAL-V1` backup archives, or `LATCH-HUB-DR-V1` Hub backups.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use latch::config::StatePaths;
use latch::custody::crypto::MasterKey;
use latch::grant_bundle::PortableGrant;
use latch::local_clone::restore_local_backup;
use latch::store::queries_custody::MOVES_DDL;
use latch::store::{Store, UpsertAccount};
use latch_kernel::{PublicKeyBytes, RouteKey, decode_lease_chain, encode_lease_chain};

/// Immutable v1 `LeaseChain` (root + 1 caveat, budget $1.00, read-only, route `openai`).
const GOLDEN_LEASE_CHAIN_V1: &str = "TENIMQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAWa-fjMsekUzMr2dCn99sFX1xe8aBq2mbZizn7aBDEc6URw0oaLLUh3xa7JGuN6OeZfOI1x-drIqPXUDokgZ3YoA2MMsuwMAAAFAS0wAAAAAAAAAAABWWDDtMsI7aKyo5WcC_arZ3DXWaw-jy4oCpvnKti6nBWYYUbCZIPAB0jeJebaTKLdqOHt7XXYLxp1u3IduFYAOAQEBAQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAohLiFf06qFhPGFQTbNNS-rzRlF6DjHePN3U2bQgHZ0LANjDLLsDAAABQEIPAAAAAAABAQAGAG9wZW5haQEAAPZAzBYCNf6kv3qQaxvrMx6CG3bsi2phz1nOIISRKQ7J719gJ9xGd4b5MhRVLEQ2Z5Rr2u9y10115R_qHI2F-gU";

/// Immutable `LATCH-LOCAL-V1` encrypted archive (passphrase: `"golden-passphrase-v1"`).
const GOLDEN_LOCAL_V1: &str = "TEFUQ0gtTE9DQUwtVjEAAFpaWlpaWlpaWlpaWlpaWlqlpaWlpaWlpaWlpaWKsQXHWUkJ_P-f__Ww3iA_ATDxcrdokq6mR2I9nrQS9a8kuz2JgtsvLV2DAtFdmMsu2ey2LHFuZTuK7kk7GgE5zRGRZ1ZUAd3T7sKySTkx9Y46voVOhq_lq2LFJU9Q_mDLud4GDKA9adkob6epHBLH6u9RBEJj2qaKzfJDkarILHz_9c9VMg14xaN-nZh9untX5SHBu7QvRi1aLoyx1Q6bUbcUrp9jPvO_UhjoKjhHZsIOjl5YJtLEWHpR6pGDgSm0hZvAQv6CDHHp1R8myGwVK5KhmkyPe9n9KEEp_dxUw3YXX8HNG1WFL7PBU6azs8A4S8PSygC7IKdSJmDvC5VRZWwMG5UhP7OoCPePifvtccY0dBRUYauc6Q-XTTyuiJRYegv6ydyqlB1EJUgxvyn4RisGcC6Qx7DJfUGGgBt9RS_SrsyVxD36fSVLZrmkX6yqrh54wu-Mni3wkNLEcPk8ombd1vGXJobJjji4FtXKQp-jYbNSDLky7CQK1eZKHkFgDLTrw7IUVrLFSvpMVwbgLU_s_TvT9RKeoGo4jcKK4UWY5p5N3rb_yITKtdp1flTd-RGHEhBf5w";

/// Immutable `LATCH-LOCAL-V1` archive from when `latch backup --move-oauth` put logins in it
/// (passphrase: `"golden-passphrase-v1"`): a login for `linear`, an API key for `openai`, an API
/// key archived as a login for `rekinded`, whose kind was changed to `oauth2`, and a login archived
/// as a key for `notes`, whose kind was changed from it.
const GOLDEN_LOCAL_V1_WITH_LOGINS: &str = "TEFUQ0gtTE9DQUwtVjEAAAW7fWzJUY_3CPeyolP5yVnkLefDSl74t3zUeihfel5WgJc5n8okOuKmDUeFFF-ptT8RVpFf9c4zM9SnmbTBMfVboSHi5VeIakjMc4OVg0qVRgu07YPyEJuGn85WQBG0z5IpOlET3fgyGWeOmJxhy8G2jDoXT1Lak6tYqhp5Rcv2ZYdGYDJq_AdW4VqohZdtSL0Hvjs1HfxEZC9zaV-mQFpUr0l73618JrG0c1Wi6a-5gjVwrWsgD8IlZAnNGsDYVCuKz6m2WhJSsSfe7w1fscsFVvsPtXxTw3F7SrPvMUXQr7dyt4-ySA9ovUjJReuPANsoZyincVw8yXrOaRplAOBxBYEpHS-xXUGg8BJ2zdLLqnPMGkIavQJHq2hODN1CGOtoC87QKzNAbjaxSRLB9n4j2KDt1Mw3aB97V78e9PptFPqG_xJnKuGmUPb_XvNZ-cgzvPuaXeMvutylFciHRG9EuoaqfHdDMdOWodlgJS9KZxZDzcXhGsrSojrGvkpF3ZSn8MB0KlS4CBNhWpKZ30ztST4-CmAlT8CUmf-p1QOuAgg9gjVVVW9FpPzDSCJ7BTU6-8LPhupuwJnlpcGe4UK0JmqXKfUaZF638DtiVBvjW5sYiWBARyOa3fyOFRbMnmGluadBBjwObBncHujR9iZkypmYxI4Xun0hUE-GdkAj_iiUDg-ZDx20DvJ1IS0se6LeghOlKFSqE9x2KnQ6_DGr08i3u2MAMDpqE9W61WMkW4OneLcuuhUDGqwx9erpA8XISzHqF2Q36LnMGnoRgzlHILFGbRY2GyyPDzA1hnO_Uq9rhvwJnzYV_ZeGn5H3Jx2vsndz3jtZogbsKsF6ejwbte41QvPHgkt3hhUb8T2zeBEBAkP9dVCFtI-GeF2jdgsH2rYSJwC6fMhLNqi50Si41NKnV7sAYBp8MqSMR4a11VcM_hJVi8TuiFdmJ6JLB3bSloN0B7LirPo7ja-3zkermlID5NvKSp04s1-_tamWADQQBQW7l424QWXTqw3PTBHb0rwyIKn_N3Bfu6075aUCk6rkToPE70BoXRLobUd2KeaHYhneGcmNjVZOaDgCZWBeptB0-o5JbRfxxt2M_kvLAyxHKZgVkxufzIK6jFkfEzkpeEglnqJtP__vM2cZmXh-KNIQe9GCbWvFaFo2R4U7HR4e0Mo36PyVpIOWTG4iS8_t80kEd2FBDC_ww1XiNLu3Z_ogdVwlk1gUXWNr2GtdHnj-WcCy8oYHPIcK-srIfwx0X_doewRRB3OYYq-fAQO3eXunCmACjU9EL4kxupSh7EG4U8a55mip-E8VEqJduJImmqMdleBHO0rYjAPBybH4YGo-BynTs4zjwQkIrg5G4qshke9ExpmOwb1peoaFnTujKsnpB-BGiiHKALZxRYkI8ngnjmSd1BwpdVx8-2yjHZlHzan9y7EBXshA0Jvgs5tiGuzJ4TRz66Ij1SanaUb61CJAUnffbp0fuGU2uCs4Zns73tSGgqax2mxbYftD7ldNwIVhxLL47CIVrQpcCuq2y58t3twPI8I4sv_GGKykBrAewlqnZ-WXZaGflz1gTcN43HaF32JDYSYes2JGgMGHAvDg6VvEhZcj--lBMIIsqg4cmNTb2gqlPk6l6EmpREF4jDp44hBd0y4_1evuKnhZE6NS_LO5h_B9wJt0QCVywCHrT6XedZWoIHQkRbFP5tUvclwa9oHQmvYhmiFFdLKNioPYuUSwGOPLrPDIw93qaG7HAUHikmn1hLv6gX7YgvTSSzlz8mg2N4QHbxAekaeTGNWRbNHSTCCoY_LhDlI9vdc4RqKq_9AN4xnqhI9ooLzcwZkCkK9au5wA693kWzksvuDTk6-cg_2Wd_IaKUQaqHk_ymqkTiR9ExiLWzOjLW7UUMSKVkQauAeXF_znLEsiYAyoT6KDJg8z_mW1D2ZFsEgAkX8aZ22nia7iKAGdrOEwbOunzeKQGPh6rhYx3TsqkMKQltmGPyLENczBKDsN225dYbKkHVs-aedEROUZT-w8U6FR05LxQxF97iMb-VnQBCuruMxdzMcr3-gqYkN-2jpJvpgrB91EKqDqbLaGJcr_-zOfbJQ833D8EzBJUEggwdON28ulPaz1LS_QtdFipHgv3WPtkbvzc0yrxS7WwO0J2litpiS3uCrbpEh-iQiSjq82ePYeC0klNIl7INgVzV9mS5wm9AFarCOz_WP98Mhyp2ksj4CjWYD5Ue1l5t_eJ6EGSa64PEghD4DEFe6N5VUpoB2hDBtsq0pvnvnSnsseHdIyJEyblsvVAg9Hpmx2I_3efTQLX0NQqGU_hem8BqgoptMKm2dnxDPY14jXhxkBXtdSNj4E6AUa_C2A-Ir2vFYMxgI4S1Fik_ikuA8SV_wlmUIY2GE7ETShQpJ9NjFDD5FRIOGr2JghbmtKcKZZRza-RykG78UcIRnGaHRe9Gjcsyt9tgG2kxA9O_Si4hhakaDA2seuzuf1EpVj";

/// Immutable `LATCH-HUB-DR-V1` archive written before it carried the OIDC
/// issuer (passphrase: `"golden-hub-passphrase-v1"`, empty database).
const GOLDEN_HUB_DR_V1: &str = "TEFUQ0gtSFVCLURSLVYxAFpaWlpaWlpaWlpaWlpaWlqlpaWlpaWlpaWlpaU-2iSRo8v5lN6csWuQl1j6gtv3mDBprIvsK06kVZyr38bN_V3czIg7CMMbW0rtmYKRjbvsZ4e9JnTuzwoEcTwF6EPbfbRLoIFMkjQeNI1vP4NvaT-hRwZm4pk4eMI2NyxpIaVL5NLyN_VPhwfofLSwybvZDMCEtc-TZnqNu3YHusF5Kjhb5h-NC1yoHtOM5kpx1nKqCS50nbAkhedfnJNBJfVBNyyRn3wSvz8v5CO_xfAHcTj4AkAqQxRrGMXwhm1ilcitxhFN0VlAXpsWUur0XjEaI3hzXcS-hhUaZHE16pj9Ug1JX1bFI3BOUWIrZXoifNowXznid0e_kIDBm9gppez7SJgZQWgHa-a6SoTjJxKoJQPYsbiNfOQ5kN0";

/// Immutable `LATCH-HUB-DR-V1` archive, payload version 2: the same Hub as
/// above plus an OIDC issuer with an active software key under the master
/// key, grant `ci` bound then retired, and grant `deploy` bound. Passphrase
/// `golden-hub-passphrase-v2`.
const GOLDEN_HUB_DR_V2_ISSUER: &str = "TEFUQ0gtSFVCLURSLVYxAMCo-Fz1e3h5GzHUtX57eH1oDn_dRbjS7P2rJa936aFlwLbneWaWZ1Ej81eUi5dY5srWcR2FokUC5v_jgqOZuzeZdvSIBGlzgJc53hj2Igu2S-iqFhhIvKQm9Q3481mGvcw66ZdAyg2Kchrydzq0mOpEcx8zIDTPtUQrkirxyCnk9gy28bl1VO0Wk5i-fPDs_BlUfVI3jqDX9j0y7LdWV8c0s8i9SOwwud-dm0oA1UswglEyqRuFFRuG8pOkJYqK0vfz7jYmoNehFNOT338NvYgbQvgj68spl8IK32eH-P0ANiPOgMxiUSU3miHH0TN8GeiXjz2fNo_UcNoyVfklwpWeLFRifP0Agr-oWozUbVaxM9801jDHYxm0rS-Vl-QuOCaZsLQ8LLgK2pC6G7fxBrbaK5UJ_uvFTY_WNCynD36T_rb7M9a-UR8C36riN9UxBPNusqLhYs5usWFhH-tlSA3IEu7QNMH_CDrTXnzz6FSrw9kMuyqu5VcTrWFPkpNtcWX4iJSCSiytBsqyjL8HgpzXE_h-NPYy6_v6HdNYFfnZtkJ36sAZgvm8Rq-a1RPzSiD7FgjXVEpxnM-mXsDVMTA5HyaMxw-elmuk134-Ezqf0uRR3sDpazLxT0K2YPj4pPwmCDYQAcpm8B37jlynTyl368o5VKbp7vT8M0OvOpTqz0gArEzV14u1tgV0fE9doEK7Hxnfl3uPXMeuiLe1hE4KhwA4xUm9KisZ7pskFhDb9Mdr8X8tyR665WxqxqzFZ6LSiSgIN7_wFiX_ghZjfSqyeJJ6S5kFQWX0IboEswHBGCFSY6f2qjB87pLNA16hly1-bTsV1ThoP-dPg6eCWsY0lY0GVSN3aT_yNk650PRsyZPvKbX3EIAvepse2MmQlTFF2KvHzvSlwW50R-7PL6JJCKjeEW2wqR_6o9lOgn1rSmT3eLlRQ4sV1jgVNQP053vDkIDFJeMP_S9v7yZEjXWvv0BdsQcJpszqIA2-7sC4i2hvQBTsJp5qRYtsu11NS_HVeUZscBMEWA2wf3BrbDcJ-JcQ5rsaTU0Hque-R8M6-IUwrxrmO6R7WVQYIGz-GrLIrWS4yNoVm71WrtspS3tSgE2TeZZt8T380ElZhBr0PT-9Q1glfiYgyRBVkC--XI3FrET2VicX5NNTUInmk9F973DKcxmOtgJP8jx6TNpnROCtaLQ0Lj8zcf32Bb_DACspa_9Q0jUfwt91pdPk20hQn4WWoP2Pv2e0Da4n1BgVKgOUOXRu5HIF5DAWv0e5140JrZuPjWZHRWq_SQJFVj2OyDo6LEwKpaZzCC03srttBuNy7k6RbezUX73gNoDF13mWeJpcrNicxWh1Tbq2d-32mNwhEC2pfOk8tRYu_4lRMGZUHNF5PyHZhmPPSedtpeauWiM9de3mJcwGMlw1wtT3pJ5TBexVxTUdPkkBQn4gvDsrxQ";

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

/// Its logins are left in the archive and named, so no two machines get one from there, and a login
/// this machine has already stays, held for a move or not. All else is restored.
#[test]
fn golden_v1_local_backup_with_logins_restores_all_else() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("golden.latch");
    let raw = URL_SAFE_NO_PAD.decode(GOLDEN_LOCAL_V1_WITH_LOGINS).unwrap();
    std::fs::write(&archive, &raw).unwrap();
    let mk = MasterKey::from_bytes([0x42u8; 32]);
    let own = r#"{"access_token":"own","refresh_token":"own","token_type":"Bearer","expires_at_ms":null,"scope":null,"client_id":"c","token_endpoint":"https://own.example","token_endpoint_auth_method":"none","issuer":"https://own.example"}"#;

    for has in ["nothing", "logins", "held logins", "logins for other URLs"] {
        let home = tmp.path().join(has);
        let paths = StatePaths::from_root(home.clone(), None);
        paths.ensure_dirs().unwrap();
        let key_file = home.join("k");
        std::fs::write(&key_file, "42".repeat(32)).unwrap();
        std::fs::set_permissions(&key_file, PermissionsExt::from_mode(0o600)).unwrap();
        let mut store = Store::open(&paths.db_file).unwrap();
        let owner_id = store.ensure_local_owner(1).unwrap();
        let db = rusqlite::Connection::open(&paths.db_file).unwrap();
        db.execute_batch(MOVES_DDL).unwrap();
        let mut config = String::new();
        let elsewhere = has == "logins for other URLs";
        for (route_key, origin) in [
            ("linear", "https://mcp.linear.example"),
            ("rekinded", "https://rekinded.example"),
        ] {
            if has == "nothing" {
                break;
            }
            let origin = if elsewhere {
                "https://own.example"
            } else {
                origin
            };
            config += &format!("[routes.{route_key}]\nkind = \"oauth2\"\nurl = \"{origin}/mcp\"\n");
            let account = store.upsert_account(&UpsertAccount {
                owner_id,
                route_key,
                kind: "oauth2",
                destination_origin: origin,
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: 1,
            });
            let id = account.unwrap().id;
            let sealed = mk.seal(&id, own.as_bytes()).unwrap();
            if has != "held logins" {
                let stored = store.put_or_cas_secret(id, None, &sealed, 1).unwrap();
                stored.stored().unwrap();
            } else {
                db.execute(
                    "INSERT INTO custody_fences VALUES (?1, ?2, 'hub-key', 'team', ?3, 1)",
                    rusqlite::params![&id[..], &uuid::Uuid::now_v7().as_bytes()[..], sealed],
                )
                .unwrap();
            }
        }
        std::fs::write(&paths.config_file, config).unwrap();
        // What the route has, stored or held.
        let kept = |route: &str| {
            let account = store.get_account(owner_id, route).unwrap()?;
            let stored = store.get_secret(account.id).unwrap().map(|s| s.ciphertext);
            let held = "SELECT ciphertext FROM custody_fences WHERE account_id = ?1";
            let held = db.query_row(held, [&account.id[..]], |r| r.get(0)).ok();
            assert!(stored.is_none() || held.is_none(), "{route} has both");
            let plain = mk.unseal(&account.id, &stored.or(held)?).unwrap();
            Some(String::from_utf8(plain.as_slice().to_vec()).unwrap())
        };

        // A script that reads only the JSON is told too.
        for json in [&[][..], &["--json"]] {
            let app = latch_kernel::brand::APP_NAME.to_ascii_uppercase();
            let out = std::process::Command::new(env!("CARGO_BIN_EXE_latch"))
                .arg("restore")
                .arg(&archive)
                .args(["--passphrase-env", "TEST_PASSPHRASE"])
                .args(json)
                .env(format!("{app}_HOME"), &home)
                .env(format!("{app}_MASTER_KEY_FILE"), &key_file)
                .env("TEST_PASSPHRASE", "golden-passphrase-v1")
                .output()
                .unwrap();
            let (said, warned) = (
                String::from_utf8(out.stdout).unwrap(),
                String::from_utf8(out.stderr).unwrap(),
            );
            // Its own login does not go to the archive's URL either, unless a person says so.
            assert_eq!(out.status.code(), Some(i32::from(elsewhere)), "{warned}");
            assert_eq!(warned.contains("nobody was there to ask"), elsewhere);
            assert!(warned.contains("not restored: linear, notes."), "{warned}");
            assert!(!format!("{said}{warned}").contains("golden-"), "{said}");
            let key_left_out =
                warned.contains("not restored, as their routes have a login here: rekinded");
            assert_eq!(key_left_out, has != "nothing", "{has}: {warned}");
            // A route that keeps its URL keeps its login for it.
            let to_log_in: &[&str] = if elsewhere {
                &["notes"]
            } else {
                &["linear", "notes", "rekinded"]
            };
            if json.is_empty() {
                assert!(!said.contains("moved OAuth routes"), "{said}");
                for route in to_log_in {
                    assert!(said.contains(route), "{said}");
                }
            } else {
                let report: serde_json::Value = serde_json::from_str(&said).unwrap();
                let (refused, skipped) = (["linear", "notes"], ["rekinded"]);
                let skipped = &skipped[..usize::from(has != "nothing")];
                assert_eq!(report["oauth_refused"], serde_json::json!(refused));
                assert_eq!(report["keys_skipped"], serde_json::json!(skipped));
                assert_eq!(report["oauth_restored"], serde_json::json!([]));
                assert_eq!(
                    report["static_keys_sealed"],
                    if has == "nothing" { 2 } else { 1 }
                );
                let mut needed: Vec<String> =
                    serde_json::from_value(report["oauth_reauth_needed"].clone()).unwrap();
                needed.sort();
                assert_eq!(needed, to_log_in);
                let kept = report["url_kept"].as_array().unwrap();
                assert_eq!(kept.len(), if elsewhere { 2 } else { 0 });
            }
            if has == "nothing" {
                assert_eq!(kept("linear"), None);
                assert!(kept("rekinded").unwrap().contains("sk-golden-rekinded"));
            } else {
                assert_eq!(kept("linear").unwrap(), own, "{has}");
                assert_eq!(kept("rekinded").unwrap(), own, "{has}");
            }
            let config = std::fs::read_to_string(&paths.config_file).unwrap();
            assert_eq!(config.contains("linear.example"), !elsewhere, "{config}");
            assert_eq!(kept("notes"), None);
            assert!(kept("openai").unwrap().contains("sk-golden-openai"));
        }
    }
    assert_eq!(std::fs::read(&archive).unwrap(), raw);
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

#[test]
fn golden_hub_backup_with_an_issuer_restores_its_grants_and_signs() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("hub.dr");
    let raw = URL_SAFE_NO_PAD.decode(GOLDEN_HUB_DR_V2_ISSUER).unwrap();
    std::fs::write(&archive, raw).unwrap();
    let dst = tmp.path().join("hub");
    let report =
        latch::hub::backup::restore_hub_backup(&archive, "golden-hub-passphrase-v2", &dst).unwrap();
    assert_eq!(
        report.hub_public_key_hex,
        "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    );
    assert!(report.oidc_issuer);
    assert!(report.enclave_keys.is_empty());
    assert_eq!(report.live_grants, vec!["deploy".to_owned()]);
    let mk =
        MasterKey::parse_hex(&std::fs::read_to_string(dst.join("master.key")).unwrap()).unwrap();
    assert_eq!(mk.as_bytes(), &[0x24u8; 32]);
    let issuer = latch::oidc::Issuer::load(&dst).unwrap().unwrap();
    assert_eq!(issuer.issuer(), "https://issuer.example.com/latch");
    let ci = "aws:arn:aws:iam::123456789012:role/ci";
    let deploy = "aws:arn:aws:iam::123456789012:role/deploy";
    let grants: Vec<_> = issuer
        .grants()
        .map(|(n, r)| (n.to_owned(), r.binding.clone(), r.retired.is_some()))
        .collect();
    assert_eq!(
        grants,
        vec![
            ("ci".to_owned(), ci.to_owned(), true),
            ("deploy".to_owned(), deploy.to_owned(), false),
        ]
    );
    assert!(
        issuer.check_grant("ci", ci).is_err(),
        "a tombstone signs nothing"
    );
    // Already bound to the same role: usable, nothing new to reserve.
    assert!(!issuer.check_grant("deploy", deploy).unwrap());
    let request = latch::oidc::TokenRequest {
        grant: "deploy",
        audience: "sts.amazonaws.com",
        lease_id: "lease-golden",
    };
    issuer.mint(&mk, &request, 1_700_000_100).unwrap();
    let retired = latch::oidc::TokenRequest {
        grant: "ci",
        ..request
    };
    assert!(issuer.mint(&mk, &retired, 1_700_000_100).is_err());
}

/// A push as 0.4.0 sends it, and one that says every rule of its route's tools. Both are read by
/// every later version, and the second is still written as it is here.
#[test]
fn golden_v1_custody_push_is_immutable() {
    use latch::hub::custody_sync::HubCustodyPushRequest;
    const OLDER: &str = r#"{"dry_run":false,"routes":[{"key":"linear","kind":"http","url":"https://mcp.example","allow_unpriced":false,"allow_loopback":false,"blocked_tools":["drop"],"credential_kind":"api-key","secret_value":"made-up","config_json":"{}"}]}"#;
    const RULED: &str = r#"{"dry_run":false,"routes":[{"key":"linear","kind":"http","url":"https://mcp.example","allow_unpriced":false,"allow_loopback":false,"blocked_tools":["drop"],"credential_kind":"api-key","secret_value":"made-up","config_json":"{}","mcp":true,"tool_rules":{"blocked_tools":["drop"],"gate_tools":["send"],"ungated_operations":{"send":["list"]},"ungated_listing":["send"],"ungated_limits":{"send":{"per_minute":2,"per_day":5}},"allow_destructive":true,"require_env":["CI"],"argument_rules":[{"name":"env","tool":"deploy","argument":["to","env"],"allow":["test",1,true]},{"name":"region","path":"/v1","methods":["POST"],"argument":"region","match":["eu-*"],"optional":true}]}},{"key":"notion","kind":"http","url":"https://mcp.example","allow_unpriced":false,"allow_loopback":false,"blocked_tools":[],"credential_kind":"api-key","secret_value":"made-up","config_json":"{}","tool_rules_unchanged":true}]}"#;
    for golden in [OLDER, RULED] {
        let push: HubCustodyPushRequest = serde_json::from_str(golden).unwrap();
        assert_eq!(serde_json::to_string(&push).unwrap(), golden);
    }
    let older: HubCustodyPushRequest = serde_json::from_str(OLDER).unwrap();
    assert!(older.routes[0].tool_rules.is_none() && !older.routes[0].tool_rules_unchanged);
}

/// What a Hub's operator is told of routes that may lack rules.
#[test]
fn golden_v1_hub_status_decodes() {
    use latch::hub::state::HubCtlResponse;
    let status = r#"{"kind":"status","hub_pk_b64":"x","routes":[],"active_revocations":0,"tool_rules_unknown":["mcp"]}"#;
    let status: HubCtlResponse = serde_json::from_str(status).unwrap();
    let status = serde_json::to_value(status).unwrap();
    assert_eq!(status["tool_rules_unknown"], serde_json::json!(["mcp"]));
}
