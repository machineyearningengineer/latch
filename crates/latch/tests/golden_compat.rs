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
use latch::store::{Store, UpsertAccount};
use latch_kernel::{PublicKeyBytes, RouteKey, decode_lease_chain, encode_lease_chain};

/// Immutable v1 `LeaseChain` (root + 1 caveat, budget $1.00, read-only, route `openai`).
const GOLDEN_LEASE_CHAIN_V1: &str = "TENIMQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAWa-fjMsekUzMr2dCn99sFX1xe8aBq2mbZizn7aBDEc6URw0oaLLUh3xa7JGuN6OeZfOI1x-drIqPXUDokgZ3YoA2MMsuwMAAAFAS0wAAAAAAAAAAABWWDDtMsI7aKyo5WcC_arZ3DXWaw-jy4oCpvnKti6nBWYYUbCZIPAB0jeJebaTKLdqOHt7XXYLxp1u3IduFYAOAQEBAQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAohLiFf06qFhPGFQTbNNS-rzRlF6DjHePN3U2bQgHZ0LANjDLLsDAAABQEIPAAAAAAABAQAGAG9wZW5haQEAAPZAzBYCNf6kv3qQaxvrMx6CG3bsi2phz1nOIISRKQ7J719gJ9xGd4b5MhRVLEQ2Z5Rr2u9y10115R_qHI2F-gU";

/// Immutable `LATCH-LOCAL-V1` encrypted archive (passphrase: `"golden-passphrase-v1"`).
const GOLDEN_LOCAL_V1: &str = "TEFUQ0gtTE9DQUwtVjEAAFpaWlpaWlpaWlpaWlpaWlqlpaWlpaWlpaWlpaWKsQXHWUkJ_P-f__Ww3iA_ATDxcrdokq6mR2I9nrQS9a8kuz2JgtsvLV2DAtFdmMsu2ey2LHFuZTuK7kk7GgE5zRGRZ1ZUAd3T7sKySTkx9Y46voVOhq_lq2LFJU9Q_mDLud4GDKA9adkob6epHBLH6u9RBEJj2qaKzfJDkarILHz_9c9VMg14xaN-nZh9untX5SHBu7QvRi1aLoyx1Q6bUbcUrp9jPvO_UhjoKjhHZsIOjl5YJtLEWHpR6pGDgSm0hZvAQv6CDHHp1R8myGwVK5KhmkyPe9n9KEEp_dxUw3YXX8HNG1WFL7PBU6azs8A4S8PSygC7IKdSJmDvC5VRZWwMG5UhP7OoCPePifvtccY0dBRUYauc6Q-XTTyuiJRYegv6ydyqlB1EJUgxvyn4RisGcC6Qx7DJfUGGgBt9RS_SrsyVxD36fSVLZrmkX6yqrh54wu-Mni3wkNLEcPk8ombd1vGXJobJjji4FtXKQp-jYbNSDLky7CQK1eZKHkFgDLTrw7IUVrLFSvpMVwbgLU_s_TvT9RKeoGo4jcKK4UWY5p5N3rb_yITKtdp1flTd-RGHEhBf5w";

/// Immutable `LATCH-LOCAL-V1` archive from when `latch backup --move-oauth` put logins in it
/// (passphrase: `"golden-passphrase-v1"`): a login for `linear`, an API key for `openai`, and an
/// API key for `rekinded`, whose kind was changed to `oauth2` before it was archived as a login.
const GOLDEN_LOCAL_V1_WITH_LOGINS: &str = "TEFUQ0gtTE9DQUwtVjEAAHqpbChk3wWhnOfLUxX6iRQLhNdVG3EJ2Cf3wO1wjA4mFqzPGurE_q-VxzgYfncJ8T8be5QvxyX_rbWVJYtY4-WpB8N_vtKPKoWN6i37zcIMrPaaRTcQd2HutdGK_GUkkRNgj6HrBPVXBf-BG27xdsuZ35SLUGNVLloRhFtgSQnikU1TxzX1r3HSncPr4mn-8z3ldcVTYVjkfHGY6Gjs-35NhyA-j9iyT47gJ-0EEljvXquuUsHWLGPkD9uWDjR-Yfx0FD2S7_yCX8wH6Caos4Qj9E-F6y7Xa_Nbs6yyvjtQkl09SM_O9GKak2JxFwSpw6Jork24lSkOQxeKIHFXsw-N_nxJIX8eqOmwsJimGmntmA-xnTL-ou3OfgKNYdjAcLvg7Nzn_ltiKll_VKwJNHZfMXw7LE9cWsYG5l5ECNtxFXbmqOjo9pETPn-xRGPLiAye_nkHxA4wj2jBtLm0TvWAHNh5f7mVetJn4NTnjlW3qzh9ZBoA_-LBzbOghDywi42UL-HgrD4HfmxBB9jqcX4rkJV7vAZAvWk4uH54YYkBnveeG93cYIfQTZotDBsvIwOTa4xxIKKSErvrTgK1X068qtCTEmst9evQRWzt8enKeuR2Z1RNQSiQ_Kg590wpcqjCbAoFxAT65wq0DaStAqVPQGvlAK4jJ87MfjcYGqW6Zj7wNMgGrcwqnHR2f8WpQl-uok_yacpAFVinmjvmiIanpqoBLxvBM5WyI0Zcysx0ZaJ06-sPKZUOr2LmP3bfijTaGWRQ7MAJbPEsyAADxPalPYLOizpTQ9PjzhtfxWiXcuOG_0EyiuqPOyvltgHjTeXSxWyAYvWo0TPn74UPyIH03vZ9BrjM8lMV_ht8vWgH_pn-FQ3PPEzzxtXEF17LFNGt5eusT7OavLSL6dPw9N1ThZ5GKl1Aofw362cb5jRNpFtDU9fdP0CT9Mp3vAQ9F4JTgq4eQGD0ZXvsKkb6y1joMgTaLUSd4rRRbE_r7EikdeMsMb4ds39HJT7UDAyp4n_8nYli6GmTj2P9kdtpLcs9Wau688ZJyeQw_SXLPoSSF8_idPiJpyfZFGkbBzqOaIjR4PX1qJBZMAgGZJNGieQ5t49sJNdXswml-odSHphW2ienSenimYJ1cwS4Z6Iav1p6sdYKEsgOucU2_MChLr_QQNcHh7Jvn0FSx8auIciQxHwxdzpXiTw8YVuYIrZ-HBY1O5zAmRTs_ocn7eh9XPEdOvHfDVsY5RnfQzXeqkD_P8hPAgQYaQ9Pi-MIVc9Pg7ACRDFuEDEkmP2LrAljB9TnOr201Bg2PDVpPCZkZOMCGZIV-u9gmiYAMZZ_ONrQWCCDONJXUHq3Z00ljBZafcyHh6BliZkD7b9yoMP0t9_ne__VcGpbH_kECBNHsj1L5lIflzFfOodmxAV1TJA5oQ9T10P_jjMxMPIumSvBkO1tnmAw-VE_F_RSwuAdCe35icnzTeT941rW_FNNywWQfbxuT9PeeBbQJVwwNhRfdzJqEbmgddj4wnA3eyXTEHiANOS2rP0TvPbWDuwgJcBrgCg9wee7k077evDAvnPgkN5VXzh7LJegu_bPfp-a25Dfrjtga9NvQO62XYehuRgjbRW3gCaruB8YUsDKb4176KahSe4fCnXh_5QOlVo8oTESZP3ByMqzrbTReQ7f4DxSyeMXcEQZ6HM8j-WuF8vk4YNP5xlKDW-BQ0hWqy_gwHC6lP6oZ9T64E3bYkZewdupYXEgq2nzALmxX4LGm-q6aiZZQ1tq4dZeWpsYtShIYOeFKOpE58Zaqi_qjBopYYLAOXNBrFYTVGeUOvzl82yoeGPVLKilmf8qTCkVrZxTmN5ItWcezg";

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

/// Its login is left in the archive and named, so no two machines get it from there, and one this
/// machine has already stays. All else is restored.
#[test]
fn golden_v1_local_backup_with_logins_restores_all_else() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("golden.latch");
    let raw = URL_SAFE_NO_PAD.decode(GOLDEN_LOCAL_V1_WITH_LOGINS).unwrap();
    std::fs::write(&archive, &raw).unwrap();
    let mk = MasterKey::from_bytes([0x42u8; 32]);

    for (name, own_login) in [("b", None), ("c", Some(b"own login"))] {
        let home = tmp.path().join(name);
        let paths = StatePaths::from_root(home.clone(), None);
        paths.ensure_dirs().unwrap();
        let key_file = home.join("k");
        std::fs::write(&key_file, "42".repeat(32)).unwrap();
        std::fs::set_permissions(&key_file, PermissionsExt::from_mode(0o600)).unwrap();
        let mut store = Store::open(&paths.db_file).unwrap();
        let owner_id = store.ensure_local_owner(1).unwrap();
        if let Some(login) = own_login {
            let account = store.upsert_account(&UpsertAccount {
                owner_id,
                route_key: "linear",
                kind: "oauth2",
                destination_origin: "https://mcp.linear.example",
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: 1,
            });
            let id = account.unwrap().id;
            let sealed = mk.seal(&id, login).unwrap();
            let stored = store.put_or_cas_secret(id, None, &sealed, 1).unwrap();
            stored.stored().unwrap();
        }
        let stored = |route: &str| {
            let account = store.get_account(owner_id, route).unwrap()?;
            let sealed = store.get_secret(account.id).unwrap()?;
            let plain = mk.unseal(&account.id, &sealed.ciphertext).unwrap();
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
            assert!(out.status.success(), "{warned}");
            assert!(warned.contains("not restored: linear."), "{warned}");
            assert!(!format!("{said}{warned}").contains("golden-"), "{said}");
            if json.is_empty() {
                assert!(said.contains("login linear"), "{said}");
            } else {
                let report: serde_json::Value = serde_json::from_str(&said).unwrap();
                assert_eq!(report["oauth_refused"], serde_json::json!(["linear"]));
                assert_eq!(report["oauth_reauth_needed"], serde_json::json!(["linear"]));
            }
            assert_eq!(
                stored("linear").as_deref().map(str::as_bytes),
                own_login.map(|l| &l[..])
            );
            assert!(stored("openai").unwrap().contains("sk-golden-openai"));
            assert!(stored("rekinded").unwrap().contains("sk-golden-rekinded"));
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
