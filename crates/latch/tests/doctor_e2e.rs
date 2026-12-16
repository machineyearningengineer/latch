#![allow(clippy::unwrap_used)]
//! Real-binary checks that `latch doctor` reports Hub leases that expired or are wide, and with
//! `--tools`, tool names in a route's config that its upstream no longer lists.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use latch::custody::crypto::load_or_create_master_key;
use latch::grant_bundle::save_sealed_hub_session;
use latch::pipe::tunnel::PairedHubSession;
use latch::store::Store;
use latch_kernel::{
    LeaseChain, LeaseId, PublicKeyBytes, RootGrant, RootGrantSpec, RouteKey, RouteScope, brand,
    encode_lease_chain,
};

const DAY_MS: u64 = 24 * 60 * 60 * 1_000;

/// Seals a Hub session for `alias` whose lease has these bounds, and lists the Hub in the store.
fn save_hub(
    state: &Path,
    key_file: &Path,
    alias: &str,
    n: u8,
    expires_at_ms: u64,
    routes: RouteScope,
) {
    let key = SigningKey::from_bytes(&[n; 32]);
    let root = RootGrant::mint(
        &key,
        RootGrantSpec {
            root_lease_id: LeaseId([n; 16]),
            jti: LeaseId([n; 16]),
            holder_pk: PublicKeyBytes(key.verifying_key().to_bytes()),
            expires_at_ms,
            budget_micros: None,
            routes,
            read_only_only: false,
            needs: BTreeSet::new(),
        },
    );
    let chain = encode_lease_chain(&LeaseChain::from_root(root));
    let master = load_or_create_master_key(state, Some(key_file)).unwrap();
    let session = PairedHubSession {
        alias: alias.to_owned(),
        endpoint: format!("https://{alias}.invalid:7443"),
        hub_pk_b64: URL_SAFE_NO_PAD.encode([n; 32]),
        subject: "dev".to_owned(),
        role: "member".to_owned(),
        root_lease_id: uuid::Uuid::from_bytes([n; 16]).to_string(),
        lease_chain_b64: URL_SAFE_NO_PAD.encode(chain),
        device_seed_b64: URL_SAFE_NO_PAD.encode([n; 32]),
        expires_at_ms: i64::try_from(expires_at_ms).unwrap(),
        routes: Vec::new(),
        ca_cert_pem: None,
    };
    save_sealed_hub_session(state, &master, &session).unwrap();
    Store::open(&state.join("state.db"))
        .unwrap()
        .upsert_paired_hub(&session.alias, &session.endpoint, [n; 32], 1)
        .unwrap();
}

#[test]
fn doctor_flags_expired_and_wide_hub_leases_and_stale_tool_names() {
    let short = &uuid::Uuid::now_v7().simple().to_string()[24..];
    let tmp = PathBuf::from(format!("/tmp/ld-{short}"));
    let state = tmp.join("s");
    let key_file = tmp.join("k");
    std::fs::create_dir_all(&state).unwrap();

    let server = tmp.join("srv.py");
    std::fs::write(
        &server,
        r#"import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "m", "version": "1"}}
    elif method == "tools/list":
        res = {"tools": [{"name": "send", "inputSchema": {"type": "object"}}, {"name": "mail", "inputSchema": {"type": "object"}}]}
    else:
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();
    std::fs::write(
        state.join(brand::CONFIG_FILE),
        format!(
            "[routes.mock]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\nargs = [\"{}\"]\nlifecycle = \"on-demand\"\n\
             gate_tools = [\"send\", \"send_all\", \"hidden\"]\nblocked_tools = [\"hidden\"]\n\
             ungated_operations.mail = [\"messages.list\"]\nungated_limits.drafts = {{ per_minute = 1, per_day = 1 }}\n\
             [routes.mock.actions.send]\nheadline = \"Send\"\n",
            server.display()
        ),
    )
    .unwrap();

    let now = u64::try_from(latch::custody::oauth::now_unix_ms()).unwrap();
    let mail = RouteScope::Only(BTreeSet::from([RouteKey::parse("mail").unwrap()]));
    save_hub(&state, &key_file, "old", 1, now - DAY_MS, mail.clone());
    save_hub(&state, &key_file, "open", 2, now + DAY_MS, RouteScope::All);
    save_hub(
        &state,
        &key_file,
        "long",
        3,
        now + 30 * DAY_MS,
        mail.clone(),
    );
    save_hub(&state, &key_file, "fine", 4, now + DAY_MS, mail);

    let doctor = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_latch"))
            .arg("doctor")
            .args(args)
            .env(
                format!("{}_HOME", brand::APP_NAME.to_ascii_uppercase()),
                &state,
            )
            .env(
                format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase()),
                &key_file,
            )
            .env_remove(brand::LEASE_ENV)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };

    let (code, out) = doctor(&[]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("  old: lease expired (pair again or load a new grant)"),
        "{out}"
    );
    assert!(
        out.contains("  note: open lease reaches every route with no budget"),
        "{out}"
    );
    assert!(
        out.contains("  note: long lease runs 29 more days")
            || out.contains("  note: long lease runs 30 more days"),
        "{out}"
    );
    assert!(
        !out.contains("fine:") && !out.contains("note: fine"),
        "{out}"
    );
    assert!(
        !out.contains("tools/list"),
        "tool names are checked only with --tools: {out}"
    );

    let (code, out) = doctor(&["--tools"]);
    assert_eq!(code, Some(1), "{out}");
    let stale: Vec<&str> = out
        .lines()
        .filter(|l| l.contains("not in tools/list"))
        .collect();
    assert_eq!(
        stale,
        ["  mock: not in tools/list: drafts, send_all"],
        "{out}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
