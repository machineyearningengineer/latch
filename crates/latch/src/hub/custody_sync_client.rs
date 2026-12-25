//! Client-side Hub metadata pull (`latch hub pull`) and write-only custody push (`latch hub push`,
//! `latch add --hub`, `latch login --hub`) over PQC TLS 1.3 + RFC 9449 DPoP.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http::{HeaderMap, Method};
use http_body_util::BodyExt;
use zeroize::Zeroizing;

use crate::config::{RouteKind, StatePaths, UserConfig};
use crate::custody::crypto::MasterKey;
use crate::custody::moving::Moving;
use crate::custody::oauth::now_unix_ms;
use crate::hub::custody_sync::{
    CredentialKind, HubCustodyPushRequest, HubCustodyPushResponse, HubMetaPullResponse,
    LocalPullReport, LocalPushReport, PushRouteSpec, is_safe_preset_filename,
};
use crate::pipe::tunnel::{
    HubH2Client, PairedHubSession, load_sealed_hub_session, save_sealed_hub_session,
};
use crate::presets::PresetRegistry;
use crate::store::Store;

const MAX_SYNC_PRESETS: usize = 32;
/// How long a push may take, from connecting to the Hub's answer.
const PUSH_TIMEOUT: Duration = Duration::from_secs(25);
const MAX_PRESET_FILE_BYTES: usize = 64 * 1024;

/// Client helper: pulls non-secret metadata & custom presets from paired Hub `hub_alias`.
pub async fn pull_hub_metadata(
    paths: &StatePaths,
    master_key: &MasterKey,
    hub_alias: &str,
) -> Result<LocalPullReport, String> {
    let mut sess = load_paired_session_or_err(paths, master_key, hub_alias)?;
    let (signing_key, mut client) = connect_hub_for_session(&sess).await?;

    let resp = client
        .send_dpop_request(
            &signing_key,
            &sess.lease_chain_b64,
            Method::GET,
            "/v1/meta/pull",
            None,
            HeaderMap::new(),
        )
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("failed reading pull response: {e}"))?
        .to_bytes();
    if !status.is_success() {
        return Err(format!(
            "hub meta pull failed (HTTP {status}): {}",
            String::from_utf8_lossy(&body)
        ));
    }

    let pulled: HubMetaPullResponse =
        serde_json::from_slice(&body).map_err(|e| format!("invalid /v1/meta/pull JSON: {e}"))?;

    let old_set: BTreeSet<String> = sess.routes.iter().cloned().collect();
    let new_routes: Vec<String> = pulled.routes.iter().map(|r| r.key.clone()).collect();
    let new_set: BTreeSet<String> = new_routes.iter().cloned().collect();
    let added_routes: Vec<String> = new_set.difference(&old_set).cloned().collect();
    let removed_routes: Vec<String> = old_set.difference(&new_set).cloned().collect();

    sess.routes = new_routes;
    save_sealed_hub_session(&paths.root, master_key, &sess).map_err(|e| e.to_string())?;

    let presets_synced = write_synced_presets(&paths.root.join("presets"), &pulled.presets)?;
    Ok(LocalPullReport {
        alias: hub_alias.to_owned(),
        endpoint: sess.endpoint,
        hub_version: pulled.version,
        added_routes,
        removed_routes,
        routes: pulled.routes,
        presets_synced,
    })
}

/// Client helper: pushes local routes (and credentials) up to paired Hub `hub_alias`.
///
/// For `oauth2` routes, hands off custody by deleting the local refresh token once the Hub
/// confirms receipt (unless `keep_oauth == true`). No token is refreshed meanwhile.
pub async fn push_routes_to_hub(
    paths: &StatePaths,
    master_key: &MasterKey,
    hub_alias: &str,
    route_filter: &[String],
    dry_run: bool,
    keep_oauth: bool,
) -> Result<LocalPushReport, String> {
    let mut sess = load_paired_session_or_err(paths, master_key, hub_alias)?;
    let cfg = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    let filter_set: BTreeSet<&str> = route_filter.iter().map(String::as_str).collect();
    let chosen = |key: &str| filter_set.is_empty() || filter_set.contains(key);
    let mut moving = if dry_run {
        Moving::default()
    } else {
        Moving::lock(paths, cfg.routes.keys().filter(|k| chosen(k))).await?
    };
    let specs = push_specs(paths, master_key, &cfg, route_filter, dry_run, &mut moving)?;
    if specs.is_empty() {
        return Err("no pushable HTTP/MCP routes matched locally".to_owned());
    }

    let response = send_custody_push(
        &sess,
        &HubCustodyPushRequest {
            dry_run,
            routes: specs,
        },
    )
    .await?;

    let mut oauth_handed_off = Vec::new();
    let mut oauth_not_moved = Vec::new();
    let mut oauth_kept_local = Vec::new();
    if !dry_run {
        if keep_oauth {
            oauth_kept_local = moving.sent();
        } else {
            let sealed = |route: &str| {
                let mut results = response.results.iter();
                results.any(|r| r.key == route && r.secret_sealed)
            };
            (oauth_handed_off, oauth_not_moved) = moving.settle(paths, sealed);
        }
        sess.routes = response.routes.clone();
        save_sealed_hub_session(&paths.root, master_key, &sess).map_err(|e| e.to_string())?;
    }

    Ok(LocalPushReport {
        alias: hub_alias.to_owned(),
        dry_run,
        response,
        oauth_handed_off,
        oauth_not_moved,
        oauth_kept_local,
    })
}

/// The chosen routes with their credentials, as the Hub takes them. `moving` learns which OAuth
/// tokens these are.
fn push_specs(
    paths: &StatePaths,
    master_key: &MasterKey,
    cfg: &UserConfig,
    route_filter: &[String],
    dry_run: bool,
    moving: &mut Moving,
) -> Result<Vec<PushRouteSpec>, String> {
    let store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
    let owner_id = store
        .ensure_local_owner(now_unix_ms())
        .map_err(|e| e.to_string())?;
    let presets = PresetRegistry::load(Some(&paths.root.join("presets")), None);
    let mut specs = Vec::new();

    for (route_key, route_cfg) in &cfg.routes {
        if !route_filter.is_empty() && !route_filter.contains(route_key) {
            continue;
        }
        let Some(url) = route_cfg.url.as_deref() else {
            if !route_filter.is_empty() {
                return Err(format!(
                    "route '{route_key}' is a local stdio server with no HTTP url and cannot be pushed to a remote Hub"
                ));
            }
            continue;
        };

        let acct = store
            .get_account(owner_id, route_key)
            .map_err(|e| e.to_string())?;
        let preset = presets.provider(route_key);
        let mut auth_header = preset.map(|p| p.auth_header.clone());
        let mut auth_prefix = preset.map(|p| p.auth_prefix.clone());

        let (cred_kind, secret_value, issuer, token_origin, config_json) = if let Some(a) = acct {
            let unsealed: Option<Zeroizing<String>> = match store.get_secret(a.id) {
                Ok(Some(row)) => {
                    if a.parsed_kind() == Some(RouteKind::Oauth2)
                        && !dry_run
                        && !moving.sends(a.id, &row.ciphertext)
                    {
                        return Err(format!(
                            "a login for '{route_key}' was stored just now; push again"
                        ));
                    }
                    let plain = master_key
                        .unseal(&a.id, &row.ciphertext)
                        .map_err(|e| format!("failed unsealing '{route_key}': {e}"))?;
                    let txt = String::from_utf8(plain.as_slice().to_vec())
                        .map_err(|_| format!("non-UTF8 secret for '{route_key}'"))?;
                    Some(Zeroizing::new(txt))
                }
                Ok(None) => None,
                Err(e) => return Err(e.to_string()),
            };
            if let Some(ref txt) = unsealed
                && a.parsed_kind() == Some(RouteKind::ApiKey)
                && let Ok(parsed_key) = serde_json::from_str::<crate::add::ApiKeySecret>(txt)
            {
                auth_header = Some(parsed_key.header_name);
                auth_prefix = Some(parsed_key.header_prefix);
            }
            let ck = if unsealed.is_some() {
                match a.parsed_kind() {
                    Some(RouteKind::Oauth2) => CredentialKind::Oauth2,
                    _ => CredentialKind::ApiKey,
                }
            } else {
                CredentialKind::None
            };
            (
                ck,
                unsealed.map(|z| z.as_str().to_owned()),
                a.issuer,
                a.token_origin,
                a.config_json,
            )
        } else {
            (CredentialKind::None, None, None, None, "{}".to_owned())
        };

        let hub_route_kind = if route_cfg.parsed_kind() == Some(RouteKind::Mcp) {
            "mcp".to_owned()
        } else {
            "http".to_owned()
        };
        specs.push(PushRouteSpec {
            key: route_key.clone(),
            kind: hub_route_kind,
            url: url.to_owned(),
            auth_header,
            auth_prefix,
            budget_micros: None,
            allow_unpriced: false,
            allow_loopback: route_cfg.allows_loopback(),
            blocked_tools: route_cfg.blocked_tools.clone(),
            credential_kind: cred_kind,
            secret_value,
            issuer,
            token_origin,
            config_json,
        });
    }

    Ok(specs)
}

/// Client helper: pushes a single route/credential directly to a Hub (remote intake — never writes
/// the raw secret to local disk).
pub async fn push_single_route_to_hub(
    paths: &StatePaths,
    master_key: &MasterKey,
    hub_alias: &str,
    spec: PushRouteSpec,
) -> Result<HubCustodyPushResponse, String> {
    let mut sess = load_paired_session_or_err(paths, master_key, hub_alias)?;
    let resp = send_custody_push(
        &sess,
        &HubCustodyPushRequest {
            dry_run: false,
            routes: vec![spec],
        },
    )
    .await?;
    sess.routes = resp.routes.clone();
    save_sealed_hub_session(&paths.root, master_key, &sess).map_err(|e| e.to_string())?;
    Ok(resp)
}

/// Bounded, as the tokens in `req` can't be refreshed until this returns.
async fn send_custody_push(
    sess: &PairedHubSession,
    req: &HubCustodyPushRequest,
) -> Result<HubCustodyPushResponse, String> {
    tokio::time::timeout(PUSH_TIMEOUT, send_push(sess, req))
        .await
        .unwrap_or_else(|_| Err("the hub did not answer the custody push in time".to_owned()))
}

async fn send_push(
    sess: &PairedHubSession,
    req: &HubCustodyPushRequest,
) -> Result<HubCustodyPushResponse, String> {
    let (signing_key, mut client) = connect_hub_for_session(sess).await?;
    let payload = Zeroizing::new(serde_json::to_vec(req).map_err(|e| e.to_string())?);
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    let resp = client
        .send_dpop_request(
            &signing_key,
            &sess.lease_chain_b64,
            Method::POST,
            "/v1/custody/push",
            Some(Bytes::copy_from_slice(&payload)),
            hdrs,
        )
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("failed reading push response: {e}"))?
        .to_bytes();
    if !status.is_success() {
        return Err(format!(
            "hub custody push failed (HTTP {status}): {}",
            String::from_utf8_lossy(&body)
        ));
    }
    serde_json::from_slice(&body).map_err(|e| format!("invalid /v1/custody/push JSON: {e}"))
}

fn load_paired_session_or_err(
    paths: &StatePaths,
    master_key: &MasterKey,
    hub_alias: &str,
) -> Result<PairedHubSession, String> {
    load_sealed_hub_session(&paths.root, master_key, hub_alias)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| {
            format!(
                "hub '{hub_alias}' is not paired (run `latch up <code>@<host> --alias {hub_alias}`)"
            )
        })
}

async fn connect_hub_for_session(
    sess: &PairedHubSession,
) -> Result<(SigningKey, HubH2Client), String> {
    let seed_vec = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(&sess.device_seed_b64)
            .map_err(|_| "corrupted paired hub signing key".to_owned())?,
    );
    let seed: [u8; 32] = seed_vec
        .as_slice()
        .try_into()
        .map_err(|_| "invalid paired hub seed length".to_owned())?;
    let signing_key = SigningKey::from_bytes(&seed);
    let ca_pem = sess
        .ca_cert_pem
        .as_deref()
        .map(|s| s.as_bytes().to_vec())
        .or_else(|| {
            std::env::var(format!(
                "{}_HUB_CA_CERT",
                latch_kernel::brand::APP_NAME.to_ascii_uppercase()
            ))
            .ok()
            .and_then(|p| std::fs::read(p).ok())
        });
    let client = HubH2Client::connect(&sess.endpoint, ca_pem.as_deref())
        .await
        .map_err(|e| e.to_string())?;
    Ok((signing_key, client))
}

fn write_synced_presets(dir: &Path, presets: &BTreeMap<String, String>) -> Result<usize, String> {
    if presets.is_empty() {
        return Ok(0);
    }
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut written = 0usize;
    for (name, content) in presets.iter().take(MAX_SYNC_PRESETS) {
        if !is_safe_preset_filename(name) || content.len() > MAX_PRESET_FILE_BYTES {
            continue;
        }
        if toml::from_str::<toml::Value>(content).is_err() {
            continue;
        }
        std::fs::write(dir.join(name), content.as_bytes()).map_err(|e| e.to_string())?;
        written += 1;
    }
    Ok(written)
}
