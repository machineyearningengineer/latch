//! Client-side Hub metadata pull (`latch hub pull`) and write-only custody push (`latch hub push`,
//! `latch add --hub`, `latch login --hub`) over PQC TLS 1.3 + RFC 9449 DPoP.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http::{HeaderMap, Method};
use http_body_util::BodyExt;
use latch_kernel::brand::APP_NAME;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::compat::{HUB_PUSH_PATH, HUB_PUSH_RULES_PATH, version_in};
use crate::config::{RouteKind, StatePaths, UserConfig};
use crate::custody::OAuthTokenSet;
use crate::custody::crypto::MasterKey;
use crate::custody::moving::{Decisions, Moving, NotMoved, api_keys, failed, key_on_oauth_route};
use crate::custody::oauth::now_unix_ms;
use crate::hub::custody_sync::{
    CredentialKind, HubCustodyPushRequest, HubCustodyPushResponse, HubMetaPullResponse,
    LocalPullReport, LocalPushReport, MAX_PUSH_ROUTES, PushRouteSpec, is_safe_preset_filename,
};
use crate::hub::tool_rules;
use crate::pipe::tunnel::{
    HubH2Client, PairedHubSession, load_sealed_hub_session, save_sealed_hub_session,
};
use crate::presets::PresetRegistry;
use crate::store::Store;
use crate::store::custody_moves::{Decision, Destination};

const MAX_SYNC_PRESETS: usize = 32;
/// How long a push may take, from connecting to the Hub's answer.
const PUSH_TIMEOUT: Duration = Duration::from_secs(25);
/// How long the Hub has to say what became of a push that failed.
const CANCEL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PRESET_FILE_BYTES: usize = 64 * 1024;
const ADD_REPLACE: &str = "To replace it, add `--replace`.";
/// With `--replace`, the Hub keeps only what was stored since this push asked.
const PUSH_AGAIN: &str = "It changed during this push. To replace it, push again.";

/// Client helper: pulls non-secret metadata & custom presets from paired Hub `hub_alias`.
pub async fn pull_hub_metadata(
    paths: &StatePaths,
    master_key: &MasterKey,
    hub_alias: &str,
) -> Result<LocalPullReport, String> {
    let mut sess = load_paired_session_or_err(paths, master_key, hub_alias)?;
    let pulled = fetch_metadata(&sess).await?;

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

async fn fetch_metadata(sess: &PairedHubSession) -> Result<HubMetaPullResponse, String> {
    let (signing_key, mut client) = connect_hub_for_session(sess).await?;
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

    serde_json::from_slice(&body).map_err(|e| format!("invalid /v1/meta/pull JSON: {e}"))
}

/// Client helper: pushes local routes (and credentials) up to paired Hub `hub_alias`.
///
/// For `oauth2` routes, hands off custody (`custody/moving.rs`): each token is fenced here before
/// the Hub sees it, and deleted once the Hub says it took it. With `keep_oauth` it is copied, and
/// stays in use here too. A login on the Hub is replaced only with `replace`.
pub async fn push_routes_to_hub(
    paths: &StatePaths,
    master_key: &MasterKey,
    hub_alias: &str,
    route_filter: &[String],
    dry_run: bool,
    keep_oauth: bool,
    replace: bool,
) -> Result<LocalPushReport, String> {
    let mut sess = load_paired_session_or_err(paths, master_key, hub_alias)?;
    let mut cfg = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    let filter_set: BTreeSet<&str> = route_filter.iter().map(String::as_str).collect();
    let chosen = |key: &str| filter_set.is_empty() || filter_set.contains(key);
    // A key on an `oauth2` route is an error if it was asked for, and else stays out of the push.
    let keys = api_keys(
        paths,
        master_key,
        cfg.routes.keys().filter(|key| chosen(key)),
    )?;
    if let Some(key) = keys.first().filter(|_| !route_filter.is_empty()) {
        return Err(key_on_oauth_route(key));
    }
    cfg.routes.retain(|key, _| !keys.contains(key));
    let mut moving = if dry_run {
        Moving::default()
    } else {
        // A route with no URL is only pushed by name, which fails and settles an earlier move.
        let pushed = cfg.routes.iter().filter(|(key, route)| {
            chosen(key) && (route.url.is_some() || !route_filter.is_empty())
        });
        Moving::lock(paths, pushed.map(|(key, _)| key)).await?
    };
    // One added since.
    moving.refuse_keys(paths, master_key)?;
    moving.leave_out(keys);
    if keep_oauth {
        moving.skip_fenced(paths)?;
    }
    // Asked before anything is fenced, as the Hub may have a credential for another URL or another
    // rule under the same name, or be too old to keep rules. It decides again when it takes the push.
    if !dry_run {
        let mut sent = Vec::new();
        let store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
        for (key, route) in cfg.routes.iter().filter(|(key, _)| chosen(key)) {
            let holders = store.credential_holders(key).map_err(|e| e.to_string())?;
            let url = route.url.as_deref();
            sent.extend(url.map(|url| (key.as_str(), url, !holders.is_empty())));
        }
        let moves = !moving.is_empty();
        drop(store);
        if let Some(rehearsal) = tool_rules::rehearsal(&cfg, sent.into_iter(), moves) {
            send_custody_push(&sess, &rehearsal, CANCEL_TIMEOUT).await?;
        }
    }
    let hub = if dry_run || moving.is_empty() {
        None
    } else {
        // Asked before anything is fenced: an older Hub would store a repeated token again.
        let hub = tokio::time::timeout(CANCEL_TIMEOUT, fetch_metadata(&sess))
            .await
            .map_err(|_| "the hub did not answer in time, and nothing was sent".to_owned())??;
        if !keep_oauth {
            match destination(&hub, hub_alias)? {
                Some(to) => moving.fence(paths, &to)?,
                None => moving.decline(&format!(
                    "hub '{hub_alias}' runs {APP_NAME} {}, which can't move a login safely. Update {APP_NAME} there, then push again",
                    hub.version
                )),
            }
        }
        Some(hub)
    };
    if let Some(hub) = hub.as_ref().filter(|_| !replace) {
        moving.note_kept(|route| has_credential(hub, route), ADD_REPLACE);
    }
    let read = push_specs(
        paths,
        master_key,
        &cfg,
        route_filter,
        dry_run,
        keep_oauth,
        &mut moving,
    );
    let mut replaces = HashMap::new();
    let read = match (read, &hub) {
        (Ok(routes), Some(hub)) => match may_replace(&sess, hub, &routes, replace).await {
            Ok(may) => {
                replaces = may;
                Ok(routes)
            }
            Err(e) => Err(e),
        },
        (read, _) => read,
    };
    // What this move fenced works here again if nothing was sent, whatever the Hub answers.
    let unsent = match &read {
        Ok(routes) if !routes.is_empty() => Decisions::new(),
        _ => moving.unsent(),
    };
    let sent = match read {
        Ok(routes) if routes.is_empty() => {
            Err("no pushable HTTP/MCP routes matched locally".to_owned())
        }
        Ok(routes) => {
            let request = HubCustodyPushRequest {
                dry_run,
                routes,
                cancel: Vec::new(),
                replaces,
                no_replace: !replace,
            };
            send_custody_push(&sess, &request, PUSH_TIMEOUT).await
        }
        Err(e) => Err(e),
    };
    let response = match sent {
        Ok(response) => response,
        Err(e) => {
            let mut decisions = call_off(&sess, moving.transfers()).await;
            decisions.extend(unsent);
            let (moved, not_moved) = moving.settle(paths, &decisions);
            return Err(failed(&e, &moved, &not_moved));
        }
    };

    let mut oauth_handed_off = Vec::new();
    let mut oauth_not_moved;
    let mut oauth_kept_local = Vec::new();
    let advice = if replace { PUSH_AGAIN } else { ADD_REPLACE };
    if dry_run {
        oauth_not_moved = moving.not_moved();
    } else if keep_oauth {
        oauth_kept_local = moving.copied();
        oauth_not_moved = moving.not_moved();
    } else {
        let result = |route: &str| response.results.iter().find(|r| r.key == route);
        moving.note_kept(|route| result(route).is_some_and(|r| r.kept_other), advice);
        let decisions = moving.decided(|route| result(route)?.decided);
        (oauth_handed_off, oauth_not_moved) = moving.settle(paths, &decisions);
    }
    // What was not fenced here: a copy, a key, or what a dry run would send. Each copy is a new
    // transfer, so one is refused only if the Hub keeps its own.
    for result in &response.results {
        let kept = result.kept_other || result.decided == Some(Decision::Refused);
        if kept && !oauth_not_moved.iter().any(|t| t.route == result.key) {
            oauth_kept_local.retain(|route| *route != result.key);
            oauth_not_moved.push(NotMoved {
                route: result.key.clone(),
                reason: format!(
                    "the hub keeps the credential it has for this route, which may be newer. The one here works as before. {advice}"
                ),
            });
        }
    }
    if !dry_run {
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

/// Refuses to hand a login for `route` at `url` to a Hub that would not take it, or the rules this
/// laptop has for the route. Asked before anyone signs in.
pub(crate) async fn check_hub_takes_login(
    paths: &StatePaths,
    master_key: &MasterKey,
    hub_alias: &str,
    route: &str,
    url: &str,
) -> Result<(), String> {
    let cfg = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    let Some(rehearsal) = tool_rules::rehearsal(&cfg, [(route, url, true)].into_iter(), true)
    else {
        return Ok(());
    };
    let sess = load_paired_session_or_err(paths, master_key, hub_alias)?;
    send_custody_push(&sess, &rehearsal, CANCEL_TIMEOUT).await?;
    Ok(())
}

/// The Hub as a token's destination, or None if it is too old to be one.
fn destination(hub: &HubMetaPullResponse, alias: &str) -> Result<Option<Destination>, String> {
    if hub.role != "owner" {
        return Err("custody push requires owner role on this hub".to_owned());
    }
    Ok(hub.custody_transfers.then(|| Destination {
        id: hub.hub_pk_b64.clone(),
        hub_alias: Some(alias.to_owned()),
    }))
}

/// What each offered login may replace on the Hub: nothing, or with `replace` what the Hub just
/// said it has. An older Hub would store any it is offered, but none that is called off, so there
/// each one for a route that has a credential is called off first. One it took before stays taken.
async fn may_replace(
    sess: &PairedHubSession,
    hub: &HubMetaPullResponse,
    routes: &[PushRouteSpec],
    replace: bool,
) -> Result<HashMap<Uuid, Option<String>>, String> {
    let logins = (routes.iter()).filter_map(|spec| Some((spec.transfer_id?, &spec.key)));
    let Some(there) = &hub.credential_versions else {
        let kept = logins.filter(|(_, route)| !replace && has_credential(hub, route));
        let kept: Vec<Uuid> = kept.map(|(id, _)| id).collect();
        let ended = call_off(sess, kept.clone()).await;
        if kept.iter().all(|id| ended.contains_key(id)) {
            return Ok(HashMap::new());
        }
        return Err(format!(
            "the hub runs {APP_NAME} {} and did not confirm that it keeps its own logins, so nothing was sent",
            hub.version
        ));
    };
    let version = |route| there.get(route).filter(|_| replace).cloned();
    Ok(logins.map(|(id, route)| (id, version(route))).collect())
}

/// Whether the Hub had a credential for the route when it was asked. An older one says so only
/// for the routes this laptop may use.
fn has_credential(hub: &HubMetaPullResponse, route: &str) -> bool {
    match &hub.credential_versions {
        Some(there) => there.contains_key(route),
        None => hub.routes.iter().any(|r| r.key == route && r.has_secret),
    }
}

/// Asks the Hub to refuse the transfers of a push that failed. Its answer says which it had
/// taken. None from where it stops answering.
async fn call_off(sess: &PairedHubSession, transfers: Vec<Uuid>) -> Decisions {
    let mut decisions = Decisions::new();
    for some in transfers.chunks(MAX_PUSH_ROUTES) {
        let request = HubCustodyPushRequest {
            dry_run: false,
            routes: Vec::new(),
            cancel: some.to_vec(),
            replaces: HashMap::new(),
            no_replace: false,
        };
        match send_custody_push(sess, &request, CANCEL_TIMEOUT).await {
            Ok(answer) => decisions.extend(answer.cancelled),
            Err(_) => break,
        }
    }
    decisions
}

/// The chosen routes with their credentials, as the Hub takes them. `moving` learns which OAuth
/// tokens these are.
fn push_specs(
    paths: &StatePaths,
    master_key: &MasterKey,
    cfg: &UserConfig,
    route_filter: &[String],
    dry_run: bool,
    keep_oauth: bool,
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
        let mut transfer_id = None;

        let (cred_kind, secret_value, issuer, token_origin, config_json) = if let Some(a) = acct {
            // An OAuth token is sent from its fence, or if it is only copied.
            let oauth = a.parsed_kind() == Some(RouteKind::Oauth2);
            if oauth && let Some(fence) = moving.offered(a.id) {
                transfer_id = Some(fence.transfer_id);
            } else if oauth && !dry_run {
                transfer_id = keep_oauth.then(Uuid::now_v7);
            }
            let stored = match moving.offered(a.id) {
                Some(fence) => Some(fence.ciphertext.clone()),
                None if oauth && !dry_run && !keep_oauth => None,
                None => {
                    let row = store.get_secret(a.id).map_err(|e| e.to_string())?;
                    row.map(|r| r.ciphertext)
                }
            };
            let unsealed: Option<Zeroizing<String>> = match stored {
                Some(ciphertext) => {
                    if oauth && keep_oauth && !dry_run && !moving.copies(a.id, &ciphertext) {
                        return Err(format!(
                            "a login for '{route_key}' was stored just now; push again"
                        ));
                    }
                    let plain = master_key
                        .unseal(&a.id, &ciphertext)
                        .map_err(|e| format!("failed unsealing '{route_key}': {e}"))?;
                    let txt = String::from_utf8(plain.as_slice().to_vec())
                        .map_err(|_| format!("non-UTF8 secret for '{route_key}'"))?;
                    let txt = Zeroizing::new(txt);
                    if !oauth && OAuthTokenSet::is_in(txt.as_bytes()) {
                        return Err(format!(
                            "'{route_key}' is no longer an oauth2 route but still has its login, which is not sent as a key. Delete it with `{} revoke {route_key}`, then push again",
                            latch_kernel::brand::APP_NAME
                        ));
                    }
                    Some(txt)
                }
                None => None,
            };
            if let Some(ref txt) = unsealed
                && a.parsed_kind() == Some(RouteKind::ApiKey)
                && let Ok(parsed_key) = serde_json::from_str::<crate::custody::ApiKeySecret>(txt)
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
            transfer_id,
            mcp: route_cfg.mcp,
            tool_rules: Some(route_cfg.tool_rules()),
            tool_rules_unchanged: false,
        });
    }

    Ok(specs)
}

/// Client helper: pushes a single route/credential directly to a Hub (remote intake — never writes
/// the raw secret to local disk). It replaces a login held here for that Hub: the Hub refuses that
/// one as it stores this, and it is deleted here, so repeating its push can't bring it back.
pub async fn push_single_route_to_hub(
    paths: &StatePaths,
    master_key: &MasterKey,
    hub_alias: &str,
    mut spec: PushRouteSpec,
) -> Result<HubCustodyPushResponse, String> {
    let mut sess = load_paired_session_or_err(paths, master_key, hub_alias)?;
    if spec.credential_kind == CredentialKind::Oauth2 && spec.transfer_id.is_none() {
        spec.transfer_id = Some(Uuid::now_v7());
    }
    if spec.tool_rules.is_none() {
        let cfg = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
        tool_rules::add_rules(&mut spec, &cfg);
    }
    let held = if spec.secret_value.as_deref().is_some_and(|v| !v.is_empty()) {
        Moving::held_for(paths, &spec.key, &sess.hub_pk_b64).await?
    } else {
        Moving::default()
    };
    let request = HubCustodyPushRequest {
        dry_run: false,
        routes: vec![spec],
        cancel: held.transfers(),
        replaces: HashMap::new(),
        no_replace: false,
    };
    let resp = send_custody_push(&sess, &request, PUSH_TIMEOUT).await?;
    // Whether the Hub had taken it or never will, the one it stored now is newer.
    let replaced = resp.cancelled.keys().map(|id| (*id, Decision::Took));
    let (_, still_held) = held.settle(paths, &replaced.collect());
    sess.routes = resp.routes.clone();
    save_sealed_hub_session(&paths.root, master_key, &sess).map_err(|e| e.to_string())?;
    if !still_held.is_empty() {
        let stored = "the hub stored the new credential, but an older login is still held here";
        return Err(failed(stored, &[], &still_held));
    }
    Ok(resp)
}

/// Bounded, as the tokens in `req` can't be refreshed until this returns.
async fn send_custody_push(
    sess: &PairedHubSession,
    req: &HubCustodyPushRequest,
    wait: Duration,
) -> Result<HubCustodyPushResponse, String> {
    tokio::time::timeout(wait, send_push(sess, req))
        .await
        .unwrap_or_else(|_| Err("the hub did not answer the custody push in time".to_owned()))
}

async fn send_push(
    sess: &PairedHubSession,
    req: &HubCustodyPushRequest,
) -> Result<HubCustodyPushResponse, String> {
    let (signing_key, mut client) = connect_hub_for_session(sess).await?;
    let ruled = req.routes.iter().filter(|spec| tool_rules::ruled(spec));
    let ruled: Vec<&str> = ruled.map(|spec| spec.key.as_str()).collect();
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
            if ruled.is_empty() {
                HUB_PUSH_PATH
            } else {
                HUB_PUSH_RULES_PATH
            },
            Some(Bytes::copy_from_slice(&payload)),
            hdrs,
        )
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    if status == http::StatusCode::NOT_FOUND && !ruled.is_empty() {
        return Err(format!(
            "hub '{}' runs {APP_NAME} {}, which would not keep the tool rules of {}. Nothing was changed there. Update {APP_NAME} on it, then push again",
            sess.alias,
            version_in(resp.headers()),
            ruled.join(", ")
        ));
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A Hub from before transfer IDs says nothing about them, and gets no login.
    #[test]
    fn an_older_hub_is_no_destination() {
        let reply = |more: &str| {
            let json = format!(
                r#"{{"version":"0.2.0","protocol":1,"hub_pk_b64":"pk","subject":"a","role":"owner","routes":[]{more}}}"#
            );
            serde_json::from_str::<HubMetaPullResponse>(&json).unwrap()
        };
        assert_eq!(destination(&reply(""), "team").unwrap(), None);
        let hub = destination(&reply(r#","custody_transfers":true"#), "team").unwrap();
        assert_eq!(hub.unwrap().id, "pk");
    }

    /// One that names no versions still says which routes have a credential.
    #[test]
    fn a_credential_is_seen_on_an_older_hub_too() {
        let reply = |more: &str| {
            let json = format!(
                r#"{{"version":"0.3.0","protocol":1,"hub_pk_b64":"pk","subject":"a","role":"owner","routes":[{{"key":"linear","kind":"http","url":"https://mcp.example","has_secret":true}},{{"key":"new","kind":"http","url":"https://mcp.example","has_secret":false}}]{more}}}"#
            );
            serde_json::from_str::<HubMetaPullResponse>(&json).unwrap()
        };
        let old = reply("");
        assert!(old.credential_versions.is_none());
        assert!(has_credential(&old, "linear") && !has_credential(&old, "new"));
        let hub = reply(r#","credential_versions":{"hidden":"v"}"#);
        assert!(has_credential(&hub, "hidden") && !has_credential(&hub, "linear"));
    }

    /// A login is never sent as a key, even when its route's kind was changed since.
    #[test]
    fn a_login_whose_route_changed_kind_is_not_pushed() {
        let root = std::env::temp_dir().join(format!("latch-push-{}", Uuid::now_v7()));
        let paths = StatePaths::from_root(root, None);
        paths.ensure_dirs().unwrap();
        let mut store = Store::open(&paths.db_file).unwrap();
        let account = store
            .upsert_account(&crate::store::UpsertAccount {
                owner_id: store.ensure_local_owner(1).unwrap(),
                route_key: "linear",
                kind: "mcp",
                destination_origin: "https://mcp.example",
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: 1,
            })
            .unwrap();
        let login = r#"{"access_token":"at","refresh_token":null,"expires_at_ms":null,"token_type":"Bearer","scope":null,"client_id":"c","client_secret":null,"token_endpoint":"https://mcp.example/token","token_endpoint_auth_method":"none","issuer":"https://mcp.example"}"#;
        let key = MasterKey::generate().unwrap();
        let sealed = key.seal(&account.id, login.as_bytes()).unwrap();
        let stored = store.put_or_cas_secret(account.id, None, &sealed, 1);
        stored.unwrap().stored().unwrap();
        let cfg: UserConfig =
            toml::from_str("[routes.linear]\nkind = \"mcp\"\nurl = \"https://mcp.example/mcp\"\n")
                .unwrap();

        let specs = push_specs(
            &paths,
            &key,
            &cfg,
            &[],
            false,
            false,
            &mut Moving::default(),
        );
        assert!(specs.unwrap_err().contains("revoke linear"));
        let _ = std::fs::remove_dir_all(&paths.root);
    }
}
