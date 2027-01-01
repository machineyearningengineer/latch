//! Hub non-secret metadata pull (`GET /v1/meta/pull`) and owner-only write-only custody push
//! (`POST /v1/custody/push`).
//!
//! Security invariants:
//! - Raw secrets are NEVER readable or exportable from the Hub over the network (not even for owners).
//! - `GET /v1/meta/pull` returns only route metadata, custom presets, and `has_secret: bool` flags
//!   scoped to the caller's authorized routes.
//! - `POST /v1/custody/push` requires `PrincipalRole::Owner` + RFC 9449 DPoP proof.
//! - Pushing an `oauth2` route hands off custody under a transfer ID (`custody/moving.rs`) unless
//!   `--keep-oauth` is explicitly passed. The Hub refuses an OAuth token that has none.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use latch_kernel::brand::APP_NAME;
use latch_kernel::{RouteKey, RouteScope};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::custody::ApiKeySecret;
use crate::custody::OAuthTokenSet;
use crate::custody::moving::{NotMoved, key_on_oauth_route};
use crate::custody::oauth::now_unix_ms;
use crate::hub::config::HubRouteConfig;
use crate::hub::config_edit;
use crate::hub::proxy::{authenticate_dpop_request, json_error};
use crate::hub::push_url;
use crate::hub::replaces::{credential_versions, decided_before, keep_stored};
use crate::hub::state::HubState;
use crate::hub::tool_rules;
use crate::pipe::http_proxy::ProxyBody;
use crate::store::custody_moves::{Decision, Offered, Receiving};
use crate::store::m4::PrincipalRole;
use crate::store::{NewEvent, Store, UpsertAccount};
use crate::tool_rules::ToolRules;

pub use crate::hub::custody_sync_client::{
    pull_hub_metadata, push_routes_to_hub, push_single_route_to_hub,
};

const MAX_PUSH_BODY_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_PUSH_ROUTES: usize = 64;
const MAX_SYNC_PRESETS: usize = 32;
const MAX_PRESET_FILE_BYTES: usize = 64 * 1024;

/// Non-secret route metadata returned by `GET /v1/meta/pull`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubRouteSummary {
    pub key: String,
    pub kind: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_micros: Option<u64>,
    #[serde(default)]
    pub allow_methods: Vec<String>,
    #[serde(default)]
    pub gate_methods: Vec<String>,
    #[serde(default)]
    pub blocked_tools: Vec<String>,
    #[serde(default)]
    pub allow_unpriced: bool,
    pub has_secret: bool,
}

/// Response returned by `GET /v1/meta/pull` (strictly non-secret).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubMetaPullResponse {
    pub version: String,
    pub protocol: u16,
    pub hub_pk_b64: String,
    pub subject: String,
    pub role: String,
    pub routes: Vec<HubRouteSummary>,
    #[serde(default)]
    pub presets: BTreeMap<String, String>,
    /// Whether this Hub decides each OAuth transfer once. An older one does not say.
    #[serde(default)]
    pub custody_transfers: bool,
    /// Names what is stored for each route, for [`HubCustodyPushRequest::replaces`]. Only an owner
    /// gets it, and for every route, also those outside its member's `routes` and its lease: a push
    /// may write to them all. An older Hub does not send it, and checks nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_versions: Option<BTreeMap<String, String>>,
}

/// Typed credential kind carried on `POST /v1/custody/push` (invalid values fail deserialization).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialKind {
    ApiKey,
    Oauth2,
    #[default]
    None,
}

impl std::fmt::Display for CredentialKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ApiKey => "api-key",
            Self::Oauth2 => "oauth2",
            Self::None => "none",
        })
    }
}

/// Single route + optional sealed-in-TLS credential pushed to `POST /v1/custody/push`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PushRouteSpec {
    pub key: String,
    #[serde(default = "default_http_kind")]
    pub kind: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_micros: Option<u64>,
    #[serde(default)]
    pub allow_unpriced: bool,
    #[serde(default)]
    pub allow_loopback: bool,
    #[serde(default)]
    pub blocked_tools: Vec<String>,
    #[serde(default)]
    pub credential_kind: CredentialKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_origin: Option<String>,
    #[serde(default = "default_empty_json")]
    pub config_json: String,
    /// Names the transfer of an OAuth token, for the Hub to decide once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_id: Option<Uuid>,
    /// As in the sender's config, if it says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<bool>,
    /// Every rule on the route's tools. An older version does not send them, so then the Hub
    /// can't know that it has them all. It reads `blocked_tools`, and so does an older Hub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_rules: Option<ToolRules>,
    /// The sender has no config for the route, so the Hub's own rules stand.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tool_rules_unchanged: bool,
}

impl std::fmt::Debug for PushRouteSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushRouteSpec")
            .field("key", &self.key)
            .field("url", &self.url)
            .field("credential_kind", &self.credential_kind)
            .finish_non_exhaustive()
    }
}

fn default_http_kind() -> String {
    "http".to_owned()
}

fn default_empty_json() -> String {
    "{}".to_owned()
}

/// Request body for `POST /v1/custody/push`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubCustodyPushRequest {
    #[serde(default)]
    pub dry_run: bool,
    pub routes: Vec<PushRouteSpec>,
    /// Transfers to call off, so that a push of one that arrives late does nothing. One not decided
    /// yet is refused for good, or counts as taken if this request stores a newer credential.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cancel: Vec<Uuid>,
    /// What each transfer may replace: the credential of this version, or none at all if null. The
    /// Hub refuses it if its route has another by now. One not listed replaces whatever is there.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub replaces: HashMap<Uuid, Option<String>>,
    /// Sent without `--replace`: a login on the Hub stays, also when an API key is pushed for its
    /// route. A dry run, which offers no transfer, says which credentials would stay.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_replace: bool,
}

/// Per-route outcome returned by `POST /v1/custody/push`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushRouteOutcome {
    pub key: String,
    pub action: String,
    pub credential_kind: CredentialKind,
    pub secret_sealed: bool,
    /// What the Hub decided about the route's transfer, now or when it first saw it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided: Option<Decision>,
    /// The Hub did not take the credential, and has another for the route.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kept_other: bool,
}

/// Response returned by `POST /v1/custody/push`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubCustodyPushResponse {
    pub dry_run: bool,
    pub created: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub results: Vec<PushRouteOutcome>,
    pub routes: Vec<String>,
    /// What the Hub decided about each transfer in `cancel`.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub cancelled: HashMap<Uuid, Decision>,
}

/// Client-side summary returned by [`pull_hub_metadata`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalPullReport {
    pub alias: String,
    pub endpoint: String,
    pub hub_version: String,
    pub added_routes: Vec<String>,
    pub removed_routes: Vec<String>,
    pub routes: Vec<HubRouteSummary>,
    pub presets_synced: usize,
}

/// Client-side summary returned by [`push_routes_to_hub`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalPushReport {
    pub alias: String,
    pub dry_run: bool,
    pub response: HubCustodyPushResponse,
    pub oauth_handed_off: Vec<String>,
    /// Chosen to move, and held or still in use here.
    #[serde(default)]
    pub oauth_not_moved: Vec<NotMoved>,
    pub oauth_kept_local: Vec<String>,
}

/// Handles `GET /v1/meta/pull` on the Hub — returns ONLY non-secret metadata scoped to the caller.
pub async fn handle_meta_pull(
    req: Request<Incoming>,
    state: &HubState,
    request_url: &str,
) -> Response<ProxyBody> {
    let caller = match authenticate_dpop_request(state, req.headers(), "GET", request_url) {
        Ok(c) => c,
        Err((status, msg)) => return json_error(status, &msg),
    };

    let cfg = state.current_config();
    let allowed_set =
        caller_allowed_route_keys(&cfg, &caller.principal.subject, caller.lease.routes());

    let store = match Store::open(&state.db_path) {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let mut routes_with_secret = BTreeSet::new();
    for owner in [state.hub_owner_id, caller.principal.id] {
        if let Ok(accts) = store.list_accounts(owner) {
            for acct in accts {
                if store.get_secret(acct.id).ok().flatten().is_some() {
                    routes_with_secret.insert(acct.route_key);
                }
            }
        }
    }

    let mut summaries = Vec::new();
    for r in &cfg.routes {
        if !allowed_set.contains(r.key.as_str()) {
            continue;
        }
        let has_secret = routes_with_secret.contains(&r.key)
            || r.github_app.is_some()
            || r.oidc_exchange.is_some()
            || r.secret_env
                .as_deref()
                .is_some_and(|e| std::env::var(e).is_ok_and(|v| !v.is_empty()));
        summaries.push(HubRouteSummary {
            key: r.key.clone(),
            kind: r.kind.clone(),
            url: r.url.clone(),
            auth_header: r.auth_header.clone(),
            auth_prefix: r.auth_prefix.clone(),
            budget_micros: r.budget_micros,
            allow_methods: r.allow_methods.clone(),
            gate_methods: r.gate_methods.clone(),
            blocked_tools: r.blocked_tools.clone(),
            allow_unpriced: r.allow_unpriced,
            has_secret,
        });
    }

    let owner = caller.principal.role == PrincipalRole::Owner;
    let versions = owner.then(|| credential_versions(&store, state.hub_owner_id));
    let versions = match versions.transpose() {
        Ok(versions) => versions,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let presets = load_custom_preset_files(&state.state_dir.join("presets"));
    let payload = HubMetaPullResponse {
        version: crate::compat::current_version().to_owned(),
        protocol: crate::compat::HUB_PROTOCOL_VERSION,
        hub_pk_b64: state.hub_pk_b64(),
        subject: caller.principal.subject,
        role: caller.principal.role.as_str().to_owned(),
        routes: summaries,
        presets,
        custody_transfers: true,
        credential_versions: versions,
    };
    json_ok(&payload)
}

/// Handles `POST /v1/custody/push` on the Hub — strictly `PrincipalRole::Owner`, write-only custody.
pub async fn handle_custody_push(
    req: Request<Incoming>,
    state: &HubState,
    request_url: &str,
) -> Response<ProxyBody> {
    let caller = match authenticate_dpop_request(state, req.headers(), "POST", request_url) {
        Ok(c) => c,
        Err((status, msg)) => return json_error(status, &msg),
    };
    if caller.principal.role != PrincipalRole::Owner {
        return json_error(
            StatusCode::FORBIDDEN,
            "custody push requires owner role on this hub",
        );
    }

    let Ok(collected) = req.into_body().collect().await else {
        return json_error(StatusCode::BAD_REQUEST, "failed reading body");
    };
    let body = collected.to_bytes();
    if body.len() > MAX_PUSH_BODY_BYTES {
        return json_error(StatusCode::PAYLOAD_TOO_LARGE, "push payload exceeds 2 MiB");
    }
    let parsed: HubCustodyPushRequest = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, &format!("invalid push JSON: {e}")),
    };
    if parsed.routes.is_empty() && parsed.cancel.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "push request contains no routes");
    }
    if parsed.routes.len().max(parsed.cancel.len()) > MAX_PUSH_ROUTES {
        return json_error(
            StatusCode::BAD_REQUEST,
            "push request exceeds maximum 64 routes",
        );
    }

    let mut seen = BTreeSet::new();
    for spec in &parsed.routes {
        if let Err(e) = validate_push_spec(spec) {
            return json_error(StatusCode::BAD_REQUEST, &e);
        }
        if !seen.insert(spec.key.as_str()) {
            return json_error(
                StatusCode::BAD_REQUEST,
                &format!("duplicate route '{}' in push batch", spec.key),
            );
        }
        // Without an ID a repeat can't be told from a new token. The older laptop keeps its own.
        if !parsed.dry_run && moves_oauth(spec) && spec.transfer_id.is_none() {
            return json_error(
                StatusCode::UPGRADE_REQUIRED,
                &format!(
                    "the hub can't take the login for '{}' from this version of {APP_NAME}, and nothing was changed. Update {APP_NAME} on this laptop and run the command again. Routes without a login can be pushed by name",
                    spec.key
                ),
            );
        }
    }

    let mut store = match Store::open(&state.db_path) {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let _changing = state
        .config_change
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // An operator's edit since the last reload stays. If it doesn't load, no route can be saved.
    if !parsed.dry_run
        && let Err(e) = state.reload_if_changed()
    {
        tracing::warn!(error = %e, "hub.toml not reloaded before a custody push");
    }
    if let Err((status, why)) = tool_rules::check_names(&state.current_config(), &parsed.routes) {
        return json_error(status, &why);
    }
    let late = match decided_before(&mut store, &parsed.routes) {
        Ok(late) => late,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    // Before anything of the push is recorded: what is not taken changes no URL either.
    let kept = match keep_stored(&mut store, state.hub_owner_id, &parsed) {
        Ok(kept) => kept,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    // One that stays, or was decided before, leaves the route's URL as it is.
    let skipped = |spec: &PushRouteSpec| {
        kept.contains(&spec.key) || moves_oauth(spec) && late.contains(&spec.key)
    };
    let cfg = state.current_config();
    let staying = push_url::check_destinations(&store, &cfg, state.hub_owner_id, &parsed, skipped);
    let staying = match staying {
        Ok(staying) => staying,
        Err((status, why)) => return json_error(status, &why),
    };
    if !parsed.dry_run
        && let Err(e) = push_url::begin(&mut store, &cfg, &parsed.routes, &kept)
    {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    // Everything the push stores is committed last, once hub.toml has its routes. After an error
    // the Hub has none of it, so a sender can call every transfer off.
    let receiving = if parsed.dry_run {
        None
    } else {
        match store.receive() {
            Ok(r) => Some(r),
            Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        }
    };
    let mut changed = Vec::new();

    let mut created = 0usize;
    let mut updated = 0usize;
    let mut unchanged = 0usize;
    let mut results = Vec::with_capacity(parsed.routes.len());
    let now = now_unix_ms();

    for spec in &parsed.routes {
        let transfer_id = spec.transfer_id.filter(|_| moves_oauth(spec));
        let earlier = match (&receiving, transfer_id) {
            (Some(receiving), Some(id)) => receiving.decided(id),
            _ => Ok(kept.contains(&spec.key).then_some(Decision::Refused)),
        };
        match earlier {
            Ok(None) => {}
            // The route may have another credential or URL since, and those stay. Its rules may
            // be newer than the decision, so the Hub takes them alone.
            Ok(Some(decision)) => {
                let synced = cfg
                    .route(&spec.key)
                    .map(|prev| {
                        (
                            prev,
                            tool_rules::rules_only(prev, spec, late.contains(&spec.key)),
                        )
                    })
                    .filter(|(prev, synced)| tool_rules::differs(prev, synced));
                let action = if let Some((_, synced)) = synced {
                    changed.push(synced);
                    updated += 1;
                    "update"
                } else {
                    unchanged += 1;
                    "unchanged"
                };
                results.push(PushRouteOutcome {
                    key: spec.key.clone(),
                    action: action.to_owned(),
                    credential_kind: spec.credential_kind,
                    secret_sealed: decision == Decision::Took,
                    decided: transfer_id.map(|_| decision),
                    kept_other: kept.contains(&spec.key),
                });
                continue;
            }
            Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        }
        let existing_idx = cfg.routes.iter().position(|r| r.key == spec.key);
        let has_secret_input = spec.secret_value.as_deref().is_some_and(|v| !v.is_empty());

        let action = match existing_idx {
            None => {
                created += 1;
                changed.push(tool_rules::pushed(spec));
                "create"
            }
            Some(idx) => {
                let prev = &cfg.routes[idx];
                let mut merged = tool_rules::merge(prev, spec);
                // In another header, the upstream might log it or send it back.
                if staying.contains(&spec.key) {
                    merged.auth_header.clone_from(&prev.auth_header);
                    merged.auth_prefix.clone_from(&prev.auth_prefix);
                }
                let differs = tool_rules::differs(prev, &merged);
                if differs || has_secret_input {
                    updated += 1;
                    if differs {
                        changed.push(merged);
                    }
                    "update"
                } else {
                    unchanged += 1;
                    "unchanged"
                }
            }
        };

        let mut secret_sealed = false;
        let mut decided = None;
        if let Some(receiving) = &receiving
            && has_secret_input
            && let Some(secret_val) = spec.secret_value.as_deref()
        {
            let dest_origin = Url::parse(&spec.url)
                .map(|u| u.origin().ascii_serialization())
                .unwrap_or_else(|_| spec.url.clone());
            let acct_kind = match spec.credential_kind {
                CredentialKind::Oauth2 => "oauth2",
                CredentialKind::ApiKey | CredentialKind::None => "api-key",
            };
            let acct = match receiving.upsert_account(&UpsertAccount {
                owner_id: state.hub_owner_id,
                route_key: &spec.key,
                kind: acct_kind,
                destination_origin: &dest_origin,
                issuer: spec.issuer.as_deref(),
                token_origin: spec.token_origin.as_deref(),
                config_json: &spec.config_json,
                now_ms: now,
            }) {
                Ok(a) => a,
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            };
            let ct = match state.master_key.seal(&acct.id, secret_val.as_bytes()) {
                Ok(c) => c,
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            };
            let stored = match transfer_id {
                Some(transfer_id) => {
                    let offer = Offered {
                        transfer_id,
                        account_id: acct.id,
                        ciphertext: ct,
                    };
                    receiving.take(&offer, now).map(Some)
                }
                None => receiving.put_secret(acct.id, &ct, now).map(|()| None),
            };
            let stored = stored.and_then(|d| receiving.finish_push(&spec.key).map(|()| d));
            decided = match stored {
                Ok(decided) => decided,
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            };
            secret_sealed = true;
        }

        results.push(PushRouteOutcome {
            key: spec.key.clone(),
            action: action.to_owned(),
            credential_kind: spec.credential_kind,
            secret_sealed,
            decided,
            kept_other: false,
        });
    }

    // A route is "unchanged" also if an earlier push stored its credential.
    let replaced = (results.iter()).any(|r| r.secret_sealed && r.action != "unchanged");
    let saved = receiving.map(|r| save(state, r, &changed, &parsed.cancel, replaced, now));
    let cancelled = match saved.unwrap_or_else(|| Ok(HashMap::new())) {
        Ok(cancelled) => cancelled,
        Err(e) => {
            push_url::forget_failed(&mut store, state);
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
    };
    if !parsed.dry_run {
        for spec in &parsed.routes {
            let _ = store.record_event(&NewEvent {
                lease_id: caller.lease.jti().0,
                principal_id: caller.principal.id,
                on_behalf_of_id: None,
                route: &spec.key,
                model: None,
                decision: 1,
                status: 200,
                latency_us: 0,
                input_tokens: 0,
                output_tokens: 0,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                cost_micros: 0,
                pricing_ver: None,
            });
        }
    }

    let current = state.current_config();
    let route_keys: Vec<String> = current.routes.iter().map(|r| r.key.clone()).collect();
    tracing::info!(
        subject = %caller.principal.subject,
        dry_run = parsed.dry_run,
        created,
        updated,
        unchanged,
        "hub custody push processed"
    );
    json_ok(&HubCustodyPushResponse {
        dry_run: parsed.dry_run,
        created,
        updated,
        unchanged,
        results,
        routes: route_keys,
        cancelled,
    })
}

/// Puts `changed` in `hub.toml`, then commits what was received, with the transfers in `cancel`
/// refused, or taken if `replaced` by a newer credential. Says what each of those is.
fn save(
    state: &HubState,
    receiving: Receiving<'_>,
    changed: &[HubRouteConfig],
    cancel: &[Uuid],
    replaced: bool,
    now: i64,
) -> Result<HashMap<Uuid, Decision>, String> {
    let cancelled = receiving.call_off(cancel, replaced, now);
    let cancelled = cancelled.map_err(|e| e.to_string())?;
    let mut earlier = None;
    if !changed.is_empty() {
        let saved = config_edit::save_routes(state, changed).map_err(|e| {
            tracing::warn!(error = %e, "hub custody push refused");
            format!("the hub could not save the routes, so it stored nothing: {e}")
        })?;
        earlier = Some(saved);
    }
    if let Err(e) = receiving.commit() {
        // Its routes would have no credential, or an earlier one.
        if let Some(text) = earlier
            && let Err(undo) = config_edit::replace(state, &text)
        {
            tracing::error!(error = %undo, "hub.toml keeps the routes of a push that failed");
        }
        return Err(e.to_string());
    }
    Ok(cancelled)
}

pub(super) fn moves_oauth(spec: &PushRouteSpec) -> bool {
    spec.credential_kind == CredentialKind::Oauth2
        && spec.secret_value.as_deref().is_some_and(|v| !v.is_empty())
}

fn caller_allowed_route_keys<'a>(
    cfg: &'a crate::hub::config::HubConfig,
    subject: &str,
    lease_scope: &RouteScope,
) -> BTreeSet<&'a str> {
    let member_routes: Vec<&str> = if let Some(m) = cfg.member(subject) {
        m.routes.iter().map(String::as_str).collect()
    } else if let Some(b) = cfg.bot(subject) {
        b.routes.iter().map(String::as_str).collect()
    } else {
        vec!["*"]
    };
    let member_all = member_routes.contains(&"*");
    let member_set: BTreeSet<&str> = member_routes.into_iter().collect();

    let mut out = BTreeSet::new();
    for r in &cfg.routes {
        let in_member = member_all || member_set.contains(r.key.as_str());
        let in_lease = match lease_scope {
            RouteScope::All => true,
            RouteScope::Only(keys) => RouteKey::parse(&r.key).is_ok_and(|rk| keys.contains(&rk)),
        };
        if in_member && in_lease {
            out.insert(r.key.as_str());
        }
    }
    out
}

fn validate_push_spec(spec: &PushRouteSpec) -> Result<(), String> {
    RouteKey::parse(&spec.key).map_err(|e| format!("invalid route key '{}': {e}", spec.key))?;
    if !matches!(spec.kind.as_str(), "http" | "mcp") {
        return Err(format!(
            "invalid route kind '{}' for '{}' (expected 'http' or 'mcp')",
            spec.kind, spec.key
        ));
    }
    let parsed_url =
        Url::parse(&spec.url).map_err(|e| format!("invalid url for '{}': {e}", spec.key))?;
    if !matches!(parsed_url.scheme(), "https" | "http") {
        return Err(format!(
            "unsupported url scheme '{}' for '{}'",
            parsed_url.scheme(),
            spec.key
        ));
    }
    // An older laptop sends one so after its route's kind was changed. As a key it would go
    // to the upstream whole, refresh token included.
    if let Some(secret) = &spec.secret_value
        && spec.credential_kind != CredentialKind::Oauth2
        && OAuthTokenSet::is_in(secret.as_bytes())
    {
        return Err(format!("the key for '{}' is a login, not a key", spec.key));
    }
    // Taken as a login, it would work nowhere, and the laptop would delete its copy.
    if let Some(secret) = &spec.secret_value
        && spec.credential_kind == CredentialKind::Oauth2
        && ApiKeySecret::is_in(secret.as_bytes())
    {
        return Err(key_on_oauth_route(&spec.key));
    }
    Ok(())
}

fn load_custom_preset_files(dir: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_SYNC_PRESETS {
            break;
        }
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_safe_preset_filename(name) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(&path)
            && bytes.len() <= MAX_PRESET_FILE_BYTES
            && let Ok(txt) = String::from_utf8(bytes)
        {
            out.insert(name.to_owned(), txt);
        }
    }
    out
}

pub(crate) fn is_safe_preset_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.ends_with(".toml")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
}

fn json_ok<T: Serialize>(val: &T) -> Response<ProxyBody> {
    let bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(ProxyBody::full(Bytes::from(bytes)))
        .unwrap_or_else(|_| Response::new(ProxyBody::full(Bytes::from_static(b"{}"))))
}

#[cfg(test)]
#[path = "custody_sync_tests.rs"]
mod tests;
