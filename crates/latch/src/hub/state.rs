//! Shared runtime state for `latch hub serve`: GitOps hot-reload, lease minting,
//! instant `<100 ms` revocation fan-out, and upstream credential lookup.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use latch_kernel::{
    LeaseChain, LeaseId, PublicKeyBytes, RootGrant, RootGrantSpec, RouteKey, RouteScope,
    encode_lease_chain,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{broadcast, watch};
use uuid::Uuid;

use crate::budget::BudgetManager;
use crate::custody::OAuthTokenSet;
use crate::custody::crypto::{MasterKey, load_hub_master_key};
use crate::custody::oauth::now_unix_ms;
use crate::custody::refresh::RefreshCoordinator;
use crate::gate::{GateBroker, format_gate_id, parse_gate_id};
use crate::hub::backup::load_or_create_hub_identity;
use crate::hub::config::HubConfig;
use crate::hub::custody_ext::{MintedUpstreamToken, mint_github_app_token, sync_external_vault};
use crate::hub::dpop::DpopVerifier;
use crate::hub::push_url;
use crate::hub::roles::{RevokeReport, revoke_principal_cascade, sync_config_principals};
use crate::hub::spake2::PairingRegistry;
use crate::hub::webhooks::HubEventBus;
use crate::open_limit::OpenLimit;
use crate::pipe::renewing::Credential;
use crate::pipe::tunnel::RevocationNotice;
use crate::presets::PresetRegistry;
use crate::store::Store;
use crate::store::m4::{NewHubLease, PrincipalRow};

/// Control-plane IPC request sent over `hub-ctl.sock` (`0600`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HubCtlRequest {
    Status,
    Reload,
    Pair {
        subject: String,
        role: String,
        /// No role was asked for: use the one in `hub.toml`, and `role` only without one.
        /// An older Hub ignores this and uses `role`.
        #[serde(default)]
        role_from_config: bool,
        code: Option<String>,
    },
    Revoke {
        target: String,
    },
    ListGates,
    Passkey {
        gate_id: Option<String>,
    },
    DecideGate {
        gate_id: String,
        approve: bool,
    },
    SyncVault,
    /// Approval inbox: pairing and paired devices.
    Inbox {
        request: crate::hub::inbox::InboxCtl,
    },
    Shutdown,
}

/// Pending Hub approval gate item returned over `hub-ctl.sock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubPendingGate {
    pub id: String,
    pub route: String,
    pub display_summary: String,
    pub request_digest_hex: String,
    /// Complete MCP arguments as real JSON when the gate stored them (see `ActionCard`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<serde_json::Value>,
}

/// Control-plane IPC response returned over `hub-ctl.sock`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HubCtlResponse {
    Status {
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        protocol: Option<u16>,
        hub_pk_b64: String,
        routes: Vec<String>,
        active_revocations: usize,
        /// Too many wrong pairing codes closed the open ones, and there is no new one yet.
        /// An older Hub does not say.
        #[serde(default)]
        pairing_stopped: bool,
        /// Routes that take no tool calls until the Hub is told every rule on their tools.
        #[serde(default)]
        tool_rules_unknown: Vec<String>,
    },
    PairedSlot {
        pair_id: String,
        code: String,
        expires_in_secs: u64,
    },
    Gates {
        gates: Vec<HubPendingGate>,
    },
    Ok {
        message: String,
    },
    Error {
        message: String,
    },
}

/// Sends a control request over `hub-ctl.sock` (`0600`) to a running `latch hub serve`.
pub async fn send_hub_ctl(ctl_sock: &Path, req: &HubCtlRequest) -> Result<HubCtlResponse, String> {
    let stream = UnixStream::connect(ctl_sock)
        .await
        .map_err(|e| format!("failed connecting to {}: {e}", ctl_sock.display()))?;
    let (read_half, mut write_half) = stream.into_split();
    let mut payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    payload.push(b'\n');
    write_half
        .write_all(&payload)
        .await
        .map_err(|e| e.to_string())?;
    write_half.flush().await.map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_str(line.trim()).map_err(|e| format!("invalid hub-ctl response: {e}"))
}

/// Runtime state shared across all Hub HTTP/2 handlers and background watchers.
pub struct HubState {
    pub state_dir: PathBuf,
    pub db_path: PathBuf,
    pub config_path: PathBuf,
    pub master_key: MasterKey,
    pub hub_identity: SigningKey,
    pub hub_owner_id: [u8; 16],
    pub config: RwLock<HubConfig>,
    pub config_digest: RwLock<[u8; 32]>,
    /// Held from reading the config to replacing it, so that no change is lost to another.
    pub(super) config_change: Mutex<()>,
    pub pairings: Mutex<PairingRegistry>,
    pub(super) tool_lists: crate::pipe::tool_calls::ToolLists,
    pub(super) open_requests: OpenLimit,
    pub(super) open_streams: OpenLimit,
    pub dpop: DpopVerifier,
    pub events: HubEventBus,
    pub revoked_roots: RwLock<BTreeSet<[u8; 16]>>,
    pub revoke_epoch_tx: watch::Sender<u64>,
    pub revocation_bus: broadcast::Sender<RevocationNotice>,
    pub budgets: BudgetManager,
    pub gates: GateBroker,
    pub(super) ceremonies: super::passkey::Sessions,
    pub(super) inbox: super::inbox::Runtime,
    pub refresh: RefreshCoordinator,
    pub presets: PresetRegistry,
    pub client: crate::upstream::AuthorizedHttpClient,
    pub ephemeral_tokens: Mutex<BTreeMap<String, MintedUpstreamToken>>,
    /// Cloud credentials from OIDC exchanges, one set per lease.
    pub oidc: crate::oidc::Exchanger,
    pub shutdown_tx: watch::Sender<bool>,
    /// Kept open while the Hub runs: closing a store's last connection syncs it to disk with
    /// every other opener locked out, and a slow disk can outlast how long they wait.
    _store: Mutex<Store>,
}

impl HubState {
    /// Initializes Hub state from `state_dir` and `hub.toml`.
    pub fn init(
        state_dir: PathBuf,
        config_path: PathBuf,
        key_file_override: Option<&Path>,
    ) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(&state_dir).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
        }

        let master_key = load_hub_master_key(&state_dir, key_file_override)
            .map_err(|e| format!("failed loading hub master key: {e}"))?;
        let hub_identity = load_or_create_hub_identity(&state_dir, &master_key)
            .map_err(|e| format!("failed loading hub identity: {e}"))?;
        let (cfg, digest) = HubConfig::load(&config_path)
            .map_err(|e| format!("failed loading {}: {e}", config_path.display()))?;

        let db_path = state_dir.join("state.db");
        let mut store = Store::open(&db_path).map_err(|e| e.to_string())?;
        store
            .verify_or_seed_master_key(&master_key)
            .map_err(|e| e.to_string())?;
        let now = now_unix_ms();
        let hub_owner_id = store.ensure_local_owner(now).map_err(|e| e.to_string())?;
        sync_config_principals(&store, &cfg, now, &mut RevokeReport::default())
            .map_err(|e| e.to_string())?;

        push_url::forget_unstarted(&mut store, &cfg).map_err(|e| e.to_string())?;

        if let Some(vault) = cfg.external_custody.as_ref()
            && let Err(e) = sync_external_vault(&mut store, &master_key, hub_owner_id, vault)
        {
            eprintln!("warning: external custody sync failed on boot: {e}");
        }

        let presets = PresetRegistry::load(Some(&state_dir.join("presets")), None);
        let client = crate::upstream::AuthorizedHttpClient::new(crate::upstream::UPSTREAM_SILENCE)
            .map_err(|e| e.to_string())?;
        let (revoke_epoch_tx, _) = watch::channel(0u64);
        let (revocation_bus, _) = broadcast::channel(256);
        let (shutdown_tx, _) = watch::channel(false);

        let budgets = BudgetManager::new(Some(db_path.clone()));
        let gates = GateBroker::new(db_path.clone());
        let refresh =
            RefreshCoordinator::new(state_dir.join("locks")).map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            oidc: crate::oidc::Exchanger::new(state_dir.clone()),
            state_dir,
            db_path,
            config_path,
            master_key,
            hub_identity,
            hub_owner_id,
            config: RwLock::new(cfg),
            config_digest: RwLock::new(digest),
            config_change: Mutex::new(()),
            pairings: Mutex::new(PairingRegistry::default()),
            tool_lists: Default::default(),
            open_requests: OpenLimit::requests(),
            open_streams: OpenLimit::streams(),
            dpop: DpopVerifier::default(),
            events: HubEventBus::default(),
            revoked_roots: RwLock::new(BTreeSet::new()),
            revoke_epoch_tx,
            revocation_bus,
            budgets,
            gates,
            ceremonies: Default::default(),
            inbox: Default::default(),
            refresh,
            presets,
            client,
            ephemeral_tokens: Mutex::new(BTreeMap::new()),
            shutdown_tx,
            _store: Mutex::new(store),
        }))
    }

    /// Returns pending approval gates on this Hub for `hub-ctl.sock`.
    pub fn list_pending_gates_ctl(&self) -> HubCtlResponse {
        let store = match Store::open(&self.db_path) {
            Ok(s) => s,
            Err(e) => {
                return HubCtlResponse::Error {
                    message: e.to_string(),
                };
            }
        };
        match store.list_pending_gates(now_unix_ms(), 50) {
            Ok(rows) => {
                let gates = rows
                    .into_iter()
                    .map(|g| {
                        let mut hex = String::with_capacity(64);
                        for b in g.request_digest {
                            hex.push_str(&format!("{b:02x}"));
                        }
                        let arguments =
                            crate::action_card::ActionCard::decode_storage(&g.display_summary)
                                .arguments;
                        HubPendingGate {
                            id: format_gate_id(g.id),
                            route: g.route,
                            display_summary: g.display_summary,
                            request_digest_hex: hex,
                            arguments,
                        }
                    })
                    .collect();
                HubCtlResponse::Gates { gates }
            }
            Err(e) => HubCtlResponse::Error {
                message: e.to_string(),
            },
        }
    }

    /// Approves or denies a pending Hub gate and wakes any waiting HTTP/2 request.
    pub fn decide_gate_ctl(&self, gate_id: &str, approve: bool) -> HubCtlResponse {
        match parse_gate_id(gate_id) {
            Ok(id) => match self.gates.decide(id, approve, self.hub_owner_id) {
                Ok(true) => HubCtlResponse::Ok {
                    message: format!(
                        "{} gate {gate_id}",
                        if approve { "approved" } else { "denied" }
                    ),
                },
                Ok(false) => HubCtlResponse::Error {
                    message: format!("gate '{gate_id}' is not pending or has expired"),
                },
                Err(e) => HubCtlResponse::Error {
                    message: e.to_string(),
                },
            },
            Err(e) => HubCtlResponse::Error {
                message: e.to_string(),
            },
        }
    }

    /// Returns the Hub's 32-byte Ed25519 verifying key.
    #[must_use]
    pub fn hub_pk(&self) -> [u8; 32] {
        self.hub_identity.verifying_key().to_bytes()
    }

    /// Returns base64url-encoded Hub Ed25519 public key.
    #[must_use]
    pub fn hub_pk_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.hub_pk())
    }

    /// Returns a cloned snapshot of the active [`HubConfig`].
    #[must_use]
    pub fn current_config(&self) -> HubConfig {
        self.config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Checks `hub.toml` BLAKE3 digest and hot-reloads if changed, immediately revoking
    /// active leases for any principals removed from GitOps config.
    pub fn hot_reload_if_changed(&self) -> Result<bool, String> {
        let _changing = crate::store::busy::lock(&self.config_change);
        self.reload_if_changed()
    }

    /// The caller holds `config_change`.
    pub(super) fn reload_if_changed(&self) -> Result<bool, String> {
        let (new_cfg, new_digest) = HubConfig::load(&self.config_path)
            .map_err(|e| format!("hot-reload parse failed: {e}"))?;
        let current_digest = *self
            .config_digest
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if new_digest == current_digest {
            return Ok(false);
        }

        let mut store = Store::open(&self.db_path).map_err(|e| e.to_string())?;
        let now = now_unix_ms();
        let mut report = RevokeReport::default();
        if let Err(e) = sync_config_principals(&store, &new_cfg, now, &mut report) {
            self.broadcast_report(&report, now);
            return Err(e.to_string());
        }

        *self
            .config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = new_cfg;
        *self
            .config_digest
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = new_digest;
        // Not before: until now the file and the config in use could name different URLs.
        if let Err(e) = push_url::forget_unstarted(&mut store, &self.current_config()) {
            tracing::warn!(error = %e, "an undone push is still recorded");
        }

        self.broadcast_report(&report, now);
        Ok(true)
    }

    /// Wakes the streams if `report` names anyone, whether or not they held a lease. Otherwise
    /// no stream rereads the store, where a failed read would end it.
    fn broadcast_report(&self, report: &RevokeReport, now_ms: i64) {
        if !report.revoked_principals.is_empty() {
            self.broadcast_revocations(&report.revoked_root_lease_ids, now_ms);
        }
    }

    /// Marks `root_lease_id`s revoked in memory and pushes `<100 ms` abort signals to
    /// both local Hub streams and subscribed Edge tunnels. Local streams wake even when
    /// `root_ids` is empty: a revoked user may hold no lease, yet have streams acting for them.
    pub fn broadcast_revocations(&self, root_ids: &[[u8; 16]], now_ms: i64) {
        {
            let mut set = self
                .revoked_roots
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for &id in root_ids {
                set.insert(id);
            }
            // Under the lock that marks them: an exchange in flight wakes
            // and its check sees the mark (#78).
            self.oidc.notify_revoke();
        }
        self.oidc.purge(root_ids);
        let next = self.revoke_epoch_tx.borrow().wrapping_add(1);
        let _ = self.revoke_epoch_tx.send(next);
        for &id in root_ids {
            let _ = self.revocation_bus.send(RevocationNotice {
                root_lease_id: Uuid::from_bytes(id).to_string(),
                revoked_at_ms: now_ms,
            });
        }
    }

    /// Checks whether `root_lease_id` or `jti` is revoked (fast in-memory set + SQLite fallback).
    /// `jti` may also be the principal a stream acts for. Only the store answers for those: a
    /// principal can be made active again, and the in-memory set never forgets.
    /// A store that cannot be opened or read counts as revoked, as on a laptop.
    #[must_use]
    pub fn is_lease_revoked(&self, root_lease_id: [u8; 16], jti: [u8; 16]) -> bool {
        {
            let set = self
                .revoked_roots
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if set.contains(&root_lease_id) || set.contains(&jti) {
                return true;
            }
        }
        let Ok(store) = Store::open(&self.db_path) else {
            return true;
        };
        let mut ids = vec![root_lease_id];
        if jti != root_lease_id {
            ids.push(jti);
        }
        ids.into_iter().any(|id| {
            let row_revoked = match store.get_lease(id) {
                Ok(row) => row.is_some_and(|r| r.revoked_at_ms.is_some()),
                Err(_) => true,
            };
            row_revoked
                || store.is_jti_revoked(id).unwrap_or(true)
                || match store.get_principal_by_id(id) {
                    Ok(row) => row.is_some_and(|p| p.revoked_at_ms.is_some()),
                    Err(_) => true,
                }
        })
    }

    /// Revokes either a UUID lease ID or a principal subject (with cascade) and pushes remote kill.
    pub fn revoke_target(&self, target: &str) -> Result<String, String> {
        let store = Store::open(&self.db_path).map_err(|e| e.to_string())?;
        let now = now_unix_ms();

        if let Ok(uuid) = Uuid::parse_str(target) {
            let id = *uuid.as_bytes();
            let count = store
                .revoke_lease_by_root(id, now)
                .map_err(|e| e.to_string())?;
            let single = store
                .revoke_lease_by_id(id, now)
                .map_err(|e| e.to_string())?;
            let tombstoned = store
                .insert_revoked_jti(id, now)
                .map_err(|e| e.to_string())?;
            self.broadcast_revocations(&[id], now);
            return Ok(format!(
                "revoked lease {target} ({} row(s), durable={tombstoned})",
                count + usize::from(single)
            ));
        }

        let mut report = RevokeReport::default();
        let done = revoke_principal_cascade(&store, None, target, now, &mut report);
        self.broadcast_report(&report, now);
        done.map_err(|e| e.to_string())?;
        Ok(format!(
            "revoked principals [{}] and {} lease(s)",
            report.revoked_principals.join(", "),
            report.revoked_lease_ids.len()
        ))
    }

    /// Mints and persists a root Ed25519 `LeaseChain` bound to `holder_pk` and `dpop_jkt`.
    #[allow(clippy::too_many_arguments)]
    pub fn mint_root_lease(
        &self,
        store: &Store,
        principal: &PrincipalRow,
        obo_user_id: Option<[u8; 16]>,
        holder_pk: [u8; 32],
        dpop_jkt: [u8; 32],
        allowed_routes: &[String],
        budget_micros: Option<u64>,
        read_only: bool,
        ttl_ms: i64,
    ) -> Result<(LeaseChain, String, i64), String> {
        let cfg = self.current_config();
        let policy = cfg.compile_policy(allowed_routes, read_only, budget_micros);
        let policy_hash = policy.content_hash();
        store
            .put_policy(policy_hash, &policy_hash)
            .map_err(|e| e.to_string())?;

        let now = now_unix_ms();
        let expires_at_ms = now + ttl_ms;
        let lease_id = *Uuid::now_v7().as_bytes();
        let route_scope = if allowed_routes.iter().any(|r| r == "*") {
            RouteScope::All
        } else {
            let set: BTreeSet<RouteKey> = allowed_routes
                .iter()
                .filter_map(|r| RouteKey::parse(r).ok())
                .collect();
            RouteScope::Only(set)
        };

        let root = RootGrant::mint(
            &self.hub_identity,
            RootGrantSpec {
                root_lease_id: LeaseId(lease_id),
                jti: LeaseId(lease_id),
                holder_pk: PublicKeyBytes(holder_pk),
                expires_at_ms: u64::try_from(expires_at_ms).unwrap_or(u64::MAX),
                budget_micros,
                routes: route_scope,
                read_only_only: read_only,
                needs: BTreeSet::new(),
            },
        );
        let chain = LeaseChain::from_root(root);

        store
            .insert_hub_lease(&NewHubLease {
                id: lease_id,
                root_lease_id: lease_id,
                parent_id: None,
                principal_id: principal.id,
                on_behalf_of_id: obo_user_id,
                dpop_jkt: Some(&dpop_jkt),
                policy_hash,
                budget_micros: budget_micros.and_then(|v| i64::try_from(v).ok()),
                expires_at_ms,
            })
            .map_err(|e| e.to_string())?;

        let b64 = URL_SAFE_NO_PAD.encode(encode_lease_chain(&chain));
        Ok((chain, b64, expires_at_ms))
    }

    /// Resolves upstream auth header `(name, value)` for a Hub route, supporting
    /// per-user/Hub sealed secrets, `secret_env`, `github-app`, and `oidc` STS exchange.
    /// An OIDC route is resolved for `lease` and never also uses a stored secret. `rejected` is a
    /// login that the upstream no longer takes.
    pub async fn resolve_upstream_auth(
        &self,
        route_cfg: &crate::hub::config::HubRouteConfig,
        account: Option<&crate::store::AccountRow>,
        lease: &crate::oidc::LeaseContext,
        rejected: Option<&[u8]>,
    ) -> Result<Option<Credential>, String> {
        if let Some(oidc_cfg) = route_cfg.oidc_exchange.as_ref() {
            let header = self
                .oidc_upstream_auth(route_cfg, oidc_cfg, account, lease)
                .await?;
            return Ok(header.map(Credential::from));
        }
        let hdr_name_str = route_cfg.auth_header.as_deref().unwrap_or("authorization");
        let prefix = route_cfg.auth_prefix.as_deref().unwrap_or("Bearer ");
        let hdr_name = http::HeaderName::from_bytes(hdr_name_str.as_bytes())
            .map_err(|_| "invalid auth_header".to_owned())?;

        // 1. Sealed per-user or Hub account secret in SQLite (OAuth2, ApiKeySecret JSON, or raw secret).
        if let Some(acct) = account {
            if acct.parsed_kind() == Some(crate::config::RouteKind::Oauth2) {
                let (token, login) = self
                    .refresh
                    .bearer_and_source(
                        &self.db_path,
                        &self.master_key,
                        acct.id,
                        (&route_cfg.key, route_cfg.allow_loopback),
                        rejected,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let tok_str = zeroize::Zeroizing::new(
                    String::from_utf8(token.as_slice().to_vec())
                        .map_err(|_| "non-utf8 oauth2 access token".to_owned())?,
                );
                let mut val = http::HeaderValue::from_str(&format!("Bearer {}", tok_str.as_str()))
                    .map_err(|_| "invalid oauth2 header value".to_owned())?;
                val.set_sensitive(true);
                return Ok(Some(Credential {
                    header: (http::header::AUTHORIZATION, val),
                    login: Some(login),
                }));
            }
            let store = Store::open(&self.db_path).map_err(|e| e.to_string())?;
            if let Ok(Some(row)) = store.get_secret(acct.id) {
                let raw = self
                    .master_key
                    .unseal(&acct.id, &row.ciphertext)
                    .map_err(|e| e.to_string())?;
                if let Ok(api_key) =
                    serde_json::from_slice::<crate::custody::ApiKeySecret>(raw.as_slice())
                {
                    let name = http::HeaderName::from_bytes(api_key.header_name.as_bytes())
                        .map_err(|_| "invalid api-key header name".to_owned())?;
                    let mut val = http::HeaderValue::from_str(&format!(
                        "{}{}",
                        api_key.header_prefix, api_key.value
                    ))
                    .map_err(|_| "invalid api-key header value".to_owned())?;
                    val.set_sensitive(true);
                    return Ok(Some((name, val).into()));
                }
                // An older version could store one as a key.
                if OAuthTokenSet::is_in(raw.as_slice()) {
                    return Err(format!(
                        "what is stored for '{}' is a login, not a key; push the route again",
                        route_cfg.key
                    ));
                }
                let secret_str = std::str::from_utf8(raw.as_slice())
                    .map_err(|_| "non-utf8 secret".to_owned())?;
                let mut val = http::HeaderValue::from_str(&format!("{prefix}{secret_str}"))
                    .map_err(|_| "invalid header value".to_owned())?;
                val.set_sensitive(true);
                return Ok(Some((hdr_name, val).into()));
            }
        }

        // 2. GitHub App installation token minting (cached in memory until expiry).
        if let Some(gh) = route_cfg.github_app.as_ref() {
            let tok = self
                .get_or_mint_ephemeral(&route_cfg.key, || {
                    mint_github_app_token(gh, route_cfg.allow_loopback)
                })
                .await?;
            let mut val = http::HeaderValue::from_str(&format!("{prefix}{tok}"))
                .map_err(|_| "invalid header value".to_owned())?;
            val.set_sensitive(true);
            return Ok(Some((hdr_name, val).into()));
        }

        // 3. Optional Hub server-side `secret_env` (never exposed to Edge or agents).
        if let Some(env_name) = route_cfg.secret_env.as_deref()
            && let Ok(val_str) = std::env::var(env_name)
            && !val_str.is_empty()
        {
            let mut val = http::HeaderValue::from_str(&format!("{prefix}{val_str}"))
                .map_err(|_| "invalid header value".to_owned())?;
            val.set_sensitive(true);
            return Ok(Some((hdr_name, val).into()));
        }

        Ok(None)
    }

    async fn get_or_mint_ephemeral<F, Fut>(
        &self,
        route_key: &str,
        mint_fn: F,
    ) -> Result<String, String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<
                Output = Result<MintedUpstreamToken, crate::hub::custody_ext::CustodyExtError>,
            >,
    {
        let now = now_unix_ms();
        {
            let cache = self
                .ephemeral_tokens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = cache.get(route_key)
                && entry.expires_at_ms > now + 30_000
            {
                return Ok(entry.access_token.clone());
            }
        }
        let minted = mint_fn().await.map_err(|e| e.to_string())?;
        let tok = minted.access_token.clone();
        let mut cache = self
            .ephemeral_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.insert(route_key.to_owned(), minted);
        Ok(tok)
    }
}
