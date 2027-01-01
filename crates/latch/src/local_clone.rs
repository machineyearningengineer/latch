//! Local vault cloning & migration (`laptop -> laptop`):
//! 1. Passphrase-encrypted snapshot archives (`latch backup <file>` / `latch restore <file>`)
//! 2. Ephemeral one-shot SPAKE2+ peer transfer (`latch send` / `latch receive <code>@<host:port>`)
//!
//! Safety rule for rotating OAuth2 refresh tokens:
//! - By default (`move_oauth = false`), config, scopes, profiles, custom presets, and static
//!   `api-key` secrets are copied, while `oauth2` tokens are intentionally omitted so the target
//!   machine runs `latch login <route>` for its own independent provider session.
//! - With `move_oauth = true` (old laptop -> new laptop migration), a peer transfer includes
//!   `oauth2` tokens. It fences each first and deletes it once the receiver says it took it
//!   (`custody/moving.rs`).
//! - An archive never has them, as two machines can restore it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::num::NonZeroU32;
use std::path::Path;

use aws_lc_rs::pbkdf2;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::add::ApiKeySecret;
use crate::config::{RouteKind, StatePaths, UserConfig};
use crate::custody::OAuthTokenSet;
use crate::custody::crypto::MasterKey;
use crate::custody::moving::{Decisions, Moving, NotMoved, failed};
use crate::custody::new_url::{ConfigLock, reload_daemon, save_config};
use crate::custody::oauth::now_unix_ms;
use crate::store::custody_moves::{Decision, Destination, Offered, Receiving};
use crate::store::{Store, UpsertAccount};

mod older_archive;

pub use crate::peer_transfer::{
    PeerTransferHandle, receive_peer_transfer, start_peer_transfer_server,
};

const LOCAL_MAGIC: &[u8; 16] = b"LATCH-LOCAL-V1\0\0";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const PBKDF2_ITERS: u32 = 210_000;
const MAX_PRESETS: usize = 32;
const MAX_PRESET_BYTES: usize = 64 * 1024;

/// Why `latch backup --move-oauth` does nothing.
pub(crate) const NO_LOGIN_IN_BACKUP: &str = "a backup can't move a login: two machines could restore it, and a login works on one only. Nothing was written or deleted. Move logins with `latch send --move-oauth`, or back up without --move-oauth and log in again after the restore";

/// Portable secret entry inside a [`LocalCloneBundle`].
#[derive(Clone, Serialize, Deserialize)]
pub struct ClonedSecretEntry {
    pub route_key: String,
    pub kind: String,
    pub destination_origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_origin: Option<String>,
    pub config_json: String,
    pub secret_value: String,
}

impl std::fmt::Debug for ClonedSecretEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClonedSecretEntry")
            .field("route_key", &self.route_key)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Self-contained encrypted-in-transit local vault clone bundle (schema v1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalCloneBundle {
    pub version: u8,
    pub created_at_ms: i64,
    pub config_toml: String,
    #[serde(default)]
    pub presets: BTreeMap<String, String>,
    #[serde(default)]
    pub static_secrets: Vec<ClonedSecretEntry>,
    #[serde(default)]
    pub oauth_routes: Vec<String>,
    #[serde(default)]
    pub oauth_secrets: Vec<ClonedSecretEntry>,
    /// Names the transfer of each route in `oauth_secrets`, for the receiver to decide once.
    /// An archive has none.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub transfers: HashMap<String, Uuid>,
}

/// Options controlling what gets included in a local backup or peer send.
#[derive(Debug, Clone, Default)]
pub struct LocalExportOptions {
    pub route_filter: Vec<String>,
    pub move_oauth: bool,
}

/// Summary returned after creating a local backup or sending via SPAKE2+.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalExportReport {
    pub routes_exported: usize,
    pub static_keys_exported: usize,
    pub oauth_moved: Vec<String>,
    /// Chosen to move, and held or still in use here.
    #[serde(default)]
    pub oauth_not_moved: Vec<NotMoved>,
    pub oauth_skipped: Vec<String>,
    /// Left out: an API key on a route that is now `oauth2`.
    #[serde(default)]
    pub keys_skipped: Vec<String>,
    pub presets_exported: usize,
    pub bytes: usize,
}

/// Summary returned after restoring a local backup or receiving via SPAKE2+.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalRestoreReport {
    pub routes_restored: usize,
    pub static_keys_sealed: usize,
    pub oauth_restored: Vec<String>,
    pub oauth_reauth_needed: Vec<String>,
    /// Sent by a version that can't move a login safely, or in an archive from one, and not
    /// stored.
    #[serde(default)]
    pub oauth_refused: Vec<String>,
    /// Routes that stay as they are here: the key or login saved for one would go to a new URL.
    #[serde(default)]
    pub url_kept: Vec<NewUrl>,
    /// Left in an older archive: an API key saved as a login, where this machine has a login.
    #[serde(default)]
    pub keys_skipped: Vec<String>,
    pub presets_restored: usize,
}

/// Another URL that came for a route, without a key or login for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewUrl {
    pub route: String,
    /// The URL the saved key or login is for.
    pub kept: String,
    pub offered: String,
    /// The config that came with it.
    #[serde(skip)]
    incoming: UserConfig,
}

impl NewUrl {
    /// Takes the route as it came. Its saved key or login goes to the new URL from then on, so only
    /// a person may say so.
    pub(crate) fn take(self, paths: &StatePaths) -> Result<(), String> {
        let _lock = ConfigLock::take(paths).map_err(|e| e.to_string())?;
        let mut config = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
        let now = config.routes.get(&self.route).and_then(|r| r.url.as_ref());
        if now.is_some_and(|url| *url != self.kept) {
            return Err(format!("route '{}' was changed meanwhile", self.route));
        }
        copy_route(&mut config, &self.incoming, &self.route);
        config.save(&paths.config_file).map_err(|e| e.to_string())?;
        reload_daemon(paths).map_err(|why| {
            format!(
                "the running daemon still uses the old URL of '{}' ({why})",
                self.route
            )
        })
    }
}

/// Whether both are the same URL. How the host is written, a default port and a missing path make no
/// difference. One that can't be read is the same as itself only.
fn same_url(a: &str, b: &str) -> bool {
    a == b || matches!((Url::parse(a), Url::parse(b)), (Ok(a), Ok(b)) if a == b)
}

/// Makes `route` in `to` what it is in `from`, with its OIDC exchange, if any.
fn copy_route(to: &mut UserConfig, from: &UserConfig, route: &str) {
    match from.routes.get(route) {
        Some(config) => to.routes.insert(route.to_owned(), config.clone()),
        None => to.routes.remove(route),
    };
    match from.oidc_exchange.get(route) {
        Some(oidc) => to.oidc_exchange.insert(route.to_owned(), oidc.clone()),
        None => to.oidc_exchange.remove(route),
    };
}

/// Where an export goes.
pub(crate) enum ExportTo<'a> {
    Archive,
    /// Another laptop, or why it can't take a token.
    Peer(Result<&'a Destination, &'a str>),
}

pub(crate) struct PreparedBundle {
    pub(crate) bundle: LocalCloneBundle,
    pub(crate) oauth_skipped: Vec<String>,
    pub(crate) keys_skipped: Vec<String>,
}

/// The config with only the chosen routes.
pub(crate) fn exported_config(
    paths: &StatePaths,
    opts: &LocalExportOptions,
) -> Result<UserConfig, String> {
    let mut cfg = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    let filter: BTreeSet<&str> = opts.route_filter.iter().map(String::as_str).collect();
    if !filter.is_empty() {
        cfg.routes.retain(|k, _| filter.contains(k.as_str()));
        cfg.oidc_exchange.retain(|k, _| cfg.routes.contains_key(k));
        if cfg.routes.is_empty() {
            return Err("no matching local routes to export".to_owned());
        }
    }
    Ok(cfg)
}

/// Reads what is exported, OAuth tokens included if they move to a peer. Those stay locked in the
/// returned [`Moving`], so none is refreshed before the move is settled, and are fenced.
pub(crate) async fn prepare_local_bundle(
    paths: &StatePaths,
    master_key: &MasterKey,
    opts: &LocalExportOptions,
    to: ExportTo<'_>,
) -> Result<(PreparedBundle, Moving), String> {
    let cfg = exported_config(paths, opts)?;
    let mut moving = match to {
        ExportTo::Peer(_) if opts.move_oauth => Moving::lock(paths, cfg.routes.keys()).await?,
        _ => Moving::default(),
    };
    moving.refuse_keys(paths, master_key)?;
    match to {
        ExportTo::Archive => {}
        ExportTo::Peer(Ok(destination)) => moving.fence(paths, destination)?,
        ExportTo::Peer(Err(reason)) => moving.decline(reason),
    }
    match read_local_bundle(paths, master_key, &cfg, &moving) {
        Ok(prepared) => Ok((prepared, moving)),
        Err(e) => {
            let unsent = moving.unsent();
            let (moved, not_moved) = moving.settle(paths, &unsent);
            Err(failed(&e, &moved, &not_moved))
        }
    }
}

fn read_local_bundle(
    paths: &StatePaths,
    master_key: &MasterKey,
    cfg: &UserConfig,
    moving: &Moving,
) -> Result<PreparedBundle, String> {
    let config_toml = toml::to_string_pretty(cfg).map_err(|e| e.to_string())?;

    let mut static_secrets = Vec::new();
    let mut oauth_routes = Vec::new();
    let mut oauth_secrets = Vec::new();
    let mut oauth_skipped = Vec::new();
    let mut keys_skipped = Vec::new();
    let mut transfers = HashMap::new();

    if paths.db_file.is_file() {
        let store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
        let owner_id = store
            .ensure_local_owner(now_unix_ms())
            .map_err(|e| e.to_string())?;

        for (route_key, route_cfg) in &cfg.routes {
            let is_route_oauth = route_cfg.parsed_kind() == Some(RouteKind::Oauth2);
            if is_route_oauth {
                oauth_routes.push(route_key.clone());
            }
            let Some(acct) = store
                .get_account(owner_id, route_key)
                .map_err(|e| e.to_string())?
            else {
                if is_route_oauth {
                    oauth_skipped.push(route_key.clone());
                }
                continue;
            };
            let is_acct_oauth = acct.parsed_kind() == Some(RouteKind::Oauth2);
            let fence = moving.offered(acct.id).cloned();
            let sealed = match &fence {
                Some(fence) => Some(fence.ciphertext.clone()),
                None => {
                    let row = store.get_secret(acct.id).map_err(|e| e.to_string())?;
                    row.map(|r| r.ciphertext)
                }
            };
            let Some(sealed) = sealed else {
                if is_acct_oauth {
                    oauth_skipped.push(route_key.clone());
                }
                continue;
            };
            let plain = master_key
                .unseal(&acct.id, &sealed)
                .map_err(|e| format!("failed unsealing route '{route_key}': {e}"))?;
            let secret_str = Zeroizing::new(
                String::from_utf8(plain.as_slice().to_vec())
                    .map_err(|_| format!("non-UTF8 secret for '{route_key}'"))?,
            );

            // A login goes only as a login, whatever kind its route has now.
            let is_login = is_acct_oauth || OAuthTokenSet::is_in(secret_str.as_bytes());
            let entry = ClonedSecretEntry {
                route_key: route_key.clone(),
                kind: if is_login {
                    "oauth2".to_owned()
                } else {
                    acct.kind.clone()
                },
                destination_origin: acct.destination_origin.clone(),
                issuer: acct.issuer.clone(),
                token_origin: acct.token_origin.clone(),
                config_json: acct.config_json.clone(),
                secret_value: secret_str.as_str().to_owned(),
            };

            if is_login {
                if !oauth_routes.contains(route_key) {
                    oauth_routes.push(route_key.clone());
                }
                if let Some(fence) = fence {
                    transfers.insert(route_key.clone(), fence.transfer_id);
                    oauth_secrets.push(entry);
                } else if ApiKeySecret::is_in(secret_str.as_bytes()) {
                    keys_skipped.push(route_key.clone());
                } else {
                    oauth_skipped.push(route_key.clone());
                }
            } else {
                static_secrets.push(entry);
            }
        }
    }

    let presets = load_presets_dir(&paths.root.join("presets"));
    let bundle = LocalCloneBundle {
        version: 1,
        created_at_ms: now_unix_ms(),
        config_toml,
        presets,
        static_secrets,
        oauth_routes,
        oauth_secrets,
        transfers,
    };

    Ok(PreparedBundle {
        bundle,
        oauth_skipped,
        keys_skipped,
    })
}

/// Applies a decrypted [`LocalCloneBundle`] into `paths`, re-sealing all secrets under `master_key`.
pub fn apply_local_bundle(
    paths: &StatePaths,
    master_key: &MasterKey,
    bundle: &LocalCloneBundle,
    replace_config: bool,
) -> Result<LocalRestoreReport, String> {
    let applied = decide_local_bundle(paths, master_key, bundle, replace_config);
    applied.map(|(report, _)| report)
}

/// Applies the bundle, and says what was decided about each of its transfers.
pub(crate) fn decide_local_bundle(
    paths: &StatePaths,
    master_key: &MasterKey,
    bundle: &LocalCloneBundle,
    replace_config: bool,
) -> Result<(LocalRestoreReport, Decisions), String> {
    if bundle.version != 1 {
        return Err(format!(
            "unsupported local clone bundle version {}",
            bundle.version
        ));
    }
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    let incoming_cfg: UserConfig =
        toml::from_str(&bundle.config_toml).map_err(|e| format!("invalid bundle config: {e}"))?;

    let lock = ConfigLock::take(paths).map_err(|e| e.to_string())?;
    let before = match UserConfig::load(&paths.config_file) {
        Ok(before) => before,
        // It is replaced whole, so it need not load.
        Err(_) if replace_config => UserConfig::default(),
        Err(e) => return Err(e.to_string()),
    };
    let mut merged_cfg = if replace_config || !paths.config_file.is_file() {
        incoming_cfg.clone()
    } else {
        let mut current = before.clone();
        for k in incoming_cfg.routes.keys() {
            copy_route(&mut current, &incoming_cfg, k);
        }
        for (k, v) in &incoming_cfg.scopes {
            current.scopes.insert(k.clone(), v.clone());
        }
        for (k, v) in &incoming_cfg.profiles {
            current.profiles.insert(k.clone(), v.clone());
        }
        if current.defaults.routes.is_empty() {
            current
                .defaults
                .routes
                .clone_from(&incoming_cfg.defaults.routes);
        }
        current
    };
    let mut store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
    store
        .verify_or_seed_master_key(master_key)
        .map_err(|e| e.to_string())?;
    let now = now_unix_ms();
    let owner_id = store.ensure_local_owner(now).map_err(|e| e.to_string())?;

    // An older version archived a login as a key when its route's kind had been changed. It was
    // not meant to be copied, and may have been revoked since.
    let (logins, keys): (Vec<_>, Vec<_>) = bundle
        .static_secrets
        .iter()
        .partition(|entry| OAuthTokenSet::is_in(entry.secret_value.as_bytes()));
    let stored = keys.iter().copied().chain(&bundle.oauth_secrets);
    let transfer = |entry: &ClonedSecretEntry| {
        let id = bundle.transfers.get(&entry.route_key).copied();
        id.filter(|_| entry.kind == "oauth2")
    };

    // Taken as a login, a key would work nowhere, and the sender would delete its copy.
    let is_key = |entry: &ClonedSecretEntry| {
        transfer(entry).is_some() && ApiKeySecret::is_in(entry.secret_value.as_bytes())
    };

    let mut new = Vec::new();
    let receiving = store.receive().map_err(|e| e.to_string())?;
    for entry in stored.clone() {
        let route = &entry.route_key;
        // A transfer already decided stores nothing, so what is there stays.
        if let Some(id) = transfer(entry)
            && receiving.decided(id).map_err(|e| e.to_string())?.is_some()
        {
            continue;
        }
        // Refused below. A route of this machine stays as it is then, URL and login.
        if is_key(entry) {
            if before.routes.contains_key(route) {
                copy_route(&mut merged_cfg, &before, route);
            }
            continue;
        }
        new.push(route.as_str());
    }
    drop(receiving);
    let mut url_kept = Vec::new();
    for route in incoming_cfg
        .routes
        .keys()
        .filter(|r| !new.contains(&r.as_str()))
    {
        let offered = merged_cfg.routes.get(route).and_then(|r| r.url.clone());
        let Some(offered) = offered else { continue };
        let account = store
            .get_account(owner_id, route)
            .map_err(|e| e.to_string())?;
        let Some(account) = account else { continue };
        // Whatever kind the route comes as: a later change of the kind asks nothing. One held for a
        // move that is not confirmed may be used here again.
        let saved = store
            .get_secret(account.id)
            .and_then(|secret| Ok(secret.is_some() || store.fence_of(account.id)?.is_some()))
            .map_err(|e| e.to_string())?;
        // Where the config here has no URL for it, the store still has the origin it was for.
        let own = before.routes.get(route).and_then(|own| own.url.clone());
        if !saved || own.as_ref().is_some_and(|own| same_url(own, &offered)) {
            continue;
        }
        copy_route(&mut merged_cfg, &before, route);
        url_kept.push(NewUrl {
            route: route.clone(),
            kept: own.unwrap_or(account.destination_origin),
            offered,
            incoming: incoming_cfg.clone(),
        });
    }
    let moved = save_config(
        &lock,
        &mut store,
        owner_id,
        paths,
        (&before, &merged_cfg),
        new,
    )
    .map_err(|e| e.to_string())?;

    let late = |why: String| moved.not_stored(why).to_string();
    let presets_restored =
        write_presets_dir(&paths.root.join("presets"), &bundle.presets).map_err(late)?;

    // Last, and all or none, so that after an error every transfer can be refused.
    let store_all = || {
        let mut decisions = Decisions::new();
        let receiving = store.receive().map_err(|e| e.to_string())?;
        for entry in stored {
            let transfer_id = transfer(entry);
            // One already decided changes nothing: the account may have another credential since.
            if let Some(id) = transfer_id
                && let Some(decision) = receiving.decided(id).map_err(|e| e.to_string())?
            {
                decisions.insert(id, decision);
                continue;
            }
            if let Some(id) = transfer_id
                && is_key(entry)
            {
                let decision = receiving.refuse(id, now).map_err(|e| e.to_string())?;
                decisions.insert(id, decision);
                continue;
            }
            let (account_id, ciphertext) =
                sealed_entry(&receiving, master_key, owner_id, entry, now)?;
            match transfer_id {
                Some(transfer_id) => {
                    let offer = Offered {
                        transfer_id,
                        account_id,
                        ciphertext,
                    };
                    let decision = receiving.take(&offer, now).map_err(|e| e.to_string())?;
                    decisions.insert(transfer_id, decision);
                }
                None => receiving
                    .put_secret(account_id, &ciphertext, now)
                    .map_err(|e| e.to_string())?,
            }
        }
        receiving.commit().map_err(|e| e.to_string())?;
        Ok(decisions)
    };
    let decisions: Decisions = store_all().map_err(late)?;
    let refused = |route: &str| {
        let id = bundle.transfers.get(route);
        id.and_then(|id| decisions.get(id)) == Some(&Decision::Refused)
    };
    let oauth_restored: Vec<String> = bundle
        .oauth_secrets
        .iter()
        .map(|entry| entry.route_key.clone())
        .filter(|route| !refused(route))
        .collect();

    let restored_set: BTreeSet<&str> = oauth_restored.iter().map(String::as_str).collect();
    let oauth_reauth_needed: Vec<String> = bundle
        .oauth_routes
        .iter()
        .chain(
            logins
                .iter()
                .map(|entry| &entry.route_key)
                .filter(|route| !bundle.oauth_routes.contains(route)),
        )
        .filter(|r| !restored_set.contains(r.as_str()))
        .filter(|r| !url_kept.iter().any(|kept| kept.route == **r))
        .cloned()
        .collect();

    let report = LocalRestoreReport {
        routes_restored: incoming_cfg.routes.len() - url_kept.len(),
        static_keys_sealed: keys.len(),
        oauth_restored,
        oauth_reauth_needed,
        oauth_refused: Vec::new(),
        url_kept,
        keys_skipped: Vec::new(),
        presets_restored,
    };
    Ok((report, decisions))
}

/// The entry's account, and its secret sealed for that account.
fn sealed_entry(
    receiving: &Receiving<'_>,
    master_key: &MasterKey,
    owner_id: [u8; 16],
    entry: &ClonedSecretEntry,
    now: i64,
) -> Result<([u8; 16], Vec<u8>), String> {
    let acct = receiving
        .upsert_account(&UpsertAccount {
            owner_id,
            route_key: &entry.route_key,
            kind: &entry.kind,
            destination_origin: &entry.destination_origin,
            issuer: entry.issuer.as_deref(),
            token_origin: entry.token_origin.as_deref(),
            config_json: &entry.config_json,
            now_ms: now,
        })
        .map_err(|e| e.to_string())?;
    let ct = master_key
        .seal(&acct.id, entry.secret_value.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok((acct.id, ct))
}

/// Creates a passphrase-encrypted local snapshot archive (`0600`) for laptop-to-laptop migration.
pub async fn create_local_backup(
    paths: &StatePaths,
    master_key: &MasterKey,
    passphrase: &str,
    out_file: &Path,
    opts: &LocalExportOptions,
) -> Result<LocalExportReport, String> {
    if opts.move_oauth {
        return Err(NO_LOGIN_IN_BACKUP.to_owned());
    }
    if passphrase.len() < 12 {
        return Err("passphrase must be at least 12 characters".to_owned());
    }
    let (prepared, _) = prepare_local_bundle(paths, master_key, opts, ExportTo::Archive).await?;
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&prepared.bundle).map_err(|e| format!("encode failed: {e}"))?,
    );

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|e| format!("salt rng failed: {e}"))?;
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("nonce rng failed: {e}"))?;

    let derived = derive_passphrase_key(passphrase.as_bytes(), &salt)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*derived)
        .map_err(|_| "invalid derived key".to_owned())?;
    let mut aad = Vec::with_capacity(LOCAL_MAGIC.len() + SALT_LEN);
    aad.extend_from_slice(LOCAL_MAGIC);
    aad.extend_from_slice(&salt);

    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "local backup encryption failed".to_owned())?;

    let mut archive =
        Vec::with_capacity(LOCAL_MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
    archive.extend_from_slice(LOCAL_MAGIC);
    archive.extend_from_slice(&salt);
    archive.extend_from_slice(&nonce_bytes);
    archive.extend_from_slice(&ciphertext);

    if let Some(parent) = out_file.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(out_file, &archive).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(out_file, std::fs::Permissions::from_mode(0o600));
    }

    Ok(LocalExportReport {
        routes_exported: count_routes_in_toml(&prepared.bundle.config_toml),
        static_keys_exported: prepared.bundle.static_secrets.len(),
        oauth_moved: Vec::new(),
        oauth_not_moved: Vec::new(),
        oauth_skipped: prepared.oauth_skipped,
        keys_skipped: prepared.keys_skipped,
        presets_exported: prepared.bundle.presets.len(),
        bytes: archive.len(),
    })
}

/// Decrypts a local snapshot archive and re-seals all secrets under `target_paths`'s own master key.
pub fn restore_local_backup(
    archive_file: &Path,
    passphrase: &str,
    target_paths: &StatePaths,
    target_master_key: &MasterKey,
    replace_config: bool,
) -> Result<LocalRestoreReport, String> {
    let raw = std::fs::read(archive_file).map_err(|e| e.to_string())?;
    let min_len = LOCAL_MAGIC.len() + SALT_LEN + NONCE_LEN + 16;
    if raw.len() < min_len || &raw[..LOCAL_MAGIC.len()] != LOCAL_MAGIC {
        return Err("invalid or corrupted local backup archive".to_owned());
    }

    let salt = &raw[LOCAL_MAGIC.len()..LOCAL_MAGIC.len() + SALT_LEN];
    let nonce_start = LOCAL_MAGIC.len() + SALT_LEN;
    let nonce_bytes = &raw[nonce_start..nonce_start + NONCE_LEN];
    let ciphertext = &raw[nonce_start + NONCE_LEN..];

    let derived = derive_passphrase_key(passphrase.as_bytes(), salt)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*derived)
        .map_err(|_| "invalid derived key".to_owned())?;
    let mut aad = Vec::with_capacity(LOCAL_MAGIC.len() + SALT_LEN);
    aad.extend_from_slice(LOCAL_MAGIC);
    aad.extend_from_slice(salt);

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                "backup authentication failed (wrong passphrase or tampered archive)".to_owned()
            })?,
    );

    let bundle: LocalCloneBundle =
        serde_json::from_slice(&plaintext).map_err(|e| format!("corrupted bundle JSON: {e}"))?;
    older_archive::apply(bundle, target_paths, target_master_key, replace_config)
}

fn derive_passphrase_key(passphrase: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    let iters = NonZeroU32::new(PBKDF2_ITERS).ok_or_else(|| "invalid PBKDF2 iters".to_owned())?;
    let mut out = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        salt,
        passphrase,
        &mut *out,
    );
    Ok(out)
}

pub(crate) fn count_routes_in_toml(raw: &str) -> usize {
    toml::from_str::<UserConfig>(raw)
        .map(|c| c.routes.len())
        .unwrap_or(0)
}

fn load_presets_dir(dir: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_PRESETS {
            break;
        }
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.contains('/') || name.contains('\\') || name.contains("..") {
            continue;
        }
        if let Ok(bytes) = std::fs::read(&path)
            && bytes.len() <= MAX_PRESET_BYTES
            && let Ok(txt) = String::from_utf8(bytes)
        {
            out.insert(name.to_owned(), txt);
        }
    }
    out
}

fn write_presets_dir(dir: &Path, presets: &BTreeMap<String, String>) -> Result<usize, String> {
    if presets.is_empty() {
        return Ok(0);
    }
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut written = 0usize;
    for (name, content) in presets.iter().take(MAX_PRESETS) {
        if !name.ends_with(".toml")
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || content.len() > MAX_PRESET_BYTES
            || toml::from_str::<toml::Value>(content).is_err()
        {
            continue;
        }
        std::fs::write(dir.join(name), content.as_bytes()).map_err(|e| e.to_string())?;
        written += 1;
    }
    Ok(written)
}

#[cfg(test)]
#[path = "local_clone_tests.rs"]
mod tests;
