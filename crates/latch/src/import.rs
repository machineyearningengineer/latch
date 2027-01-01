//! Importer for `~/.mcporter/mcporter.json` (`latch import mcporter`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use latch_kernel::RouteKey;
use serde::Deserialize;
use thiserror::Error;

use crate::config::{ConfigError, RouteConfig, StatePaths, UserConfig};
use crate::custody::OAuthStaticConfig;
use crate::custody::new_url::{ConfigLock, LockError, NewUrl, keep_urls};
use crate::custody::oauth::now_unix_ms;
use crate::store::{Store, StoreError, UpsertAccount};
use crate::tool_rules::marked_mcp;

/// Errors produced when importing external MCP configurations.
#[derive(Debug, Error)]
pub enum ImportError {
    #[error("mcporter config not found at {0}")]
    NotFound(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Locked(#[from] LockError),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("config error: {0}")]
    Config(#[from] ConfigError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
}

#[derive(Debug, Deserialize)]
struct McporterFile {
    #[serde(rename = "mcpServers", default)]
    mcp_servers: BTreeMap<String, McporterServer>,
}

#[derive(Debug, Deserialize)]
struct McporterServer {
    description: Option<String>,
    #[serde(rename = "baseUrl")]
    base_url: Option<String>,
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    cwd: Option<String>,
    auth: Option<String>,
    lifecycle: Option<String>,
    #[serde(rename = "blockedTools", default)]
    blocked_tools: Vec<String>,
    #[serde(rename = "oauthClientId")]
    oauth_client_id: Option<String>,
    #[serde(rename = "oauthTokenEndpointAuthMethod")]
    oauth_token_endpoint_auth_method: Option<String>,
    #[serde(rename = "oauthRedirectUrl")]
    oauth_redirect_url: Option<String>,
    #[serde(rename = "oauthRequestedScope")]
    oauth_requested_scope: Option<String>,
    /// Only whether there is one: latch never copies the secret into its config.
    #[serde(rename = "oauthClientSecret")]
    oauth_client_secret: Option<serde::de::IgnoredAny>,
    #[serde(rename = "oauthClientSecretEnv")]
    oauth_client_secret_env: Option<serde::de::IgnoredAny>,
}

/// Summary returned after importing `mcporter.json`.
#[derive(Debug, Clone)]
pub struct ImportReport {
    pub imported: Vec<String>,
    pub skipped: Vec<(String, String)>,
    /// OAuth servers whose client secret must be entered at login.
    pub needs_client_secret: Vec<String>,
    /// Servers not imported: the key or login saved here for one would go to a new URL.
    pub url_kept: Vec<NewUrl>,
}

/// Default path `~/.mcporter/mcporter.json`.
pub fn default_mcporter_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".mcporter/mcporter.json"))
}

/// Imports servers from `mcporter_path` into `paths.config_file` and syncs `accounts`.
pub fn import_mcporter(
    paths: &StatePaths,
    mcporter_path: &Path,
) -> Result<ImportReport, ImportError> {
    if !mcporter_path.exists() {
        return Err(ImportError::NotFound(mcporter_path.display().to_string()));
    }
    paths.ensure_dirs()?;

    let raw = std::fs::read_to_string(mcporter_path)?;
    let parsed: McporterFile = serde_json::from_str(&raw)?;

    let _lock = ConfigLock::take(paths)?;
    let before = UserConfig::load(&paths.config_file)?;
    let mut cfg = before.clone();
    let mut imported = Vec::new();
    let mut skipped = Vec::new();
    let mut needs_client_secret = Vec::new();

    for (name, srv) in parsed.mcp_servers {
        if let Err(err) = RouteKey::parse(&name) {
            skipped.push((name, format!("invalid route key: {err}")));
            continue;
        }

        let (kind, url, command) = if let Some(base) = srv.base_url {
            let k = if srv.auth.as_deref() == Some("oauth") {
                "oauth2"
            } else {
                "http"
            };
            (k.to_owned(), Some(base), None)
        } else if let Some(cmd) = srv.command {
            ("stdio".to_owned(), None, Some(cmd))
        } else {
            skipped.push((name, "missing both baseUrl and command".to_owned()));
            continue;
        };

        let oauth = if srv.oauth_client_id.is_some()
            || srv.oauth_redirect_url.is_some()
            || srv.oauth_requested_scope.is_some()
            || srv.oauth_token_endpoint_auth_method.is_some()
        {
            Some(OAuthStaticConfig {
                client_id: srv.oauth_client_id,
                redirect_url: srv.oauth_redirect_url,
                requested_scope: srv.oauth_requested_scope,
                token_endpoint_auth_method: srv.oauth_token_endpoint_auth_method,
                cimd_url: None,
            })
        } else {
            None
        };

        // Login takes a secret only for a client with an ID and a method that sends one.
        let secret_usable = oauth.as_ref().is_some_and(|o| {
            o.client_id.is_some()
                && matches!(
                    o.token_endpoint_auth_method.as_deref(),
                    None | Some("client_secret_post" | "client_secret_basic")
                )
        });
        if kind == "oauth2"
            && secret_usable
            && (srv.oauth_client_secret.is_some() || srv.oauth_client_secret_env.is_some())
        {
            needs_client_secret.push(name.clone());
        }

        let lifecycle = srv
            .lifecycle
            .filter(|l| l == "keep-alive" || l == "idle" || l == "on-demand")
            .unwrap_or_else(|| "on-demand".to_owned());

        let set = before.routes.get(&name).and_then(|route| route.mcp);
        let mcp = url.as_deref().and_then(|url| marked_mcp(set, &kind, url));
        let route_cfg = RouteConfig {
            kind,
            description: srv.description,
            url,
            command,
            mcp,
            args: srv.args,
            cwd: srv.cwd,
            lifecycle,
            blocked_tools: srv.blocked_tools,
            gate_tools: Vec::new(),
            ungated_operations: std::collections::BTreeMap::new(),
            ungated_listing: std::collections::BTreeSet::new(),
            ungated_limits: std::collections::BTreeMap::new(),
            allow_destructive: false,
            require_env: Vec::new(),
            oauth,
            actions: std::collections::BTreeMap::new(),
            silence_secs: None,
            lease_channel: false,
            argument_rules: Vec::new(),
        };

        cfg.routes.insert(name.clone(), route_cfg);
        cfg.oidc_exchange.remove(&name);
        imported.push(name);
    }

    let store = Store::open(&paths.db_file)?;
    let owner_id = store.ensure_local_owner(now_unix_ms())?;
    let incoming = cfg.clone();
    let mut url_kept = keep_urls(&store, owner_id, (&before, &mut cfg), &incoming, &imported)?;
    imported.retain(|name| !url_kept.iter().any(|kept| kept.route == *name));
    for kept in &mut url_kept {
        kept.by_default = true;
    }
    if !imported.is_empty() {
        // An empty list means all routes, so one that is here and was not taken was in it.
        let all = before.defaults.routes.is_empty();
        let here = url_kept.iter().map(|kept| &kept.route);
        let here = here.filter(|route| all && before.routes.contains_key(*route));
        for name in imported.iter().chain(here) {
            if !cfg.defaults.routes.contains(name) {
                cfg.defaults.routes.push(name.clone());
            }
        }
    }
    cfg.save(&paths.config_file)?;

    // Sync into SQLite accounts immediately.
    let now_ms = now_unix_ms();
    for (route_key, route_cfg) in &cfg.routes {
        let config_json = serde_json::to_string(route_cfg)?;
        store.upsert_account(&UpsertAccount {
            owner_id,
            route_key,
            kind: &route_cfg.kind,
            destination_origin: &route_cfg.destination_origin(),
            issuer: None,
            token_origin: None,
            config_json: &config_json,
            now_ms,
        })?;
    }

    Ok(ImportReport {
        imported,
        skipped,
        needs_client_secret,
        url_kept,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_stdio_http_oauth_static_and_blocked_tools() {
        let dir = std::env::temp_dir().join(format!("latch-import-test-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("mcporter.json");
        std::fs::write(
            &src,
            r#"{
              "mcpServers": {
                "openaiDeveloperDocs": { "baseUrl": "https://developers.openai.com/mcp", "lifecycle": "keep-alive" },
                "systems-learning": {
                  "command": "/usr/bin/env",
                  "args": ["node"],
                  "cwd": "/tmp",
                  "lifecycle": "keep-alive",
                  "blockedTools": ["decide_proposal"]
                },
                "porkbun": {
                  "baseUrl": "https://mcp.porkbun.com/mcp/no-purchases",
                  "auth": "oauth",
                  "oauthClientId": "cid-1",
                  "oauthTokenEndpointAuthMethod": "none",
                  "oauthClientSecret": "hush-import",
                  "oauthRedirectUrl": "http://127.0.0.1:58744/callback",
                  "oauthRequestedScope": "api offline_access"
                },
                "search": {
                  "baseUrl": "https://search.example.com/v1",
                  "auth": "oauth",
                  "oauthClientId": "cid-2",
                  "oauthClientSecret": "hush-import"
                },
                "signed": {
                  "baseUrl": "https://signed.example.com/mcp",
                  "auth": "oauth",
                  "oauthClientId": "cid-3",
                  "oauthTokenEndpointAuthMethod": "private_key_jwt",
                  "oauthClientSecret": "hush-import"
                }
              }
            }"#,
        )
        .unwrap();

        let paths = StatePaths::from_root(dir.join("state"), None);
        let report = import_mcporter(&paths, &src).unwrap();
        assert_eq!(report.imported.len(), 5);
        assert!(report.skipped.is_empty());
        assert_eq!(report.needs_client_secret, vec!["search"]);
        let saved = std::fs::read_to_string(&paths.config_file).unwrap();
        assert!(!saved.contains("hush-import"));

        let loaded = UserConfig::load(&paths.config_file).unwrap();
        assert_eq!(
            loaded.routes["systems-learning"].blocked_tools,
            vec!["decide_proposal"]
        );
        // Each of these is an MCP server. It is said where the URL does not show it. A command has
        // no URL.
        assert_eq!(loaded.routes["search"].mcp, Some(true));
        assert_eq!(loaded.routes["porkbun"].mcp, None);
        assert_eq!(loaded.routes["systems-learning"].mcp, None);
        let mut own = loaded.clone();
        own.routes.get_mut("search").unwrap().mcp = Some(false);
        own.save(&paths.config_file).unwrap();
        import_mcporter(&paths, &src).unwrap();
        let again = UserConfig::load(&paths.config_file).unwrap();
        assert_eq!(again.routes["search"].mcp, Some(false));
        let porkbun_oauth = loaded.routes["porkbun"].oauth.as_ref().unwrap();
        assert_eq!(porkbun_oauth.client_id.as_deref(), Some("cid-1"));
        assert_eq!(
            porkbun_oauth.redirect_url.as_deref(),
            Some("http://127.0.0.1:58744/callback")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
