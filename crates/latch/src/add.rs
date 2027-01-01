//! Secret ingestion (`latch add <name>` and `latch add --from-env .env [--shred]`).

use std::collections::HashSet;
use std::io::{BufRead, Seek, SeekFrom, Write};
use std::path::Path;

use latch_kernel::RouteKey;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::config::{ConfigError, RouteConfig, StatePaths, UserConfig};
use crate::custody::CustodyError;
use crate::custody::crypto::MasterKey;
use crate::custody::new_url::{ConfigLock, LockError, save_config};
use crate::custody::oauth::now_unix_ms;
use crate::presets::PresetRegistry;
use crate::store::{Store, StoreError, UpsertAccount};

/// Errors raised during `latch add`.
#[derive(Debug, Error)]
pub enum AddError {
    #[error("invalid route name '{0}': {1}")]
    InvalidRoute(String, String),
    #[error("empty secret provided")]
    EmptySecret,
    #[error("missing --url or --preset for route '{0}'")]
    MissingEndpoint(String),
    #[error("unknown preset '{0}'")]
    UnknownPreset(String),
    /// Without the URL, which can have a secret in it.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("no matching environment variable for route '{0}' in {1}")]
    MissingEnvVar(String, String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Locked(#[from] LockError),
    #[error("config error: {0}")]
    Config(#[from] ConfigError),
    #[error(
        "config error: {saving}. The credential of {routes} is lost too: it was deleted first, and could not be put back ({why}). Enter its key again, or log in again"
    )]
    NotPutBack {
        saving: Box<ConfigError>,
        routes: String,
        why: Box<StoreError>,
    },
    /// The daemon runs and does not answer. Nothing was changed.
    #[error(
        "the running daemon does not answer ({0}), so nothing was changed. It may be starting or stopping: try again shortly. If it still does not answer, run: {app} up --restart",
        app = latch_kernel::brand::APP_NAME
    )]
    DaemonStuck(String),
    /// The config was saved, and then the credential could not be stored.
    #[error("{0}")]
    NotStored(String),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("custody error: {0}")]
    Custody(#[from] CustodyError),
}

/// Sealed API key payload stored in `account_secrets.ciphertext` for `kind = "api-key"` routes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeySecret {
    pub value: String,
    pub header_name: String,
    pub header_prefix: String,
}

impl ApiKeySecret {
    /// Whether an unsealed secret is an API key as `latch add` stores it.
    pub(crate) fn is_in(secret: &[u8]) -> bool {
        serde_json::from_slice::<Self>(secret).is_ok()
    }
}

/// Options for adding a single API-key HTTP route.
#[derive(Debug, Clone)]
pub struct AddApiKeySpec {
    pub route_key: String,
    pub url: Option<String>,
    pub preset: Option<String>,
    pub header_name: Option<String>,
    pub header_prefix: Option<String>,
}

/// Options for importing provider keys from a `.env` file.
#[derive(Debug, Clone, Default)]
pub struct ImportDotenvSpec<'a> {
    pub route_filter: Option<&'a str>,
    pub env_var: Option<&'a str>,
    pub url: Option<&'a str>,
    pub preset: Option<&'a str>,
    pub header_name: Option<&'a str>,
    pub header_prefix: Option<&'a str>,
    pub shred: bool,
}

/// Outcome of scrubbing a `.env` file when `--shred` is requested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DotenvScrubOutcome {
    Unchanged,
    Scrubbed {
        removed_lines: usize,
        remaining_vars: usize,
    },
    Deleted,
}

/// Result of importing API keys from a `.env` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DotenvImportResult {
    pub imported: Vec<String>,
    /// Variables whose stored value may be incomplete. Lines not read in full are never scrubbed.
    pub partly_read: Vec<String>,
    pub scrub_outcome: DotenvScrubOutcome,
}

/// Stores a single API key secret (AEAD-sealed) and configures the route in `config.toml` + SQLite.
pub fn add_api_key_route(
    paths: &StatePaths,
    master_key: &MasterKey,
    spec: &AddApiKeySpec,
    raw_secret: Zeroizing<String>,
) -> Result<(), AddError> {
    let trimmed = Zeroizing::new(raw_secret.trim().to_owned());
    if trimmed.is_empty() {
        return Err(AddError::EmptySecret);
    }
    RouteKey::parse(&spec.route_key)
        .map_err(|e| AddError::InvalidRoute(spec.route_key.clone(), e.to_string()))?;

    paths.ensure_dirs()?;
    let registry = PresetRegistry::load(Some(&paths.root.join("presets")), None);
    let preset = if let Some(explicit) = spec.preset.as_deref() {
        Some(
            registry
                .provider(explicit)
                .ok_or_else(|| AddError::UnknownPreset(explicit.to_owned()))?,
        )
    } else {
        registry.provider(&spec.route_key)
    };

    let url = spec
        .url
        .clone()
        .or_else(|| preset.map(|p| p.base_url.clone()))
        .ok_or_else(|| AddError::MissingEndpoint(spec.route_key.clone()))?;
    let parsed_url = url::Url::parse(&url).map_err(|e| AddError::InvalidUrl(e.to_string()))?;
    if !matches!(parsed_url.scheme(), "http" | "https") || parsed_url.host_str().is_none() {
        return Err(AddError::InvalidUrl(
            "must be an http:// or https:// URL with a host".to_owned(),
        ));
    }

    let header_name = spec
        .header_name
        .clone()
        .or_else(|| preset.map(|p| p.auth_header.clone()))
        .unwrap_or_else(|| "Authorization".to_owned());
    let header_prefix = spec
        .header_prefix
        .clone()
        .or_else(|| preset.map(|p| p.auth_prefix.clone()))
        .unwrap_or_else(|| "Bearer ".to_owned());

    let mut route_cfg = RouteConfig {
        kind: "api-key".to_owned(),
        description: preset.map(|p| format!("{} API", p.name)),
        url: Some(url),
        command: None,
        args: Vec::new(),
        cwd: None,
        lifecycle: "on-demand".to_owned(),
        blocked_tools: Vec::new(),
        gate_tools: Vec::new(),
        ungated_operations: std::collections::BTreeMap::new(),
        ungated_listing: std::collections::BTreeSet::new(),
        ungated_limits: std::collections::BTreeMap::new(),
        allow_destructive: false,
        require_env: Vec::new(),
        oauth: None,
        actions: std::collections::BTreeMap::new(),
        silence_secs: None,
        lease_channel: false,
        argument_rules: Vec::new(),
    };

    let mut store = Store::open(&paths.db_file)?;
    store.verify_or_seed_master_key(master_key)?;
    let owner_id = store.ensure_local_owner(now_unix_ms())?;
    let now_ms = now_unix_ms();

    let lock = ConfigLock::take(paths)?;
    let before = UserConfig::load(&paths.config_file)?;
    let mut cfg = before.clone();
    if let Some(existing) = cfg.routes.get(&spec.route_key) {
        route_cfg.blocked_tools = existing.blocked_tools.clone();
        route_cfg.gate_tools = existing.gate_tools.clone();
        route_cfg.allow_destructive = existing.allow_destructive;
        route_cfg.require_env = existing.require_env.clone();
        route_cfg.actions = existing.actions.clone();
        route_cfg.argument_rules = existing.argument_rules.clone();
    }
    cfg.routes.insert(spec.route_key.clone(), route_cfg.clone());
    // A stored credential replaces any OIDC exchange; never both.
    cfg.oidc_exchange.remove(&spec.route_key);
    if !cfg.defaults.routes.contains(&spec.route_key) {
        cfg.defaults.routes.push(spec.route_key.clone());
    }
    let route = [spec.route_key.as_str()];
    let moved = save_config(&lock, &mut store, owner_id, paths, (&before, &cfg), route)?;

    let config_json = serde_json::to_string(&route_cfg).unwrap_or_else(|_| "{}".to_owned());
    let account = store.upsert_account(&UpsertAccount {
        owner_id,
        route_key: &spec.route_key,
        kind: "api-key",
        destination_origin: &route_cfg.destination_origin(),
        issuer: None,
        token_origin: None,
        config_json: &config_json,
        now_ms,
    });
    let acct = account.map_err(|e| moved.not_stored(e))?;

    let payload = ApiKeySecret {
        value: trimmed.as_str().to_owned(),
        header_name,
        header_prefix,
    };
    let encoded = Zeroizing::new(serde_json::to_vec(&payload).unwrap_or_default());
    let sealed = master_key.seal(&acct.id, &encoded);
    let sealed = sealed.map_err(|e| moved.not_stored(e))?;
    let stored = store.replace_secret(acct.id, &sealed, now_ms);
    stored.map_err(|e| moved.not_stored(e))?;
    Ok(())
}

/// Prompts for an API key on an interactive TTY with terminal echo disabled,
/// unconditionally restoring echo on drop/error and zeroizing the read buffer.
pub fn read_hidden_tty_secret(route_name: &str) -> std::io::Result<Zeroizing<String>> {
    read_hidden_tty(&format!("API key for {route_name}"))
}

/// As [`read_hidden_tty_secret`], for any secret `label` names.
pub(crate) fn read_hidden_tty(label: &str) -> std::io::Result<Zeroizing<String>> {
    struct EchoGuard {
        disabled: bool,
    }

    impl Drop for EchoGuard {
        fn drop(&mut self) {
            if self.disabled {
                let _ = set_tty_echo(true);
            }
        }
    }

    let mut stderr = std::io::stderr();
    write!(stderr, "{label} (input hidden): ")?;
    stderr.flush()?;

    let disabled = set_tty_echo(false).is_ok();
    let _guard = EchoGuard { disabled };

    let mut raw = Zeroizing::new(String::new());
    let mut reader = std::io::BufReader::new(std::io::stdin().lock());
    reader.read_line(&mut raw)?;
    drop(_guard);

    let _ = writeln!(stderr);
    let _ = stderr.flush();
    Ok(raw)
}

#[cfg(unix)]
fn set_tty_echo(enable: bool) -> std::io::Result<()> {
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    let flag = if enable { "echo" } else { "-echo" };
    let status = crate::process::scrubbed_command("stty", Vec::<(&str, &str)>::new())
        .map_err(std::io::Error::other)?
        .arg(flag)
        .stdin(std::process::Stdio::from(tty))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other("stty failed to toggle terminal echo"))
    }
}

#[cfg(not(unix))]
fn set_tty_echo(_enable: bool) -> std::io::Result<()> {
    Ok(())
}

/// Imports provider API keys from a `.env` file, optionally scrubbing only imported keys.
///
/// When `spec.route_filter` is set, only that route is imported (matching `--env-var` or the
/// preset's `api_key_env`). When `spec.shred` is true, unrelated variables (such as
/// `DATABASE_URL` or `SESSION_SECRET`), comments and lines not read in full are preserved; the
/// `.env` file is deleted only when zero non-comment variable lines remain.
pub fn import_from_dotenv(
    paths: &StatePaths,
    master_key: &MasterKey,
    env_path: &Path,
    spec: &ImportDotenvSpec<'_>,
) -> Result<DotenvImportResult, AddError> {
    let raw = Zeroizing::new(std::fs::read_to_string(env_path)?);
    let registry = PresetRegistry::load(Some(&paths.root.join("presets")), None);
    let lines: Vec<&str> = raw.lines().collect();
    let had_trailing_newline = raw.ends_with('\n');

    let mut imported = Vec::new();
    let mut partly_read = Vec::new();
    let mut matched_indices: HashSet<usize> = HashSet::new();

    if let Some(target_route) = spec.route_filter {
        let preset_name = spec.preset.unwrap_or(target_route);
        let preset_obj = registry.provider(preset_name);
        let target_env_var = spec
            .env_var
            .map(str::to_owned)
            .or_else(|| {
                preset_obj
                    .filter(|p| !p.api_key_env.is_empty())
                    .map(|p| p.api_key_env.clone())
            })
            .ok_or_else(|| {
                AddError::MissingEnvVar(target_route.to_owned(), env_path.display().to_string())
            })?;

        let mut last_value: Option<String> = None;
        for (idx, raw_line) in lines.iter().enumerate() {
            if let Some((key, val, whole)) = parse_dotenv_line(raw_line)
                && key == target_env_var
                && !val.is_empty()
            {
                partly_read.retain(|k| k != key);
                if whole {
                    matched_indices.insert(idx);
                } else {
                    partly_read.push(key.to_owned());
                }
                last_value = Some(val);
            }
        }

        let Some(secret_val) = last_value else {
            return Err(AddError::MissingEnvVar(
                target_route.to_owned(),
                env_path.display().to_string(),
            ));
        };

        add_api_key_route(
            paths,
            master_key,
            &AddApiKeySpec {
                route_key: target_route.to_owned(),
                url: spec.url.map(str::to_owned),
                preset: spec
                    .preset
                    .map(str::to_owned)
                    .or_else(|| preset_obj.map(|_| preset_name.to_owned())),
                header_name: spec.header_name.map(str::to_owned),
                header_prefix: spec.header_prefix.map(str::to_owned),
            },
            Zeroizing::new(secret_val),
        )?;
        imported.push(target_route.to_owned());
    } else {
        for (idx, raw_line) in lines.iter().enumerate() {
            let Some((key, val, whole)) = parse_dotenv_line(raw_line) else {
                continue;
            };
            if val.is_empty() {
                continue;
            }
            if let Some(explicit_var) = spec.env_var
                && key != explicit_var
            {
                continue;
            }
            if let Some((provider_name, _preset)) = registry
                .providers
                .iter()
                .find(|(_, p)| !p.api_key_env.is_empty() && p.api_key_env == key)
            {
                add_api_key_route(
                    paths,
                    master_key,
                    &AddApiKeySpec {
                        route_key: provider_name.clone(),
                        url: None,
                        preset: Some(provider_name.clone()),
                        header_name: None,
                        header_prefix: None,
                    },
                    Zeroizing::new(val),
                )?;
                partly_read.retain(|k| k != key);
                if whole {
                    matched_indices.insert(idx);
                } else {
                    partly_read.push(key.to_owned());
                }
                if !imported.contains(provider_name) {
                    imported.push(provider_name.clone());
                }
            }
        }
    }

    let scrub_outcome = if spec.shred && !matched_indices.is_empty() {
        scrub_or_shred_dotenv(env_path, &lines, &matched_indices, had_trailing_newline)?
    } else {
        DotenvScrubOutcome::Unchanged
    };

    Ok(DotenvImportResult {
        imported,
        partly_read,
        scrub_outcome,
    })
}

/// The variable, its value, and whether that value is all the line holds.
fn parse_dotenv_line(raw_line: &str) -> Option<(&str, String, bool)> {
    // Some editors start a file with a byte-order mark.
    let line = raw_line.trim_start_matches('\u{feff}').trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let stripped = line.strip_prefix("export ").unwrap_or(line);
    let (k_raw, v_raw) = stripped.split_once('=')?;
    let key = k_raw.trim();
    if key.is_empty() {
        return None;
    }
    let (value, whole) = read_env_value(v_raw.trim());
    Some((key, value.to_owned(), whole))
}

/// Reads a value without its quotes and trailing comment. False if part of the value may be
/// missing: ` #` can also belong to an unquoted secret, and quotes may not pair up.
/// `web_intake.html` has the same rule; `env_values.json` holds the cases for both.
fn read_env_value(raw: &str) -> (&str, bool) {
    if let Some(quote @ ('"' | '\'')) = raw.chars().next() {
        if let Some((value, rest)) = raw[1..].split_once(quote)
            && (rest.is_empty()
                || rest.starts_with(char::is_whitespace) && rest.trim_start().starts_with('#'))
        {
            return (value, !rest.contains(quote) && value == value.trim());
        }
        let inner = raw[1..].strip_suffix(quote);
        return (inner.unwrap_or(raw), false);
    }
    let comment = raw.match_indices('#').map(|(at, _)| at).find(|&at| {
        let before = raw[..at].chars().next_back();
        before.is_none_or(char::is_whitespace)
    });
    match comment {
        Some(at) => (raw[..at].trim_end(), false),
        None => (raw, true),
    }
}

fn scrub_or_shred_dotenv(
    path: &Path,
    lines: &[&str],
    removed_indices: &HashSet<usize>,
    had_trailing_newline: bool,
) -> Result<DotenvScrubOutcome, std::io::Error> {
    let kept: Vec<&str> = lines
        .iter()
        .enumerate()
        .filter(|(idx, _)| !removed_indices.contains(idx))
        .map(|(_, line)| *line)
        .collect();

    let remaining_vars = kept
        .iter()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        })
        .count();

    if remaining_vars == 0 {
        shred_file(path)?;
        return Ok(DotenvScrubOutcome::Deleted);
    }

    let mut rewritten = kept.join("\n");
    if had_trailing_newline && !rewritten.ends_with('\n') {
        rewritten.push('\n');
    }
    rewrite_and_zero_tail(path, rewritten.as_bytes())?;

    Ok(DotenvScrubOutcome::Scrubbed {
        removed_lines: removed_indices.len(),
        remaining_vars,
    })
}

/// Rewrites `path` with `new_bytes`, overwriting any leftover tail bytes with zeros
/// before truncating so removed secret bytes are scrubbed from the original file.
fn rewrite_and_zero_tail(path: &Path, new_bytes: &[u8]) -> Result<(), std::io::Error> {
    let old_len = std::fs::metadata(path)
        .ok()
        .and_then(|m| usize::try_from(m.len()).ok())
        .unwrap_or(0);

    // Write a sibling safety copy first so a crash cannot lose remaining unrelated vars.
    let backup = path.with_file_name(format!(
        ".{}.latch-tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("env"),
        uuid::Uuid::now_v7()
    ));
    std::fs::write(&backup, new_bytes)?;

    let res = (|| -> Result<(), std::io::Error> {
        let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
        f.seek(SeekFrom::Start(0))?;
        f.write_all(new_bytes)?;
        if old_len > new_bytes.len() {
            let zeros = vec![0u8; old_len - new_bytes.len()];
            f.write_all(&zeros)?;
        }
        f.sync_all()?;
        f.set_len(u64::try_from(new_bytes.len()).unwrap_or(0))?;
        f.sync_all()?;
        Ok(())
    })();

    let _ = std::fs::remove_file(&backup);
    res
}

fn shred_file(path: &Path) -> Result<(), std::io::Error> {
    if let Ok(meta) = std::fs::metadata(path) {
        let len = usize::try_from(meta.len()).unwrap_or(0);
        if len > 0
            && let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path)
        {
            let zeros = vec![0u8; len];
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
    }
    std::fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_env_shred_preserves_unrelated_vars_and_comments() {
        let dir = std::env::temp_dir().join(format!("latch-add-preserve-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let dotenv = dir.join(".env");
        std::fs::write(
            &dotenv,
            "# app config\nDATABASE_URL=postgres://localhost/app\nOPENAI_API_KEY=\"sk-test-123\"\nSESSION_SECRET=local-dev-secret\n",
        )
        .unwrap();

        let paths = StatePaths::from_root(dir.join("state"), None);
        let key = MasterKey::generate().unwrap();
        let res = import_from_dotenv(
            &paths,
            &key,
            &dotenv,
            &ImportDotenvSpec {
                shred: true,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(res.imported, vec!["openai".to_owned()]);
        assert_eq!(
            res.scrub_outcome,
            DotenvScrubOutcome::Scrubbed {
                removed_lines: 1,
                remaining_vars: 2,
            }
        );
        assert!(dotenv.exists());
        let remaining = std::fs::read_to_string(&dotenv).unwrap();
        assert!(remaining.contains("# app config"));
        assert!(remaining.contains("DATABASE_URL=postgres://localhost/app"));
        assert!(remaining.contains("SESSION_SECRET=local-dev-secret"));
        assert!(!remaining.contains("OPENAI_API_KEY"));
        assert!(!remaining.contains("sk-test-123"));

        let store = Store::open(&paths.db_file).unwrap();
        let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
        let acct = store.get_account(owner, "openai").unwrap().unwrap();
        let sealed = store.get_secret(acct.id).unwrap().unwrap();
        let plain = key.unseal(&acct.id, &sealed.ciphertext).unwrap();
        let parsed: ApiKeySecret = serde_json::from_slice(plain.as_slice()).unwrap();
        assert_eq!(parsed.value, "sk-test-123");
        assert_eq!(parsed.header_name, "Authorization");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn from_env_shred_deletes_file_when_only_imported_keys_present() {
        let dir = std::env::temp_dir().join(format!("latch-add-delete-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let dotenv = dir.join(".env");
        std::fs::write(
            &dotenv,
            "# only provider keys\nOPENAI_API_KEY=\"sk-only-1\"\n",
        )
        .unwrap();

        let paths = StatePaths::from_root(dir.join("state"), None);
        let key = MasterKey::generate().unwrap();
        let res = import_from_dotenv(
            &paths,
            &key,
            &dotenv,
            &ImportDotenvSpec {
                shred: true,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(res.imported, vec!["openai".to_owned()]);
        assert_eq!(res.scrub_outcome, DotenvScrubOutcome::Deleted);
        assert!(!dotenv.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn from_env_with_route_filter_imports_only_requested_route() {
        let dir = std::env::temp_dir().join(format!("latch-add-filter-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let dotenv = dir.join(".env");
        std::fs::write(
            &dotenv,
            "OPENAI_API_KEY=sk-openai-only\nANTHROPIC_API_KEY=sk-ant-keep\n",
        )
        .unwrap();

        let paths = StatePaths::from_root(dir.join("state"), None);
        let key = MasterKey::generate().unwrap();
        let res = import_from_dotenv(
            &paths,
            &key,
            &dotenv,
            &ImportDotenvSpec {
                route_filter: Some("openai"),
                shred: true,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(res.imported, vec!["openai".to_owned()]);
        assert_eq!(
            res.scrub_outcome,
            DotenvScrubOutcome::Scrubbed {
                removed_lines: 1,
                remaining_vars: 1,
            }
        );
        let remaining = std::fs::read_to_string(&dotenv).unwrap();
        assert!(remaining.contains("ANTHROPIC_API_KEY=sk-ant-keep"));
        assert!(!remaining.contains("OPENAI_API_KEY"));

        let store = Store::open(&paths.db_file).unwrap();
        let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
        assert!(store.get_account(owner, "openai").unwrap().is_some());
        assert!(store.get_account(owner, "anthropic").unwrap().is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `env_values.json` is also run through the page's reader by `web_intake_test.mjs`.
    #[test]
    fn shred_keeps_a_line_that_was_not_read_in_full() {
        let cases: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("env_values.json")).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let dotenv = dir.path().join(".env");
        let paths = StatePaths::from_root(dir.path().join("state"), None);
        let key = MasterKey::generate().unwrap();
        let mut wrong = Vec::new();
        for case in &cases {
            let (raw, value) = (case["raw"].as_str().unwrap(), case["value"].as_str());
            let line = format!("OPENAI_API_KEY={raw}\n");
            for route_filter in [None, Some("openai")] {
                std::fs::write(&dotenv, format!("{line}OTHER=1\n")).unwrap();
                let spec = ImportDotenvSpec {
                    route_filter,
                    shred: true,
                    ..Default::default()
                };
                let imported = import_from_dotenv(&paths, &key, &dotenv, &spec)
                    .is_ok_and(|res| res.imported == ["openai"]);
                let stored = imported.then(|| stored_openai_key(&paths, &key));
                let kept = std::fs::read_to_string(&dotenv).unwrap().contains(&line);
                if stored.as_deref() != value || kept == case["whole"].as_bool().unwrap() {
                    wrong.push(format!("{raw:?}: stored {stored:?}, line kept: {kept}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn a_repeated_key_is_named_only_if_its_last_value_was_not_read_in_full() {
        let dir = tempfile::tempdir().unwrap();
        let dotenv = dir.path().join(".env");
        let paths = StatePaths::from_root(dir.path().join("state"), None);
        let key = MasterKey::generate().unwrap();
        let (part, whole) = ("OPENAI_API_KEY=pass #word\n", "OPENAI_API_KEY=new-one\n");
        for route_filter in [None, Some("openai")] {
            let spec = ImportDotenvSpec {
                route_filter,
                ..Default::default()
            };
            for (text, stored, named) in [
                (format!("{part}{whole}"), "new-one", 0),
                (format!("{part}{part}"), "pass", 1),
            ] {
                std::fs::write(&dotenv, &text).unwrap();
                let res = import_from_dotenv(&paths, &key, &dotenv, &spec).unwrap();
                assert_eq!(stored_openai_key(&paths, &key), stored);
                assert_eq!(res.partly_read.len(), named, "{text}");
            }
        }
    }

    #[test]
    fn a_byte_order_mark_does_not_hide_the_first_key() {
        let line = parse_dotenv_line("\u{feff}OPENAI_API_KEY=sk-1");
        assert_eq!(line, Some(("OPENAI_API_KEY", "sk-1".to_owned(), true)));
    }

    fn stored_openai_key(paths: &StatePaths, key: &MasterKey) -> String {
        let store = Store::open(&paths.db_file).unwrap();
        let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
        let acct = store.get_account(owner, "openai").unwrap().unwrap();
        let sealed = store.get_secret(acct.id).unwrap().unwrap();
        let plain = key.unseal(&acct.id, &sealed.ciphertext).unwrap();
        let parsed: ApiKeySecret = serde_json::from_slice(plain.as_slice()).unwrap();
        parsed.value
    }
}
