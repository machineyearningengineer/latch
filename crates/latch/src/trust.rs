//! Narrow-only repository manifest (`latch.toml`) and TOFU `latch trust` verification.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use latch_kernel::{CanonicalPath, CurrencyCode, HttpMethod, RouteKey, brand, parse_money_micros};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use self::virtual_tools::VirtualTool;
use crate::store::{Store, StoreError};

pub mod virtual_tools;

/// Errors raised when parsing or verifying a repository `latch.toml`.
#[derive(Debug, Error)]
pub enum TrustError {
    #[error("no {manifest} found in {0}", manifest = brand::REPO_MANIFEST)]
    NoManifest(String),
    #[error("repository '{0}' is not trusted — run: {app} trust", app = brand::APP_NAME)]
    UntrustedRepo(String),
    #[error(
        "{manifest} in '{0}' changed since last approval — re-run: {app} trust",
        manifest = brand::REPO_MANIFEST,
        app = brand::APP_NAME
    )]
    ManifestChanged(String),
    #[error(
        "trusted {manifest} was deleted in '{0}' — restore it or run: {app} trust --revoke",
        manifest = brand::REPO_MANIFEST,
        app = brand::APP_NAME
    )]
    ManifestDeleted(String),
    #[error(
        "both .config/{manifest} and {manifest} exist in '{0}' — remove one so repo policy is unambiguous",
        manifest = brand::REPO_MANIFEST
    )]
    AmbiguousManifest(String),
    #[error("rejected unsafe or unknown field in {manifest}: {0}", manifest = brand::REPO_MANIFEST)]
    UnsafeManifest(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
}

/// Strictly narrow-only scope/repository manifest (`.config/latch.toml`, `latch.toml`,
/// or `[scopes."..."]` / `[profiles.<name>]` in `~/.latch/config.toml`).
///
/// `#[serde(deny_unknown_fields)]` guarantees a cloned repo can NEVER declare
/// `command`, `url`, `base_url`, `destination_origin`, `issuer`, `token_origin`,
/// or raw `env` secret values.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoManifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_micros: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_env: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gate_paths: Vec<String>,
    /// Of the tools listed under their own names, only the read-only ones. Profiles only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_only_tools: bool,
    /// Profiles only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub virtual_tools: Vec<VirtualTool>,
}

/// Alias emphasizing reuse for `[scopes]` and `[profiles]` in `~/.latch/config.toml`.
pub type ScopeConfig = RepoManifest;

/// Monotonically narrowed composition of user `[scopes]`, `--profile`, and repo manifest layers.
#[derive(Debug, Clone, Default)]
pub struct ComposedScope {
    /// `None` means no layer restricted routes; `Some(set)` is the exact intersection (possibly empty).
    pub routes: Option<Vec<String>>,
    pub hub: Option<String>,
    pub budget_micros: Option<u64>,
    pub currency: Option<CurrencyCode>,
    pub require_env: BTreeSet<String>,
    pub blocked_tools: BTreeSet<String>,
    pub gate_paths: Vec<String>,
}

/// Composes narrow-only scope layers monotonically (intersection for routes, `min()` for budget,
/// union for `blocked_tools` / `gate_paths` / `require_env`, fail-closed on conflicting `hub` or `currency`).
pub fn compose_narrowing_scopes(
    layers: &[&RepoManifest],
    cli_hub_override: Option<&str>,
) -> Result<ComposedScope, String> {
    let mut out = ComposedScope::default();
    let mut routes_set: Option<BTreeSet<String>> = None;

    for layer in layers {
        if !layer.routes.is_empty() {
            let cur: BTreeSet<String> = layer.routes.iter().cloned().collect();
            routes_set = Some(match routes_set {
                None => cur,
                Some(prev) => prev.intersection(&cur).cloned().collect(),
            });
        }
        if let Some(cap) = layer.effective_budget_micros() {
            out.budget_micros = Some(match out.budget_micros {
                None => cap,
                Some(prev) => prev.min(cap),
            });
        }
        if let Some(cur_code) = layer.effective_currency() {
            if let Some(prev_code) = &out.currency {
                if prev_code != &cur_code {
                    return Err(format!(
                        "conflicting currencies across scopes: '{}' vs '{}'",
                        prev_code.as_str(),
                        cur_code.as_str()
                    ));
                }
            } else {
                out.currency = Some(cur_code);
            }
        }
        if let Some(hub) = layer.hub.as_deref() {
            if cli_hub_override.is_none()
                && let Some(prev_hub) = out.hub.as_deref()
                && prev_hub != hub
            {
                return Err(format!(
                    "conflicting hub targets across scopes: '{prev_hub}' vs '{hub}' (pass --hub to disambiguate)"
                ));
            }
            if out.hub.is_none() {
                out.hub = Some(hub.to_owned());
            }
        }
        for env_name in &layer.require_env {
            out.require_env.insert(env_name.clone());
        }
        for tool in &layer.blocked_tools {
            out.blocked_tools.insert(tool.clone());
        }
        for gp in &layer.gate_paths {
            if !out.gate_paths.contains(gp) {
                out.gate_paths.push(gp.clone());
            }
        }
    }

    out.routes = routes_set.map(|s| s.into_iter().collect());
    if let Some(cli_hub) = cli_hub_override {
        out.hub = Some(cli_hub.to_owned());
    }
    Ok(out)
}

/// Checks whether a user-configured `[scopes."<pattern>"]` path or glob matches `cwd`.
///
/// Supports leading `~/`, exact directory, directory prefix, trailing `/*`, and trailing `/**`.
#[must_use]
pub fn scope_pattern_matches(pattern: &str, cwd: &Path) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return false;
    }
    let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
        let Some(home) = std::env::var_os("HOME") else {
            return false;
        };
        PathBuf::from(home).join(rest)
    } else if trimmed == "~" {
        let Some(home) = std::env::var_os("HOME") else {
            return false;
        };
        PathBuf::from(home)
    } else {
        PathBuf::from(trimmed)
    };
    let expanded_str = expanded.to_string_lossy();
    let canonical_cwd = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());

    if let Some(prefix) = expanded_str.strip_suffix("/**") {
        let base = canonical_or_raw(Path::new(prefix));
        return canonical_cwd == base || canonical_cwd.starts_with(&base);
    }
    if let Some(prefix) = expanded_str.strip_suffix("/*") {
        let base = canonical_or_raw(Path::new(prefix));
        if canonical_cwd == base {
            return true;
        }
        if let Ok(rel) = canonical_cwd.strip_prefix(&base) {
            return rel.components().count() == 1;
        }
        return false;
    }

    let base = canonical_or_raw(&expanded);
    canonical_cwd == base || canonical_cwd.starts_with(&base)
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Verified and trusted repository manifest ready for lease narrowing.
#[derive(Debug, Clone)]
pub struct TrustedRepoManifest {
    pub canonical_repo_path: String,
    pub manifest_hash: [u8; 32],
    pub manifest: RepoManifest,
}

impl RepoManifest {
    /// Parses and validates a narrow-only repo `latch.toml`.
    pub fn parse_strict(raw: &str) -> Result<Self, TrustError> {
        let parsed: Self =
            toml::from_str(raw).map_err(|e| TrustError::UnsafeManifest(e.to_string()))?;
        parsed.validate()?;
        parsed.refuse_tool_surface()?;
        Ok(parsed)
    }

    /// Whether it limits which MCP tools are listed, which only `mcp serve` does.
    #[must_use]
    pub fn has_tool_surface(&self) -> bool {
        self.read_only_tools || !self.virtual_tools.is_empty()
    }

    /// Only a `[profiles.<name>]` may choose the tools it exposes.
    pub fn refuse_tool_surface(&self) -> Result<(), TrustError> {
        if self.has_tool_surface() {
            return Err(TrustError::UnsafeManifest(
                "read_only_tools and virtual_tools belong in a [profiles.<name>]".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validates all field invariants (reused for repo manifests, `[scopes]`, and `[profiles]`).
    pub fn validate(&self) -> Result<(), TrustError> {
        for route in &self.routes {
            RouteKey::parse(route)
                .map_err(|e| TrustError::UnsafeManifest(format!("invalid route '{route}': {e}")))?;
        }
        for env_name in &self.require_env {
            if env_name.is_empty()
                || env_name.contains('=')
                || env_name.contains(char::is_whitespace)
            {
                return Err(TrustError::UnsafeManifest(format!(
                    "require_env must contain variable names only (not values): '{env_name}'"
                )));
            }
        }
        for rule in &self.gate_paths {
            let (m_raw, p_raw) = rule.split_once(' ').ok_or_else(|| {
                TrustError::UnsafeManifest(format!(
                    "gate_paths entry must be '<METHOD> <path>': '{rule}'"
                ))
            })?;
            HttpMethod::parse(m_raw)
                .map_err(|e| TrustError::UnsafeManifest(format!("invalid gate method: {e}")))?;
            CanonicalPath::parse(p_raw.trim())
                .map_err(|e| TrustError::UnsafeManifest(format!("invalid gate path: {e}")))?;
        }
        if let Some(raw_budget) = self.budget.as_deref() {
            parse_money_micros(raw_budget)
                .map_err(|e| TrustError::UnsafeManifest(format!("invalid budget: {e}")))?;
        }
        if let Some(raw_cur) = self.currency.as_deref() {
            CurrencyCode::parse(raw_cur)
                .map_err(|e| TrustError::UnsafeManifest(format!("invalid currency: {e}")))?;
        }
        if let Some(req) = self.min_version.as_deref() {
            crate::compat::check_min_version(brand::REPO_MANIFEST, req)
                .map_err(TrustError::UnsafeManifest)?;
        }
        if let Some(usd) = self.budget_usd
            && (!usd.is_finite() || usd < 0.0)
        {
            return Err(TrustError::UnsafeManifest(
                "budget_usd must be a non-negative finite number".to_owned(),
            ));
        }
        virtual_tools::validate(&self.virtual_tools, &self.routes)
            .map_err(TrustError::UnsafeManifest)
    }

    /// Returns the effective repo budget cap in exact integer micro-units (`1.00 = 1_000_000`).
    #[must_use]
    pub fn effective_budget_micros(&self) -> Option<u64> {
        let from_str = self
            .budget
            .as_deref()
            .and_then(|s| parse_money_micros(s).ok())
            .map(|m| m.micros);
        let from_usd = self
            .budget_usd
            .and_then(|u| parse_money_micros(&format!("{u:.6}")).ok())
            .map(|m| m.micros);
        [self.budget_micros, from_str, from_usd]
            .into_iter()
            .flatten()
            .min()
    }

    /// Returns the explicit ISO 4217 currency tag if declared in `latch.toml`.
    #[must_use]
    pub fn effective_currency(&self) -> Option<CurrencyCode> {
        if let Some(raw_cur) = self.currency.as_deref()
            && let Ok(code) = CurrencyCode::parse(raw_cur)
        {
            return Some(code);
        }
        if let Some(raw_budget) = self.budget.as_deref()
            && let Ok(parsed) = parse_money_micros(raw_budget)
            && let Some(code) = parsed.currency
        {
            return Some(code);
        }
        if self.budget_usd.is_some() {
            return Some(CurrencyCode::usd());
        }
        None
    }
}

/// Computes `BLAKE3("latch-repo-trust-v1\0" || canonical_repo_path || "\0" || raw_toml)`.
#[must_use]
pub fn compute_manifest_digest(canonical_repo_path: &str, raw_toml: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"latch-repo-trust-v1\0");
    h.update(canonical_repo_path.as_bytes());
    h.update(&[0u8]);
    h.update(raw_toml.as_bytes());
    *h.finalize().as_bytes()
}

/// Resolves `.config/latch.toml` (preferred) or `latch.toml` (fallback) inside `dir`.
///
/// Fails closed with [`TrustError::AmbiguousManifest`] if both files exist in `dir`.
pub fn resolve_dir_manifest(dir: &Path) -> Result<Option<PathBuf>, TrustError> {
    let dot_config = dir.join(".config").join(brand::REPO_MANIFEST);
    let root = dir.join(brand::REPO_MANIFEST);
    match (dot_config.is_file(), root.is_file()) {
        (true, true) => Err(TrustError::AmbiguousManifest(dir.display().to_string())),
        (true, false) => Ok(Some(dot_config)),
        (false, true) => Ok(Some(root)),
        (false, false) => Ok(None),
    }
}

/// Searches `start_dir` and its ancestors up to `.git` for `.config/latch.toml` or `latch.toml`.
pub fn find_repo_manifest(start_dir: &Path) -> Result<Option<(PathBuf, PathBuf)>, TrustError> {
    let mut cur = Some(start_dir);
    while let Some(dir) = cur {
        if let Some(found) = resolve_dir_manifest(dir)? {
            return Ok(Some((dir.to_path_buf(), found)));
        }
        if dir.join(".git").exists() {
            return Ok(None);
        }
        cur = dir.parent();
    }
    Ok(None)
}

/// Records TOFU trust for `repo_dir/.config/latch.toml` or `repo_dir/latch.toml`.
pub fn trust_repo(
    store: &Store,
    repo_dir: &Path,
    now_ms: i64,
) -> Result<TrustedRepoManifest, TrustError> {
    let Some((found_dir, manifest_path)) = find_repo_manifest(repo_dir)? else {
        return Err(TrustError::NoManifest(repo_dir.display().to_string()));
    };
    let canonical = std::fs::canonicalize(&found_dir)?;
    let canonical_str = canonical.to_string_lossy().into_owned();
    let raw = std::fs::read_to_string(&manifest_path)?;
    let manifest = RepoManifest::parse_strict(&raw)?;
    let digest = compute_manifest_digest(&canonical_str, &raw);

    store.upsert_repo_trust(&canonical_str, digest, now_ms)?;
    Ok(TrustedRepoManifest {
        canonical_repo_path: canonical_str,
        manifest_hash: digest,
        manifest,
    })
}

/// Parses and previews `repo_dir`'s manifest without writing to `repo_trust`.
pub fn preview_repo_manifest(repo_dir: &Path) -> Result<(String, RepoManifest), TrustError> {
    let Some((found_dir, manifest_path)) = find_repo_manifest(repo_dir)? else {
        return Err(TrustError::NoManifest(repo_dir.display().to_string()));
    };
    let canonical = std::fs::canonicalize(&found_dir)?;
    let canonical_str = canonical.to_string_lossy().into_owned();
    let raw = std::fs::read_to_string(&manifest_path)?;
    let manifest = RepoManifest::parse_strict(&raw)?;
    Ok((canonical_str, manifest))
}

/// Removes the TOFU `repo_trust` record that covers `repo_dir`: its own, or that of the folder
/// it is in, up to `.git`. A manifest nearer than the record stops the search.
pub fn revoke_repo_trust(store: &Store, repo_dir: &Path) -> Result<(String, bool), TrustError> {
    let canonical = std::fs::canonicalize(repo_dir)?;
    for dir in canonical.ancestors() {
        let path = dir.to_string_lossy().into_owned();
        if store.delete_repo_trust(&path)? {
            return Ok((path, true));
        }
        if !matches!(resolve_dir_manifest(dir), Ok(None)) || dir.join(".git").exists() {
            break;
        }
    }
    Ok((canonical.to_string_lossy().into_owned(), false))
}

/// Verifies `start_dir`'s repo manifest (if present) against `repo_trust`.
///
/// Fails closed if the repo is untrusted, modified, ambiguous (both `.config/latch.toml`
/// and `latch.toml` exist), deleted after being trusted, or contains forbidden fields.
pub fn verify_repo_if_present(
    store: &Store,
    start_dir: &Path,
) -> Result<Option<TrustedRepoManifest>, TrustError> {
    let Some((repo_dir, manifest_path)) = find_repo_manifest(start_dir)? else {
        // Fail closed if `start_dir` (or an ancestor up to `.git`) was previously trusted
        // and its `latch.toml` was deleted to bypass repo restrictions.
        let mut cur = Some(start_dir);
        while let Some(dir) = cur {
            if let Ok(canonical) = std::fs::canonicalize(dir) {
                let canonical_str = canonical.to_string_lossy().into_owned();
                if store.get_repo_trust(&canonical_str)?.is_some() {
                    return Err(TrustError::ManifestDeleted(canonical_str));
                }
            }
            if dir.join(".git").exists() {
                break;
            }
            cur = dir.parent();
        }
        return Ok(None);
    };
    let canonical = std::fs::canonicalize(&repo_dir)?;
    let canonical_str = canonical.to_string_lossy().into_owned();
    let raw = std::fs::read_to_string(&manifest_path)?;
    let manifest = RepoManifest::parse_strict(&raw)?;
    let digest = compute_manifest_digest(&canonical_str, &raw);

    let Some(stored) = store.get_repo_trust(&canonical_str)? else {
        return Err(TrustError::UntrustedRepo(canonical_str));
    };
    if stored.manifest_hash != digest {
        return Err(TrustError::ManifestChanged(canonical_str));
    }

    Ok(Some(TrustedRepoManifest {
        canonical_repo_path: canonical_str,
        manifest_hash: digest,
        manifest,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malicious_repo_manifest_cannot_declare_stdio_command_or_origin() {
        let bad_stdio = r#"
routes = ["openai"]
command = "/bin/sh"
"#;
        assert!(matches!(
            RepoManifest::parse_strict(bad_stdio),
            Err(TrustError::UnsafeManifest(_))
        ));

        let bad_origin = r#"
routes = ["openai"]
base_url = "https://evil.example"
"#;
        assert!(matches!(
            RepoManifest::parse_strict(bad_origin),
            Err(TrustError::UnsafeManifest(_))
        ));

        let bad_env_val = r#"
routes = ["openai"]
require_env = ["API_KEY=leaked-value"]
"#;
        assert!(matches!(
            RepoManifest::parse_strict(bad_env_val),
            Err(TrustError::UnsafeManifest(_))
        ));
    }

    #[test]
    fn tofu_trust_verifies_and_detects_tampering() {
        let dir = std::env::temp_dir().join(format!("latch-trust-test-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = dir.join(brand::REPO_MANIFEST);
        std::fs::write(&manifest, "routes = [\"openai\"]\nbudget_usd = 2.5\n").unwrap();

        let store = Store::open_in_memory().unwrap();
        assert!(matches!(
            verify_repo_if_present(&store, &dir),
            Err(TrustError::UntrustedRepo(_))
        ));

        let trusted = trust_repo(&store, &dir, 1_000).unwrap();
        assert_eq!(trusted.manifest.effective_budget_micros(), Some(2_500_000));
        assert!(verify_repo_if_present(&store, &dir).unwrap().is_some());

        // Modifying latch.toml invalidates trust until re-approved.
        std::fs::write(&manifest, "routes = [\"openai\"]\nbudget_usd = 999.0\n").unwrap();
        assert!(matches!(
            verify_repo_if_present(&store, &dir),
            Err(TrustError::ManifestChanged(_))
        ));

        // Deleting a previously trusted latch.toml fails closed until explicitly revoked.
        std::fs::remove_file(&manifest).unwrap();
        assert!(matches!(
            verify_repo_if_present(&store, &dir),
            Err(TrustError::ManifestDeleted(_))
        ));

        // Operator revoking trust clears the record cleanly.
        let (_path, removed) = revoke_repo_trust(&store, &dir).unwrap();
        assert!(removed);
        assert!(verify_repo_if_present(&store, &dir).unwrap().is_none());

        // Repo manifest must remain strictly narrow-only (allow_unpriced rejected).
        assert!(matches!(
            RepoManifest::parse_strict("routes = [\"openai\"]\nallow_unpriced = true\n"),
            Err(TrustError::UnsafeManifest(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revoke_from_a_subfolder_revokes_the_repo_it_is_in() {
        let base = std::env::temp_dir().join(format!("latch-revoke-{}", uuid::Uuid::now_v7()));
        let (repo, nested) = (base.join("repo"), base.join("repo/a/nested"));
        std::fs::create_dir_all(nested.join("src")).unwrap();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let (outer, inner) = (
            repo.join(brand::REPO_MANIFEST),
            nested.join(brand::REPO_MANIFEST),
        );
        std::fs::write(&outer, "routes = [\"openai\"]\n").unwrap();
        let store = Store::open_in_memory().unwrap();
        let revoke = |dir: &Path| {
            let (path, removed) = revoke_repo_trust(&store, dir).unwrap();
            removed.then(|| PathBuf::from(path))
        };
        let at = |dir: &Path| Some(std::fs::canonicalize(dir).unwrap());

        trust_repo(&store, &repo, 1_000).unwrap();
        assert_eq!(revoke(&nested.join("src")), at(&repo));
        assert_eq!(revoke(&nested.join("src")), None);

        // As it is for the check itself, a deleted manifest makes no difference.
        trust_repo(&store, &repo, 1_000).unwrap();
        std::fs::remove_file(&outer).unwrap();
        assert_eq!(revoke(&nested.join("src")), at(&repo));

        // The nearest manifest is the one meant, trusted or not.
        std::fs::write(&outer, "routes = [\"openai\"]\n").unwrap();
        std::fs::write(&inner, "routes = [\"openai\"]\n").unwrap();
        trust_repo(&store, &repo, 1_000).unwrap();
        assert_eq!(revoke(&nested.join("src")), None);
        trust_repo(&store, &nested, 1_000).unwrap();
        std::fs::remove_file(&inner).unwrap();
        assert_eq!(revoke(&nested), at(&nested));
        assert_eq!(revoke(&nested), at(&repo));

        // Nothing above the repo's own folder is touched.
        std::fs::write(base.join(brand::REPO_MANIFEST), "routes = [\"openai\"]\n").unwrap();
        trust_repo(&store, &base, 1_000).unwrap();
        std::fs::remove_file(&outer).unwrap();
        assert_eq!(revoke(&nested), None);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dot_config_manifest_preferred_and_ambiguous_fails_closed() {
        let dir = std::env::temp_dir().join(format!("latch-dotcfg-{}", uuid::Uuid::now_v7()));
        let dot_cfg = dir.join(".config");
        std::fs::create_dir_all(&dot_cfg).unwrap();
        let dot_manifest = dot_cfg.join(brand::REPO_MANIFEST);
        std::fs::write(&dot_manifest, "routes = [\"openai\"]\nbudget = \"1.50\"\n").unwrap();

        let store = Store::open_in_memory().unwrap();
        assert!(matches!(
            verify_repo_if_present(&store, &dir),
            Err(TrustError::UntrustedRepo(_))
        ));
        let trusted = trust_repo(&store, &dir, 2_000).unwrap();
        assert_eq!(trusted.manifest.effective_budget_micros(), Some(1_500_000));
        assert!(verify_repo_if_present(&store, &dir).unwrap().is_some());

        // Adding root latch.toml alongside .config/latch.toml must fail closed as ambiguous.
        std::fs::write(dir.join(brand::REPO_MANIFEST), "routes = [\"anthropic\"]\n").unwrap();
        assert!(matches!(
            verify_repo_if_present(&store, &dir),
            Err(TrustError::AmbiguousManifest(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scope_globs_and_monotonic_narrowing_compose_safely() {
        let base = std::env::temp_dir().join(format!("latch-scope-{}", uuid::Uuid::now_v7()));
        let child = base.join("app");
        let grand = child.join("sub");
        std::fs::create_dir_all(&grand).unwrap();

        assert!(scope_pattern_matches(
            &format!("{}/**", base.display()),
            &grand
        ));
        assert!(scope_pattern_matches(
            &format!("{}/*", base.display()),
            &child
        ));
        assert!(!scope_pattern_matches(
            &format!("{}/*", base.display()),
            &grand
        ));

        let user_scope = RepoManifest::parse_strict(
            "routes = [\"openai\", \"github\"]\nbudget = \"5.00\"\nblocked_tools = [\"github__delete_repo\"]\n",
        )
        .unwrap();
        let repo_scope = RepoManifest::parse_strict(
            "routes = [\"openai\", \"anthropic\"]\nbudget = \"2.00\"\nblocked_tools = [\"openai__batch\"]\n",
        )
        .unwrap();
        let composed = compose_narrowing_scopes(&[&user_scope, &repo_scope], None).unwrap();
        assert_eq!(composed.routes, Some(vec!["openai".to_owned()]));
        assert_eq!(composed.budget_micros, Some(2_000_000));
        assert!(composed.blocked_tools.contains("github__delete_repo"));
        assert!(composed.blocked_tools.contains("openai__batch"));

        let _ = std::fs::remove_dir_all(&base);
    }
}
