//! Global user configuration (`~/.latch/config.toml`) and runtime state paths.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use latch_kernel::{
    CanonicalPath, MethodMatcher, Policy, PolicyLayer, PolicyRule, RouteKey, RouteMatcher,
    RouteScope, RuleMatcher, ToolId, ToolMatcher, ToolName, Verdict, brand,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::action_card::ActionTemplate;
use crate::argument_config::{ArgumentRuleConfig, compile_rules, rules_or_refusal};
use crate::custody::OAuthStaticConfig;
use crate::oidc::OidcError;
use crate::oidc::store::Staged;
use crate::trust::{ScopeConfig, scope_pattern_matches};

mod edit;

/// Configuration errors.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot determine home directory")]
    NoHomeDir,
    #[cfg(debug_assertions)]
    #[error("a debug build leaves the latch folder of whoever built it alone. Set {0} to another")]
    BuildersHome(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML parse error: {0}")]
    TomlRead(#[from] toml::de::Error),
    #[error("TOML encode error: {0}")]
    TomlWrite(#[from] toml::ser::Error),
    #[error("invalid route key '{0}': {1}")]
    InvalidRouteKey(String, String),
    #[error("invalid route kind '{1}' on route '{0}' (expected stdio|http|api-key|oauth2|mcp)")]
    InvalidRouteKind(String, String),
    #[error("invalid scope/profile '{0}': {1}")]
    InvalidScope(String, String),
    #[error("{0}")]
    UnsupportedVersion(String),
    #[error("invalid argument_rules on route '{0}': {1}")]
    InvalidArgumentRule(String, String),
    #[error("route '{0}': lease_channel needs kind = \"stdio\" and lifecycle = \"keep-alive\"")]
    InvalidLeaseChannel(String),
    #[error("invalid oidc_exchange: {0}")]
    InvalidOidc(String),
}

/// Canonical filesystem locations under `~/.latch/` (or `$LATCH_HOME` for isolated tests).
#[derive(Debug, Clone)]
pub struct StatePaths {
    pub root: PathBuf,
    pub config_file: PathBuf,
    pub db_file: PathBuf,
    pub ctl_sock: PathBuf,
    pub data_sock: PathBuf,
    pub lease_sock: PathBuf,
    pub provider_sock: PathBuf,
    pub lock_dir: PathBuf,
    pub master_key_override: Option<PathBuf>,
}

impl StatePaths {
    /// Resolves state paths from `LATCH_HOME` (if set) or `$HOME/.latch`.
    pub fn resolve() -> Result<Self, ConfigError> {
        let env_override_key = format!("{}_HOME", brand::APP_NAME.to_ascii_uppercase());
        let root = if let Some(custom) = std::env::var_os(&env_override_key) {
            PathBuf::from(custom)
        } else {
            let home = std::env::var_os("HOME").ok_or(ConfigError::NoHomeDir)?;
            PathBuf::from(home).join(brand::CONFIG_DIR)
        };
        // Tests run debug builds. One that forgets its own home must fail, not use this one.
        #[cfg(debug_assertions)]
        if option_env!("HOME").is_some_and(|h| root == Path::new(h).join(brand::CONFIG_DIR)) {
            return Err(ConfigError::BuildersHome(env_override_key));
        }
        let key_env = format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase());
        let master_key_override = std::env::var_os(&key_env).map(PathBuf::from);
        Ok(Self::from_root(root, master_key_override))
    }

    /// Builds paths rooted at `root`.
    #[must_use]
    pub fn from_root(root: PathBuf, master_key_override: Option<PathBuf>) -> Self {
        Self {
            config_file: root.join(brand::CONFIG_FILE),
            db_file: root.join("state.db"),
            ctl_sock: root.join(brand::CTL_SOCKET),
            data_sock: root.join(brand::DATA_SOCKET),
            lease_sock: root.join(brand::LEASE_SOCKET),
            provider_sock: root.join(brand::PROVIDER_SOCKET),
            lock_dir: root.join("locks"),
            root,
            master_key_override,
        }
    }

    /// Cache of `on-demand` stdio tool lists (one `<route>.json` each).
    #[must_use]
    pub fn stdio_tool_cache_dir(&self) -> PathBuf {
        self.root.join("cache").join("stdio-tools")
    }

    /// Ensures the state directory exists with `0700` permissions on Unix.
    pub fn ensure_dirs(&self) -> Result<(), ConfigError> {
        std::fs::create_dir_all(&self.root)?;
        std::fs::create_dir_all(&self.lock_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.root, std::fs::Permissions::from_mode(0o700));
            let _ =
                std::fs::set_permissions(&self.lock_dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }
}

/// Top-level per-user config stored in `~/.latch/config.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub routes: BTreeMap<String, RouteConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scopes: BTreeMap<String, ScopeConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profiles: BTreeMap<String, ScopeConfig>,
    /// Cloud credentials by OIDC exchange, keyed by route (`[oidc_exchange.<route>]`),
    /// in the Hub's `oidc_exchange` form. The route must be an `http` route.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub oidc_exchange: BTreeMap<String, crate::oidc::OidcUpstreamConfig>,
}

/// Global personal route defaults (`[defaults]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DefaultsConfig {
    #[serde(default)]
    pub routes: Vec<String>,
}

/// Typed route transport/credential discriminant (prevents stringly-typed typos).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteKind {
    Stdio,
    Http,
    ApiKey,
    Oauth2,
    Mcp,
}

impl RouteKind {
    /// Parses a wire/config route kind string, returning `None` on unknown values.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "stdio" => Some(Self::Stdio),
            "http" => Some(Self::Http),
            "api-key" => Some(Self::ApiKey),
            "oauth2" => Some(Self::Oauth2),
            "mcp" => Some(Self::Mcp),
            _ => None,
        }
    }

    /// Returns the canonical wire/config string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Http => "http",
            Self::ApiKey => "api-key",
            Self::Oauth2 => "oauth2",
            Self::Mcp => "mcp",
        }
    }
}

/// Transport & lifecycle configuration for a single MCP/API route.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    /// `"stdio"` | `"http"` | `"oauth2"`
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// `"keep-alive"` | `"idle"` (pooled for five idle minutes) | `"on-demand"`
    #[serde(default = "default_lifecycle")]
    pub lifecycle: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gate_tools: Vec<String>,
    /// Exact operation names exempt from the named tool's explicit gate only.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ungated_operations: BTreeMap<String, BTreeSet<String>>,
    /// Gated dispatcher tools whose bare `{}` call only lists their operations, so it skips the gate.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ungated_listing: BTreeSet<String>,
    /// Caps on those ungated calls per tool; past a cap, calls wait at the gate again.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ungated_limits: BTreeMap<String, CallCap>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_destructive: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_env: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<OAuthStaticConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub actions: BTreeMap<String, ActionTemplate>,
    /// How long a call may hear nothing from the upstream before its outcome is unknown.
    /// Any message resets it, a progress notification included. Default: 130 seconds, longer
    /// than one 120-second Relay handoff.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silence_secs: Option<u64>,
    /// The command is Browser Relay's adapter, run behind latch: it is started with
    /// `--lease-fd 3` and asks latch for its browser leases on that descriptor.
    #[serde(default, skip_serializing_if = "is_false")]
    pub lease_channel: bool,
    /// What a tool's arguments, or an HTTP request's query parameters, may be
    /// (`[[routes.<route>.argument_rules]]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argument_rules: Vec<ArgumentRuleConfig>,
}

/// Most ungated calls one tool may make in a rolling minute and day.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallCap {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_minute: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_day: Option<u32>,
}

fn default_lifecycle() -> String {
    "on-demand".to_owned()
}

const fn is_false(v: &bool) -> bool {
    !*v
}

impl RouteConfig {
    /// Parses the route's typed [`RouteKind`].
    #[must_use]
    pub fn parsed_kind(&self) -> Option<RouteKind> {
        RouteKind::parse(&self.kind)
    }

    /// Returns `true` if this route is configured to reuse a pooled process.
    #[must_use]
    pub fn is_keep_alive(&self) -> bool {
        matches!(self.lifecycle.as_str(), "keep-alive" | "idle")
    }

    /// The agent session whose own server lists this route's tools. `None` is the shared one: only
    /// Browser Relay's adapter needs its session's lease before it can start.
    #[must_use]
    pub fn listed_for(&self, session: Option<[u8; 16]>) -> Option<[u8; 16]> {
        session.filter(|_| self.lease_channel)
    }

    /// How long a call may hear nothing from the upstream: [`Self::silence_secs`], or 130 s.
    #[must_use]
    pub fn silence(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.silence_secs.unwrap_or(130).max(1))
    }

    /// Returns `true` if the configured URL explicitly targets local loopback (`127.0.0.1` / `localhost`).
    #[must_use]
    pub fn allows_loopback(&self) -> bool {
        let Some(raw) = self.url.as_deref() else {
            return false;
        };
        let Ok(parsed) = Url::parse(raw) else {
            return false;
        };
        matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "::1"))
    }

    /// Extracts canonical origin (`scheme://host[:port]`) for `accounts.destination_origin`.
    #[must_use]
    pub fn destination_origin(&self) -> String {
        if let Some(raw) = self.url.as_deref()
            && let Ok(parsed) = Url::parse(raw)
        {
            return parsed.origin().ascii_serialization();
        }
        if let Some(cmd) = self.command.as_deref() {
            return format!("stdio://{cmd}");
        }
        "stdio://unknown".to_owned()
    }

    /// Compiles this route's policy (`Hide` for `blocked_tools`, `Gate` for `gate_tools` and
    /// `destructiveHint: true` unless `allow_destructive = true`, fail-closed `needs` for
    /// `require_env`, and `Allow` for all other tools on `route_key`).
    #[must_use]
    pub fn to_kernel_policy(&self, route_key: &RouteKey) -> Policy {
        self.compile_policy(route_key, None)
    }

    /// Bind this policy to one dispatch, ignoring caps. Never cache it for subsequent requests.
    #[cfg(test)]
    pub(crate) fn policy_for_call(
        &self,
        route_key: &RouteKey,
        tool: &str,
        arguments: &serde_json::Value,
    ) -> Policy {
        self.compile_policy(route_key, self.ungated(tool, arguments).then_some(tool))
    }

    /// Whether this exact call is one of the tool's ungated operations, or its opted-in `{}` listing.
    pub(crate) fn ungated(&self, tool: &str, arguments: &serde_json::Value) -> bool {
        if self.ungated_listing.contains(tool)
            && arguments.as_object().is_some_and(serde_json::Map::is_empty)
        {
            return true;
        }
        self.ungated_operations.get(tool).is_some_and(|allowed| {
            let Some(args) = arguments.as_object() else {
                return false;
            };
            args.keys()
                .all(|key| matches!(key.as_str(), "operation" | "input"))
                && args.get("input").is_none_or(serde_json::Value::is_object)
                && args
                    .get("operation")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|op| !op.trim().is_empty() && allowed.contains(op))
        })
    }

    pub(crate) fn compile_policy(&self, route_key: &RouteKey, exempt: Option<&str>) -> Policy {
        let mut blocked_tools = BTreeSet::new();
        for raw_tool in &self.blocked_tools {
            if let Ok(tool_name) = ToolName::parse(raw_tool) {
                blocked_tools.insert(ToolId::new(route_key.clone(), tool_name));
            }
        }
        let mut rules = vec![PolicyRule {
            matcher: RuleMatcher::McpTool {
                route: RouteMatcher::Exact(route_key.clone()),
                tool: ToolMatcher::Any,
                require_read_only: false,
                reject_destructive: false,
                require_destructive: false,
            },
            verdict: Verdict::Allow,
        }];
        if !self.allow_destructive {
            rules.push(PolicyRule {
                matcher: RuleMatcher::McpTool {
                    route: RouteMatcher::Exact(route_key.clone()),
                    tool: ToolMatcher::Any,
                    require_read_only: false,
                    reject_destructive: false,
                    require_destructive: true,
                },
                verdict: Verdict::Gate,
            });
        }
        for raw_tool in &self.gate_tools {
            if Some(raw_tool.as_str()) == exempt {
                continue;
            }
            if let Ok(tool_name) = ToolName::parse(raw_tool) {
                rules.push(PolicyRule {
                    matcher: RuleMatcher::McpTool {
                        route: RouteMatcher::Exact(route_key.clone()),
                        tool: ToolMatcher::Exact(tool_name),
                        require_read_only: false,
                        reject_destructive: false,
                        require_destructive: false,
                    },
                    verdict: Verdict::Gate,
                });
            }
        }
        let needs: BTreeSet<String> = self.require_env.iter().cloned().collect();
        Policy::from_layer(PolicyLayer {
            rules,
            blocked_tools,
            needs,
            max_budget_micros: None,
            allow_unpriced: true,
            argument_rules: rules_or_refusal(route_key, &self.argument_rules),
        })
    }
}

impl UserConfig {
    /// The argument rules of the configured routes in `routes`, as a policy to
    /// intersect with the one that lets their calls through. `None` without any.
    #[must_use]
    pub fn argument_rule_policy(&self, routes: &RouteScope) -> Option<Policy> {
        let argument_rules: BTreeSet<_> = self
            .routes
            .iter()
            .filter_map(|(key, cfg)| Some((RouteKey::parse(key).ok()?, cfg)))
            .filter(|(key, _)| routes.contains(key))
            .flat_map(|(key, cfg)| rules_or_refusal(&key, &cfg.argument_rules))
            .collect();
        if argument_rules.is_empty() {
            return None;
        }
        Some(Policy::from_layer(PolicyLayer {
            rules: vec![PolicyRule {
                matcher: RuleMatcher::Http {
                    route: RouteMatcher::Any,
                    methods: MethodMatcher::Any,
                    path_prefix: CanonicalPath::root(),
                },
                verdict: Verdict::Allow,
            }],
            allow_unpriced: true,
            argument_rules,
            ..PolicyLayer::default()
        }))
    }

    /// Returns all `[scopes."<pattern>"]` entries matching `cwd` (no `latch trust` needed).
    #[must_use]
    pub fn matching_scopes(&self, cwd: &Path) -> Vec<&ScopeConfig> {
        self.scopes
            .iter()
            .filter(|(pattern, _)| scope_pattern_matches(pattern, cwd))
            .map(|(_, scope)| scope)
            .collect()
    }

    /// Looks up a named `[profiles.<name>]`, failing closed if absent.
    pub fn require_profile(&self, name: &str) -> Result<&ScopeConfig, String> {
        self.profiles
            .get(name)
            .ok_or_else(|| format!("profile '{name}' not found in {}", brand::CONFIG_FILE))
    }

    /// Loads `config.toml` if present, or returns an empty default config.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)?;
        crate::compat::warn_unknown_toml_keys(
            &path.display().to_string(),
            &raw,
            &[
                "min_version",
                "defaults",
                "routes",
                "scopes",
                "profiles",
                "oidc_exchange",
            ],
        );
        let cfg: Self = toml::from_str(&raw)?;
        if let Some(req) = cfg.min_version.as_deref() {
            crate::compat::check_min_version(&path.display().to_string(), req)
                .map_err(ConfigError::UnsupportedVersion)?;
        }
        for (key, route) in &cfg.routes {
            let route_key = RouteKey::parse(key)
                .map_err(|e| ConfigError::InvalidRouteKey(key.clone(), e.to_string()))?;
            compile_rules(&route_key, &route.argument_rules)
                .map_err(|e| ConfigError::InvalidArgumentRule(key.clone(), e))?;
            if route.parsed_kind().is_none() {
                return Err(ConfigError::InvalidRouteKind(
                    key.clone(),
                    route.kind.clone(),
                ));
            }
            // Its lease belongs to one session, so its server must live as long as the session.
            if route.lease_channel && !(route.kind == "stdio" && route.is_keep_alive()) {
                return Err(ConfigError::InvalidLeaseChannel(key.clone()));
            }
        }
        cfg.validate_oidc()?;
        for (pat, scope) in &cfg.scopes {
            scope
                .validate()
                .and_then(|()| scope.refuse_tool_surface())
                .map_err(|e| ConfigError::InvalidScope(format!("scopes.{pat}"), e.to_string()))?;
        }
        for (name, profile) in &cfg.profiles {
            profile.validate().map_err(|e| {
                ConfigError::InvalidScope(format!("profiles.{name}"), e.to_string())
            })?;
        }
        Ok(cfg)
    }

    /// Each `[oidc_exchange.<route>]` names a configured http route and passes
    /// [`crate::oidc::OidcRoute::validate`]. A laptop signs its own tokens, so
    /// only the `grant` form is accepted here.
    fn validate_oidc(&self) -> Result<(), ConfigError> {
        for (key, oidc) in &self.oidc_exchange {
            let route = self.routes.get(key).ok_or_else(|| {
                ConfigError::InvalidOidc(format!("route '{key}' is not configured"))
            })?;
            if route.parsed_kind() != Some(RouteKind::Http) {
                return Err(ConfigError::InvalidOidc(format!(
                    "route '{key}' must be an http route; OIDC replaces its credential"
                )));
            }
            if oidc.subject_token_env.is_some() {
                return Err(ConfigError::InvalidOidc(format!(
                    "route '{key}': set grant; latch signs the token here"
                )));
            }
            crate::oidc::OidcRoute {
                key,
                url: route.url.as_deref().unwrap_or_default(),
                allow_loopback: route.allows_loopback(),
                cfg: oidc,
            }
            .validate()
            .map_err(ConfigError::InvalidOidc)?;
        }
        Ok(())
    }

    /// Writes `config.toml` atomically with `0600` permissions on Unix, and changes in it only
    /// what differs. Refuses a config whose OIDC settings would not load. After an error the file is
    /// as it was.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        Self::commit(self.stage(path)?)
    }

    /// The part of [`Self::save`] that can run out of disk: `path` is as it was until the commit.
    pub(crate) fn stage(&self, path: &Path) -> Result<Staged, ConfigError> {
        self.validate_oidc()?;
        let path = &edit::linked_file(path)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let edited = match std::fs::read_to_string(path) {
            Ok(text) => edit::edited(&text, self)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let encoded = match edited {
            Some(text) => text,
            None => toml::to_string_pretty(self)?,
        };
        Staged::write(path, encoded.as_bytes(), 0o600).map_err(|e| match e {
            OidcError::Io(e) => ConfigError::Io(e),
            e => ConfigError::Io(std::io::Error::other(e)),
        })
    }

    pub(crate) fn commit(staged: Staged) -> Result<(), ConfigError> {
        let path = staged.path().to_owned();
        // Not an error: the config is the new one now, and a caller that stopped here would leave
        // its new URL with the old key.
        if let Err(e) = staged.commit()? {
            eprintln!(
                "warning: {} is saved, but its folder could not be synced, so a power cut now could undo that: {e}",
                path.display()
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use latch_kernel::{EvalContext, RequestTarget, ToolAnnotations};
    use serde_json::json;

    #[test]
    fn a_lease_channel_needs_a_server_that_stays_up() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        let load = |kind: &str, lifecycle: &str| {
            let route = format!(
                "[routes.browser]\nkind = \"{kind}\"\nlifecycle = \"{lifecycle}\"\nlease_channel = true\n"
            );
            std::fs::write(&file, route).unwrap();
            UserConfig::load(&file)
        };
        assert!(load("stdio", "keep-alive").is_ok());
        assert!(load("stdio", "idle").is_ok());
        for (kind, lifecycle) in [("stdio", "on-demand"), ("http", "keep-alive")] {
            let refused = load(kind, lifecycle).unwrap_err();
            assert!(
                matches!(refused, ConfigError::InvalidLeaseChannel(_)),
                "{refused}"
            );
        }
    }

    #[test]
    fn dispatcher_exception_is_exact_and_preserves_other_rules()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut cfg: RouteConfig = toml::from_str(
            r#"
            kind = "stdio"
            gate_tools = ["mail", "other"]
            ungated_operations.mail = ["messages.list"]
            ungated_limits.mail = { per_minute = 30, per_day = 300 }
        "#,
        )?;
        assert_eq!(
            cfg.ungated_limits.get("mail"),
            Some(&CallCap {
                per_minute: Some(30),
                per_day: Some(300)
            })
        );
        assert!(toml::from_str::<CallCap>("per_hour = 5").is_err());
        let route = RouteKey::parse("test")?;
        let mut target = RequestTarget::McpTool {
            route: route.clone(),
            tool: ToolName::parse("mail")?,
            annotations: ToolAnnotations::default(),
        };
        let ctx = EvalContext {
            satisfied_needs: BTreeSet::new(),
        };
        let read = json!({"operation":"messages.list", "input":{"limit":2}});
        let allowed = cfg.policy_for_call(&route, "mail", &read);
        assert_eq!(allowed.evaluate(&target, &ctx).verdict, Verdict::Allow);
        for args in [
            json!({}),
            json!({"operation":"messages.send"}),
            json!({"operation":"messages.list.extra"}),
            json!({"operation":["messages.list"]}),
            json!({"operation":"messages.list", "input":[]}),
            json!({"operation":"messages.list","calls":[{"operation":"messages.send"}]}),
        ] {
            assert_eq!(
                cfg.policy_for_call(&route, "mail", &args)
                    .evaluate(&target, &ctx)
                    .verdict,
                Verdict::Gate
            );
        }
        assert_eq!(
            cfg.to_kernel_policy(&route).evaluate(&target, &ctx).verdict,
            Verdict::Gate
        );
        assert_eq!(
            cfg.policy_for_call(&route, "other", &read)
                .evaluate(&target, &ctx)
                .verdict,
            Verdict::Gate
        );
        cfg.blocked_tools.push("mail".to_owned());
        assert_eq!(
            cfg.policy_for_call(&route, "mail", &read)
                .evaluate(&target, &ctx)
                .verdict,
            Verdict::Hide
        );
        if let RequestTarget::McpTool { annotations, .. } = &mut target {
            annotations.destructive_hint = Some(true);
        }
        assert_eq!(allowed.evaluate(&target, &ctx).verdict, Verdict::Gate);
        Ok(())
    }

    #[test]
    fn listing_exception_is_opt_in_and_exactly_empty() -> Result<(), Box<dyn std::error::Error>> {
        let cfg: RouteConfig = toml::from_str(
            r#"
            kind = "stdio"
            gate_tools = ["exa", "mail"]
            ungated_listing = ["exa"]
        "#,
        )?;
        let route = RouteKey::parse("test")?;
        let ctx = EvalContext {
            satisfied_needs: BTreeSet::new(),
        };
        let verdict =
            |tool: &str, args: serde_json::Value| -> Result<Verdict, Box<dyn std::error::Error>> {
                let target = RequestTarget::McpTool {
                    route: route.clone(),
                    tool: ToolName::parse(tool)?,
                    annotations: ToolAnnotations::default(),
                };
                Ok(cfg
                    .policy_for_call(&route, tool, &args)
                    .evaluate(&target, &ctx)
                    .verdict)
            };
        assert_eq!(verdict("exa", json!({}))?, Verdict::Allow);
        assert_eq!(
            verdict("mail", json!({}))?,
            Verdict::Gate,
            "listing is per tool"
        );
        for args in [
            json!({"input":{}}),
            json!({"operation":""}),
            json!({"operation":"custom.search"}),
            json!(null),
            json!([]),
        ] {
            assert_eq!(verdict("exa", args)?, Verdict::Gate);
        }
        Ok(())
    }

    #[test]
    fn oidc_routes_load_only_on_an_http_route() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let oidc = "[oidc_exchange.s3]\nprovider = \"aws\"\naudience = \"sts.amazonaws.com\"\n\
                    grant = \"s3-reports\"\nrole_arn = \"arn:aws:iam::123456789012:role/r\"\n\
                    region = \"eu-west-2\"\n";
        let load = |route: &str| {
            std::fs::write(&path, format!("{route}\n{oidc}")).unwrap();
            UserConfig::load(&path)
        };
        let s3 = "[routes.s3]\nkind = \"http\"\nurl = \"https://s3.eu-west-2.amazonaws.com/b\"";
        let cfg = load(s3).unwrap();
        assert_eq!(cfg.oidc_exchange["s3"].grant.as_deref(), Some("s3-reports"));
        // It survives a save, as `latch add` rewrites the file.
        cfg.save(&path).unwrap();
        assert!(
            UserConfig::load(&path)
                .unwrap()
                .oidc_exchange
                .contains_key("s3")
        );

        // A GCP route takes a grant and a Google API host. The older form, a
        // workload token from the environment, is the Hub's only: the
        // laptop daemon clears its environment.
        let gcs = |url: &str, cred: &str| {
            std::fs::write(
                &path,
                format!(
                    "[routes.gcs]\nkind = \"http\"\nurl = \"{url}\"\n\
                     [oidc_exchange.gcs]\nprovider = \"gcp\"\naudience = \"//iam.googleapis.com/x\"\n{cred}\n"
                ),
            )
            .unwrap();
            UserConfig::load(&path)
        };
        let grant = "grant = \"gcs-reports\"";
        gcs("https://storage.googleapis.com", grant).unwrap();
        for (url, cred) in [
            (
                "https://storage.googleapis.com",
                "subject_token_env = \"GCP_OIDC_TOKEN\"",
            ),
            ("https://evil.example", grant),
            ("https://storage.googleapis.com.evil.example", grant),
            ("http://storage.googleapis.com", grant),
            ("https://storage.googleapis.com:8443", grant),
            ("https://u@storage.googleapis.com", grant),
        ] {
            let err = gcs(url, cred).unwrap_err();
            assert!(matches!(err, ConfigError::InvalidOidc(_)), "{url}: {err}");
        }

        // A save that would break the pairing is refused: a writer that
        // swaps the route's url keeps the exchange only if it still loads.
        let mut cfg = load(s3).unwrap();
        cfg.routes.get_mut("s3").unwrap().url = Some("https://evil.example".to_owned());
        assert!(matches!(cfg.save(&path), Err(ConfigError::InvalidOidc(_))));

        for bad in [
            "",
            "[routes.s3]\nkind = \"api-key\"\nurl = \"https://s3.eu-west-2.amazonaws.com/b\"",
            "[routes.s3]\nkind = \"http\"\nurl = \"https://s3.us-east-1.amazonaws.com/b\"",
            "[routes.s3]\nkind = \"http\"",
        ] {
            let err = load(bad).unwrap_err();
            assert!(matches!(err, ConfigError::InvalidOidc(_)), "{bad}: {err}");
        }
    }
}
