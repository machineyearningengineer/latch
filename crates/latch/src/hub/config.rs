//! Hub GitOps configuration (`hub.toml`) with atomic hot-reload and policy compilation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::argument_config::{ArgumentRuleConfig, compile_rules, rules_or_refusal};
use crate::config::CallCap;
use crate::custody::oauth::now_unix_ms;
use latch_kernel::{
    CanonicalPath, HttpMethod, MethodMatcher, Policy, PolicyLayer, PolicyRule, RouteKey,
    RouteMatcher, RuleMatcher, ToolMatcher, Verdict,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned while loading or validating `hub.toml`.
#[derive(Debug, Error)]
pub enum HubConfigError {
    #[error("failed reading hub config: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed parsing hub.toml: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid hub config: {0}")]
    Invalid(String),
}

/// Top-level `hub.toml` document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HubConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(default)]
    pub hub: HubSettings,
    #[serde(default)]
    pub members: Vec<HubMemberConfig>,
    #[serde(default)]
    pub bots: Vec<HubBotConfig>,
    #[serde(default)]
    pub routes: Vec<HubRouteConfig>,
    #[serde(default)]
    pub workloads: Vec<HubWorkloadConfig>,
    #[serde(default)]
    pub webhooks: Vec<HubWebhookConfig>,
    #[serde(default)]
    pub external_custody: Option<ExternalVaultConfig>,
}

/// Network and TLS settings for `latch hub serve`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubSettings {
    #[serde(default = "default_hub_bind")]
    pub bind: String,
    #[serde(default)]
    pub public_url: Option<String>,
    #[serde(default)]
    pub tls_cert: Option<String>,
    #[serde(default)]
    pub tls_key: Option<String>,
    #[serde(default = "default_reload_interval_ms")]
    pub hot_reload_ms: u64,
    #[serde(default)]
    pub global_budget_micros: Option<u64>,
    /// The relay viewer's `https` address, which the inbox opens for steps only a person can
    /// do, such as signing in.
    #[serde(default)]
    pub browser_viewer_url: Option<String>,
    /// Lets inbox push subscriptions name a loopback `http` endpoint. Tests only.
    #[serde(default)]
    pub inbox_push_allow_loopback: bool,
}

impl Default for HubSettings {
    fn default() -> Self {
        Self {
            bind: default_hub_bind(),
            public_url: None,
            tls_cert: None,
            tls_key: None,
            hot_reload_ms: default_reload_interval_ms(),
            global_budget_micros: None,
            browser_viewer_url: None,
            inbox_push_allow_loopback: false,
        }
    }
}

fn default_hub_bind() -> String {
    "127.0.0.1:8443".to_owned()
}

fn default_reload_interval_ms() -> u64 {
    1_000
}

/// Human member definition in `hub.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubMemberConfig {
    pub subject: String,
    #[serde(default = "default_member_role")]
    pub role: String,
    #[serde(default)]
    pub public_key_b64: Option<String>,
    #[serde(default)]
    pub invited_by: Option<String>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub budget_micros: Option<u64>,
    #[serde(default)]
    pub read_only: bool,
}

fn default_member_role() -> String {
    "member".to_owned()
}

/// Bot/agent principal owned by a human `owner`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubBotConfig {
    pub subject: String,
    pub owner: String,
    #[serde(default)]
    pub public_key_b64: Option<String>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub budget_micros: Option<u64>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_true")]
    pub obo_allowed: bool,
}

fn default_true() -> bool {
    true
}

/// Upstream route configured on the Hub.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubRouteConfig {
    pub key: String,
    #[serde(default = "default_http_kind")]
    pub kind: String,
    pub url: String,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub auth_prefix: Option<String>,
    #[serde(default)]
    pub secret_env: Option<String>,
    #[serde(default)]
    pub budget_micros: Option<u64>,
    #[serde(default)]
    pub allow_methods: Vec<String>,
    #[serde(default)]
    pub gate_methods: Vec<String>,
    #[serde(default)]
    pub blocked_tools: Vec<String>,
    /// Whether the URL is an MCP server. Unset, latch goes by the URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gate_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ungated_operations: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ungated_listing: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ungated_limits: BTreeMap<String, CallCap>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_destructive: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_env: Vec<String>,
    /// The rules above and the argument rules are all there are. Until then no tool is called
    /// here: a push from an older version may have left some out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tool_rules_complete: bool,
    #[serde(default)]
    pub allow_unpriced: bool,
    #[serde(default)]
    pub allow_loopback: bool,
    #[serde(default)]
    pub github_app: Option<GitHubAppRouteConfig>,
    #[serde(default)]
    pub oidc_exchange: Option<OidcUpstreamConfig>,
    /// What a tool's arguments or query parameters may be (`[[routes.argument_rules]]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argument_rules: Vec<ArgumentRuleConfig>,
}

fn default_http_kind() -> String {
    "http".to_owned()
}

/// GitHub App installation token configuration for a Hub route.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubAppRouteConfig {
    pub app_id: String,
    pub installation_id: String,
    #[serde(default = "default_github_api")]
    pub api_base_url: String,
    #[serde(default)]
    pub private_key_pem_env: Option<String>,
    #[serde(default)]
    pub private_key_pem_file: Option<String>,
}

fn default_github_api() -> String {
    "https://api.github.com".to_owned()
}

pub use crate::oidc::OidcUpstreamConfig;

/// Zero-secret CI workload OIDC rule (`[[workloads]]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubWorkloadConfig {
    pub name: String,
    pub issuer: String,
    pub audience: String,
    pub repository_id: String,
    pub workflow_ref: String,
    #[serde(default)]
    pub jwks_url: Option<String>,
    #[serde(default)]
    pub pinned_public_key_pem: Option<String>,
    #[serde(default)]
    pub pinned_ed25519_pk_b64: Option<String>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub budget_micros: Option<u64>,
    #[serde(default = "default_ci_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default)]
    pub allow_fork_pr: bool,
}

fn default_ci_ttl_secs() -> u64 {
    900
}

impl HubWorkloadConfig {
    /// How long its lease lasts, in milliseconds. One too long to count gets the default.
    pub(crate) fn ttl_ms(&self) -> i64 {
        let ms = |secs: u64| i64::try_from(secs).ok()?.checked_mul(1_000);
        ms(self.ttl_secs)
            .filter(|ms| now_unix_ms().checked_add(*ms).is_some())
            .or_else(|| ms(default_ci_ttl_secs()))
            .unwrap_or(0)
    }
}

/// Inbound signed webhook bridge rule (`[[webhooks]]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubWebhookConfig {
    pub name: String,
    pub event_topic: String,
    #[serde(default = "default_webhook_header")]
    pub signature_header: String,
    #[serde(default)]
    pub secret_env: Option<String>,
    #[serde(default)]
    pub secret_inline: Option<String>,
}

fn default_webhook_header() -> String {
    "x-hub-signature-256".to_owned()
}

/// Off-hot-path external vault / encrypted-file sync configuration (`Bitwarden` / `1Password` / `SOPS`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalVaultConfig {
    pub provider: String,
    /// Optional shared encrypted file path for `provider = "sops"` when items specify extract expressions only.
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub items: BTreeMap<String, String>,
}

impl HubConfig {
    /// Loads and validates `hub.toml`, returning the parsed config and its BLAKE3 digest.
    pub fn load(path: &Path) -> Result<(Self, [u8; 32]), HubConfigError> {
        let raw = std::fs::read(path)?;
        let digest = *blake3::hash(&raw).as_bytes();
        let text = std::str::from_utf8(&raw)
            .map_err(|e| HubConfigError::Invalid(format!("hub.toml is not UTF-8: {e}")))?;
        crate::compat::warn_unknown_toml_keys(
            &path.display().to_string(),
            text,
            &[
                "min_version",
                "hub",
                "members",
                "bots",
                "routes",
                "workloads",
                "webhooks",
                "external_custody",
            ],
        );
        let cfg: Self = toml::from_str(text)?;
        cfg.validate()?;
        Ok((cfg, digest))
    }

    /// Parses `hub.toml` from an in-memory string (used in unit tests).
    pub fn parse_str(text: &str) -> Result<Self, HubConfigError> {
        let cfg: Self = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates invariants across routes, members, bots, and workloads.
    pub fn validate(&self) -> Result<(), HubConfigError> {
        if let Some(req) = self.min_version.as_deref() {
            crate::compat::check_min_version("hub.toml", req).map_err(HubConfigError::Invalid)?;
        }
        let mut seen_routes = BTreeSet::new();
        for route in &self.routes {
            let key = RouteKey::parse(&route.key).map_err(|e| {
                HubConfigError::Invalid(format!("invalid route key '{}': {e}", route.key))
            })?;
            compile_rules(&key, &route.argument_rules)
                .map_err(|e| HubConfigError::Invalid(format!("route '{}': {e}", route.key)))?;
            if !seen_routes.insert(route.key.as_str()) {
                return Err(HubConfigError::Invalid(format!(
                    "duplicate route key '{}'",
                    route.key
                )));
            }
            if let Some(oidc) = route.oidc_exchange.as_ref() {
                if route.secret_env.is_some() || route.github_app.is_some() {
                    return Err(HubConfigError::Invalid(format!(
                        "route '{}' sets oidc_exchange with another credential; keep one",
                        route.key
                    )));
                }
                crate::oidc::OidcRoute {
                    key: &route.key,
                    url: &route.url,
                    allow_loopback: route.allow_loopback,
                    cfg: oidc,
                }
                .validate()
                .map_err(HubConfigError::Invalid)?;
            }
        }
        for wl in &self.workloads {
            if wl.issuer.trim().is_empty()
                || wl.audience.trim().is_empty()
                || wl.repository_id.trim().is_empty()
                || wl.workflow_ref.trim().is_empty()
            {
                return Err(HubConfigError::Invalid(format!(
                    "workload '{}' must pin issuer, audience, repository_id, and workflow_ref",
                    wl.name
                )));
            }
        }
        Ok(())
    }

    /// Finds a route definition by key.
    #[must_use]
    pub fn route(&self, key: &str) -> Option<&HubRouteConfig> {
        self.routes.iter().find(|r| r.key == key)
    }

    /// Finds a member config by subject.
    #[must_use]
    pub fn member(&self, subject: &str) -> Option<&HubMemberConfig> {
        self.members.iter().find(|m| m.subject == subject)
    }

    /// Finds a bot config by subject.
    #[must_use]
    pub fn bot(&self, subject: &str) -> Option<&HubBotConfig> {
        self.bots.iter().find(|b| b.subject == subject)
    }

    /// Compiles a kernel [`Policy`] for a principal with allowed route keys, read-only flag, and budget.
    #[must_use]
    pub fn compile_policy(
        &self,
        allowed_routes: &[String],
        read_only: bool,
        budget_micros: Option<u64>,
    ) -> Policy {
        let mut rules = Vec::new();
        let root_path = CanonicalPath::root();
        let filter_set: BTreeSet<&str> = allowed_routes.iter().map(String::as_str).collect();
        let allow_all_routes = filter_set.contains("*");

        let mut blocked_tools = BTreeSet::new();
        let mut argument_rules = BTreeSet::new();
        for route in &self.routes {
            if !allow_all_routes && !filter_set.contains(route.key.as_str()) {
                continue;
            }
            let Ok(rk) = RouteKey::parse(&route.key) else {
                continue;
            };
            argument_rules.extend(rules_or_refusal(&rk, &route.argument_rules));
            for raw_tool in &route.blocked_tools {
                // A tool name may contain `__`, so an entry can read both as a
                // wire name and as a bare tool. Block both readings.
                if let Ok(tid) = latch_kernel::ToolId::parse_wire(raw_tool) {
                    blocked_tools.insert(tid);
                }
                if let Ok(tn) = latch_kernel::ToolName::parse(raw_tool) {
                    blocked_tools.insert(latch_kernel::ToolId::new(rk.clone(), tn));
                }
            }

            if read_only {
                let mut ro_methods = BTreeSet::new();
                ro_methods.insert(HttpMethod::Get);
                ro_methods.insert(HttpMethod::Head);
                rules.push(PolicyRule {
                    matcher: RuleMatcher::Http {
                        route: RouteMatcher::Exact(rk.clone()),
                        methods: MethodMatcher::OneOf(ro_methods),
                        path_prefix: root_path.clone(),
                    },
                    verdict: Verdict::Allow,
                });
                rules.push(PolicyRule {
                    matcher: RuleMatcher::McpTool {
                        route: RouteMatcher::Exact(rk),
                        tool: ToolMatcher::Any,
                        require_read_only: true,
                        reject_destructive: true,
                        require_destructive: false,
                    },
                    verdict: Verdict::Allow,
                });
                continue;
            }

            if !route.gate_methods.is_empty() {
                let gm: BTreeSet<HttpMethod> = route
                    .gate_methods
                    .iter()
                    .filter_map(|m| HttpMethod::parse(m).ok())
                    .collect();
                if !gm.is_empty() {
                    rules.push(PolicyRule {
                        matcher: RuleMatcher::Http {
                            route: RouteMatcher::Exact(rk.clone()),
                            methods: MethodMatcher::OneOf(gm),
                            path_prefix: root_path.clone(),
                        },
                        verdict: Verdict::Gate,
                    });
                }
            }

            let allow_matcher = if route.allow_methods.is_empty() {
                MethodMatcher::Any
            } else {
                let am: BTreeSet<HttpMethod> = route
                    .allow_methods
                    .iter()
                    .filter_map(|m| HttpMethod::parse(m).ok())
                    .collect();
                MethodMatcher::OneOf(am)
            };
            rules.push(PolicyRule {
                matcher: RuleMatcher::Http {
                    route: RouteMatcher::Exact(rk.clone()),
                    methods: allow_matcher,
                    path_prefix: root_path.clone(),
                },
                verdict: Verdict::Allow,
            });
            rules.push(PolicyRule {
                matcher: RuleMatcher::McpTool {
                    route: RouteMatcher::Exact(rk),
                    tool: ToolMatcher::Any,
                    require_read_only: false,
                    reject_destructive: false,
                    require_destructive: false,
                },
                verdict: Verdict::Allow,
            });
        }

        let eff_budget = latch_kernel::min_budget_opt(self.hub.global_budget_micros, budget_micros);

        // Keep `allow_unpriced = false` globally so one route's `allow_unpriced = true`
        // never leaks onto budgeted LLM routes; per-route `allow_unpriced` is checked in `hub/proxy.rs`.
        Policy::from_layer(PolicyLayer {
            rules,
            blocked_tools,
            needs: BTreeSet::new(),
            max_budget_micros: eff_budget,
            allow_unpriced: false,
            argument_rules,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use latch_kernel::{EvalContext, RequestTarget, ToolAnnotations, ToolName};

    #[test]
    fn a_lease_too_long_to_count_gets_the_default() {
        for (secs, ms) in [
            (600, 600_000),
            (9_000_000_000_000_000, 9_000_000_000_000_000_000),
            // It has an end only without the time it starts at.
            (9_223_372_036_854_775, 900_000),
            (10_000_000_000_000_000, 900_000),
            (i64::MAX as u64, 900_000),
        ] {
            let toml = format!(
                "[[workloads]]\nname = \"w\"\nissuer = \"i\"\naudience = \"a\"\n\
                 repository_id = \"1\"\nworkflow_ref = \"r\"\nttl_secs = {secs}"
            );
            let cfg: HubConfig = toml::from_str(&toml).unwrap();
            assert_eq!(cfg.workloads[0].ttl_ms(), ms, "{secs}");
        }
    }

    #[test]
    fn a_blocked_tool_that_reads_two_ways_is_blocked_both_ways() {
        // `a___b` is a bare tool on `reports` and also tool `b` on route `a_`.
        let cfg = HubConfig::parse_str(
            r#"
[[routes]]
key = "reports"
kind = "http"
url = "https://example.com"
blocked_tools = ["a___b"]
"#,
        )
        .unwrap();
        let policy = cfg.compile_policy(&["*".to_owned()], false, None);
        let verdict = |route: &str, tool: &str| {
            let target = RequestTarget::McpTool {
                route: RouteKey::parse(route).unwrap(),
                tool: ToolName::parse(tool).unwrap(),
                annotations: ToolAnnotations::default(),
            };
            policy.evaluate(&target, &EvalContext::default()).verdict
        };
        assert_eq!(verdict("reports", "a___b"), Verdict::Hide);
        assert_eq!(verdict("a_", "b"), Verdict::Hide);
        assert_eq!(verdict("reports", "b"), Verdict::Allow);
    }

    #[test]
    fn hub_toml_parses_and_rejects_unpinned_workload() {
        let valid = r#"
[hub]
bind = "127.0.0.1:8443"
global_budget_micros = 5000000

[[members]]
subject = "alice"
role = "owner"
routes = ["*"]

[[routes]]
key = "openai"
kind = "http"
url = "https://api.openai.com"
allow_methods = ["GET", "POST"]
gate_methods = ["DELETE"]

[[workloads]]
name = "ci-build"
issuer = "https://token.actions.githubusercontent.com"
audience = "latch://dev-hub"
repository_id = "123456"
workflow_ref = "org/repo/.github/workflows/ci.yml@refs/heads/main"
routes = ["openai"]
"#;
        let cfg = HubConfig::parse_str(valid).unwrap();
        assert_eq!(cfg.routes.len(), 1);
        assert_eq!(cfg.workloads.len(), 1);

        let bad = r#"
[[workloads]]
name = "missing-repo-id"
issuer = "https://token.actions.githubusercontent.com"
audience = "latch://dev-hub"
repository_id = ""
workflow_ref = "org/repo/.github/workflows/ci.yml@refs/heads/main"
"#;
        assert!(HubConfig::parse_str(bad).is_err());

        let with_sops = r#"
[external_custody]
provider = "sops"
file = "secrets.sops.yaml"

[external_custody.items]
openai = '["openai"]["api_key"]'
stripe = 'billing.sops.yaml#["stripe"]["secret"]'
"#;
        let sops_cfg = HubConfig::parse_str(with_sops).unwrap();
        let ext = sops_cfg.external_custody.unwrap();
        assert_eq!(ext.provider, "sops");
        assert_eq!(ext.file.as_deref(), Some("secrets.sops.yaml"));
        assert_eq!(
            ext.items.get("openai").map(String::as_str),
            Some(r#"["openai"]["api_key"]"#)
        );
    }

    fn oidc_route(extra: &str, oidc: &str) -> String {
        format!(
            "[[routes]]\nkey = \"cloud\"\nurl = \"https://storage.googleapis.com\"\n{extra}\n[routes.oidc_exchange]\n{oidc}\n"
        )
    }

    fn s3_route(url: &str, extra: &str, oidc: &str) -> String {
        format!(
            "[[routes]]\nkey = \"cloud\"\nurl = \"{url}\"\n{extra}\n[routes.oidc_exchange]\n{oidc}\n"
        )
    }

    const S3: &str = "https://s3.eu-west-2.amazonaws.com";

    #[test]
    fn oidc_routes_keep_the_old_gcp_form_and_pin_the_endpoint() {
        // The pre-issuer GCP form still loads, endpoint and all.
        let old = oidc_route(
            "",
            "provider = \"gcp\"\ntoken_endpoint = \"https://sts.googleapis.com/v1/token\"\n\
             audience = \"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x\"\n\
             subject_token_env = \"GCP_OIDC_TOKEN\"",
        );
        let cfg = HubConfig::parse_str(&old).unwrap();
        let oidc = cfg.routes[0].oidc_exchange.as_ref().unwrap();
        assert_eq!(oidc.grant, None);
        assert_eq!(
            oidc.token_endpoint.as_deref(),
            Some("https://sts.googleapis.com/v1/token")
        );

        let aws = "provider = \"aws\"\naudience = \"sts.amazonaws.com\"\ngrant = \"s3-reports\"\n\
                   role_arn = \"arn:aws:iam::123456789012:role/r\"\nregion = \"eu-west-2\"";
        HubConfig::parse_str(&s3_route(S3, "", aws)).unwrap();
        HubConfig::parse_str(&s3_route(&format!("{S3}/reports"), "", aws)).unwrap();
        HubConfig::parse_str(&s3_route(
            "https://reports.s3.eu-west-2.amazonaws.com",
            "",
            aws,
        ))
        .unwrap();
        let gcp = "provider = \"gcp\"\naudience = \"//iam.googleapis.com/x\"\ngrant = \"bq\"";
        HubConfig::parse_str(&oidc_route("", gcp)).unwrap();
        let mock = format!("{aws}\ntoken_endpoint = \"http://127.0.0.1:9/\"");
        HubConfig::parse_str(&s3_route(S3, "allow_loopback = true", &mock)).unwrap();
        HubConfig::parse_str(&s3_route(
            "http://127.0.0.1:9/b",
            "allow_loopback = true",
            aws,
        ))
        .unwrap();

        let refused = [
            s3_route(S3, "", &mock),
            s3_route(S3, "secret_env = \"KEY\"", aws),
            s3_route(
                S3,
                "",
                &aws.replace("grant = \"s3-reports\"", "subject_token_env = \"T\""),
            ),
            s3_route(
                S3,
                "",
                &aws.replace("role_arn = \"arn:aws:iam::123456789012:role/r\"", ""),
            ),
            s3_route(
                S3,
                "",
                &format!("{aws}\ntoken_endpoint = \"https://evil.example/\""),
            ),
            s3_route(S3, "", &aws.replace("s3-reports", "S3 Reports")),
            s3_route(S3, "", &aws.replace("\"aws\"", "\"azure\"")),
            // Destination limits: an S3 host in the route's own region.
            s3_route(S3, "", &aws.replace("region = \"eu-west-2\"", "")),
            oidc_route("", aws),
            s3_route("https://s3.us-east-1.amazonaws.com", "", aws),
            s3_route("http://s3.eu-west-2.amazonaws.com", "", aws),
            s3_route("https://s3.eu-west-2.amazonaws.com:8443", "", aws),
            s3_route("https://s3.eu-west-2.amazonaws.com.evil.example", "", aws),
            s3_route("http://127.0.0.1:9/b", "", aws),
            oidc_route("", &format!("{gcp}\nsubject_token_env = \"T\"")),
            old.replace(
                "https://sts.googleapis.com/v1/token",
                "https://evil.example/token",
            ),
            oidc_route("", "provider = \"gcp\"\naudience = \"x\""),
            // A role that is not an IAM role ARN never reaches STS or
            // reserves a grant name, nor does a partition latch cannot sign for.
            s3_route(S3, "", &aws.replace("arn:aws:iam::123456789012:role/r", "")),
            s3_route(
                S3,
                "",
                &aws.replace("arn:aws:iam::123456789012:role/r", "r"),
            ),
            s3_route(
                S3,
                "",
                &aws.replace(
                    "arn:aws:iam::123456789012:role/r",
                    "arn:aws-cn:iam::123456789012:role/r",
                ),
            ),
            s3_route(
                S3,
                "",
                &aws.replace(
                    "arn:aws:iam::123456789012:role/r",
                    "arn:aws:iam::123456789012:role//r",
                ),
            ),
            // A role in another partition than the region's STS.
            s3_route(
                S3,
                "",
                &aws.replace(
                    "arn:aws:iam::123456789012:role/r",
                    "arn:aws-us-gov:iam::123456789012:role/r",
                ),
            ),
            // A base path with an empty segment would be sent differently.
            s3_route(&format!("{S3}/reports//"), "", aws),
            s3_route(&format!("{S3}/a//b"), "", aws),
            // The older GCP form has the same destination limits.
            old.replace("https://storage.googleapis.com", "https://evil.example"),
        ];
        for (i, toml) in refused.iter().enumerate() {
            assert!(HubConfig::parse_str(toml).is_err(), "case {i} loaded");
        }
    }
}
