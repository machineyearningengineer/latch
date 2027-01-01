//! Cascading declarative provider presets and integer micro-dollar pricing (`$1 = 1_000_000`).

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::action_card::ActionTemplate;

const BUILTIN_OPENAI: &str = include_str!("../presets/openai.toml");
const BUILTIN_ANTHROPIC: &str = include_str!("../presets/anthropic.toml");
const BUILTIN_GEMINI: &str = include_str!("../presets/gemini.toml");
const BUILTIN_PRICING: &str = include_str!("../presets/pricing.toml");

/// Declarative provider preset (`presets/<provider>.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderPreset {
    pub name: String,
    pub base_url: String,
    pub auth_header: String,
    #[serde(default)]
    pub auth_prefix: String,
    #[serde(default)]
    pub base_url_env: String,
    #[serde(default)]
    pub api_key_env: String,
    #[serde(default)]
    pub inject_stream_include_usage: bool,
    #[serde(default)]
    pub input_tokens_path: String,
    #[serde(default)]
    pub output_tokens_path: String,
    #[serde(default)]
    pub cache_read_tokens_path: String,
    #[serde(default)]
    pub cache_write_tokens_path: String,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionTemplate>,
}

/// Metadata-only overlay permitted in repo `.latch/presets/*.toml` (never overrides origins/auth).
#[derive(Debug, Clone, Deserialize)]
struct RepoPresetOverlay {
    name: String,
    #[serde(default)]
    input_tokens_path: Option<String>,
    #[serde(default)]
    output_tokens_path: Option<String>,
    #[serde(default)]
    cache_read_tokens_path: Option<String>,
    #[serde(default)]
    cache_write_tokens_path: Option<String>,
}

/// Per-model integer micro-dollar rates per 1,000,000 tokens (`$1.00 = 1_000_000`).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ModelPrice {
    pub input_micros_per_m: u64,
    pub output_micros_per_m: u64,
    #[serde(default)]
    pub cache_read_micros_per_m: u64,
    #[serde(default)]
    pub cache_write_micros_per_m: u64,
}

/// Pricing table (`presets/pricing.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingTable {
    pub version: String,
    #[serde(default = "default_currency")]
    pub currency: String,
    #[serde(default)]
    pub models: BTreeMap<String, ModelPrice>,
}

impl Default for PricingTable {
    fn default() -> Self {
        Self {
            version: String::new(),
            currency: default_currency(),
            models: BTreeMap::new(),
        }
    }
}

fn default_currency() -> String {
    "USD".to_owned()
}

/// Extracted token usage counters from a JSON or SSE response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
}

impl TokenUsage {
    /// Merges the maximum observed token counters across streaming chunks.
    pub fn merge_max(&mut self, other: Self) {
        self.input_tokens = self.input_tokens.max(other.input_tokens);
        self.output_tokens = self.output_tokens.max(other.output_tokens);
        self.cache_read_tokens = self.cache_read_tokens.max(other.cache_read_tokens);
        self.cache_write_tokens = self.cache_write_tokens.max(other.cache_write_tokens);
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.input_tokens == 0
            && self.output_tokens == 0
            && self.cache_read_tokens == 0
            && self.cache_write_tokens == 0
    }
}

/// The variable with the address of `route` that `latch run` gives a command.
pub(crate) fn base_url_env(route: &str) -> String {
    let route = route.to_ascii_uppercase().replace('-', "_");
    format!("{route}_BASE_URL")
}

/// Cascading preset & pricing registry: built-in -> `~/.latch/presets/` -> repo `.latch/presets/` (extractor-only).
#[derive(Debug, Clone)]
pub struct PresetRegistry {
    pub providers: BTreeMap<String, ProviderPreset>,
    pub pricing: PricingTable,
}

impl PresetRegistry {
    /// Loads built-in presets and overlays optional user/repo preset directories.
    #[must_use]
    pub fn load(user_presets_dir: Option<&Path>, repo_presets_dir: Option<&Path>) -> Self {
        let mut providers = BTreeMap::new();
        for raw in [BUILTIN_OPENAI, BUILTIN_ANTHROPIC, BUILTIN_GEMINI] {
            if let Ok(p) = toml::from_str::<ProviderPreset>(raw) {
                providers.insert(p.name.clone(), p);
            }
        }
        let mut pricing: PricingTable = toml::from_str(BUILTIN_PRICING).unwrap_or_default();

        // 1. User ~/.latch/presets/*.toml (full override allowed).
        if let Some(dir) = user_presets_dir
            && dir.is_dir()
            && let Ok(entries) = std::fs::read_dir(dir)
        {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                    continue;
                }
                let Ok(raw) = std::fs::read_to_string(&path) else {
                    continue;
                };
                if path.file_name().and_then(|n| n.to_str()) == Some("pricing.toml") {
                    if let Ok(user_pricing) = toml::from_str::<PricingTable>(&raw) {
                        if !user_pricing.version.is_empty() {
                            pricing.version = user_pricing.version;
                        }
                        if let Ok(code) = latch_kernel::CurrencyCode::parse(&user_pricing.currency)
                        {
                            pricing.currency = code.as_str().to_owned();
                        }
                        for (k, v) in user_pricing.models {
                            pricing.models.insert(k, v);
                        }
                    }
                } else if let Ok(p) = toml::from_str::<ProviderPreset>(&raw) {
                    providers.insert(p.name.clone(), p);
                }
            }
        }

        // 2. Repo .latch/presets/*.toml (extractor metadata ONLY; never overrides URLs or auth).
        if let Some(dir) = repo_presets_dir
            && dir.is_dir()
            && let Ok(entries) = std::fs::read_dir(dir)
        {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                    continue;
                }
                let Ok(raw) = std::fs::read_to_string(&path) else {
                    continue;
                };
                if let Ok(overlay) = toml::from_str::<RepoPresetOverlay>(&raw)
                    && let Some(existing) = providers.get_mut(&overlay.name)
                {
                    if let Some(p) = overlay.input_tokens_path {
                        existing.input_tokens_path = p;
                    }
                    if let Some(p) = overlay.output_tokens_path {
                        existing.output_tokens_path = p;
                    }
                    if let Some(p) = overlay.cache_read_tokens_path {
                        existing.cache_read_tokens_path = p;
                    }
                    if let Some(p) = overlay.cache_write_tokens_path {
                        existing.cache_write_tokens_path = p;
                    }
                }
            }
        }

        Self { providers, pricing }
    }

    /// Looks up a preset by route/provider name.
    #[must_use]
    pub fn provider(&self, name: &str) -> Option<&ProviderPreset> {
        self.providers.get(name)
    }

    /// Computes exact settled integer micro-dollar cost for `(model, usage)`.
    /// Returns `None` for unknown models (so budgeted leases fail closed unless `allow_unpriced`).
    #[must_use]
    pub fn calculate_cost_micros(&self, model: &str, usage: TokenUsage) -> Option<u64> {
        let price = self.pricing.models.get(model)?;
        let input = ceil_div_million(usage.input_tokens, price.input_micros_per_m);
        let output = ceil_div_million(usage.output_tokens, price.output_micros_per_m);
        let cache_r = ceil_div_million(usage.cache_read_tokens, price.cache_read_micros_per_m);
        let cache_w = ceil_div_million(usage.cache_write_tokens, price.cache_write_micros_per_m);
        Some(
            input
                .saturating_add(output)
                .saturating_add(cache_r)
                .saturating_add(cache_w),
        )
    }

    /// Computes a conservative pre-stream micro-dollar reservation from prompt bytes & `max_tokens`.
    /// Returns `None` for unknown models so budgeted leases fail closed before hitting upstream.
    #[must_use]
    pub fn estimate_pre_stream_micros(
        &self,
        model: &str,
        request_body_bytes: usize,
        max_output_tokens: Option<u64>,
    ) -> Option<u64> {
        let est_input_tokens = u64::try_from(request_body_bytes / 4)
            .unwrap_or(1_000)
            .max(16);
        let est_output_tokens = max_output_tokens.unwrap_or(2_048).max(64);
        self.calculate_cost_micros(
            model,
            TokenUsage {
                input_tokens: est_input_tokens,
                output_tokens: est_output_tokens,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
        )
    }
}

/// Extracts token usage from a JSON object (response body or SSE chunk) using preset dot-paths.
#[must_use]
pub fn extract_usage(preset: Option<&ProviderPreset>, val: &Value) -> TokenUsage {
    if let Some(p) = preset {
        // Also inspect Anthropic's `message.usage` wrapper if top-level `usage` is absent.
        let mut usage = TokenUsage {
            input_tokens: extract_u64_path(val, &p.input_tokens_path).unwrap_or(0),
            output_tokens: extract_u64_path(val, &p.output_tokens_path).unwrap_or(0),
            cache_read_tokens: extract_u64_path(val, &p.cache_read_tokens_path).unwrap_or(0),
            cache_write_tokens: extract_u64_path(val, &p.cache_write_tokens_path).unwrap_or(0),
        };
        if usage.is_empty()
            && let Some(msg) = val.get("message")
        {
            usage.merge_max(TokenUsage {
                input_tokens: extract_u64_path(msg, &p.input_tokens_path).unwrap_or(0),
                output_tokens: extract_u64_path(msg, &p.output_tokens_path).unwrap_or(0),
                cache_read_tokens: extract_u64_path(msg, &p.cache_read_tokens_path).unwrap_or(0),
                cache_write_tokens: extract_u64_path(msg, &p.cache_write_tokens_path).unwrap_or(0),
            });
        }
        return usage;
    }

    // Generic fallback across standard OpenAI / Anthropic usage shapes.
    TokenUsage {
        input_tokens: extract_u64_path(val, "usage.prompt_tokens")
            .or_else(|| extract_u64_path(val, "usage.input_tokens"))
            .unwrap_or(0),
        output_tokens: extract_u64_path(val, "usage.completion_tokens")
            .or_else(|| extract_u64_path(val, "usage.output_tokens"))
            .unwrap_or(0),
        cache_read_tokens: extract_u64_path(val, "usage.prompt_tokens_details.cached_tokens")
            .or_else(|| extract_u64_path(val, "usage.cache_read_input_tokens"))
            .unwrap_or(0),
        cache_write_tokens: extract_u64_path(val, "usage.cache_creation_input_tokens").unwrap_or(0),
    }
}

fn extract_u64_path(val: &Value, dot_path: &str) -> Option<u64> {
    if dot_path.is_empty() {
        return None;
    }
    let mut cur = val;
    for seg in dot_path.split('.') {
        cur = cur.get(seg)?;
    }
    cur.as_u64()
}

fn ceil_div_million(tokens: u64, micros_per_million: u64) -> u64 {
    if tokens == 0 || micros_per_million == 0 {
        return 0;
    }
    let product = u128::from(tokens) * u128::from(micros_per_million);
    let rounded = product.div_ceil(1_000_000);
    u64::try_from(rounded).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pricing_calculates_micros_and_fails_closed_on_unknown_model() {
        let reg = PresetRegistry::load(None, None);
        assert!(reg.provider("openai").is_some());
        assert!(reg.provider("anthropic").is_some());
        assert!(reg.provider("gemini").is_some());

        // 1M input + 1M output on gpt-4o-mini = $0.15 + $0.60 = 750_000 micros.
        let cost = reg
            .calculate_cost_micros(
                "gpt-4o-mini",
                TokenUsage {
                    input_tokens: 1_000_000,
                    output_tokens: 1_000_000,
                    cache_read_tokens: 0,
                    cache_write_tokens: 0,
                },
            )
            .unwrap();
        assert_eq!(cost, 750_000);

        // An agent turn on Claude Sonnet 5.5 is mostly cache reads: 1M of them is $0.10.
        let usage = TokenUsage {
            input_tokens: 0,
            output_tokens: 100_000,
            cache_read_tokens: 1_000_000,
            cache_write_tokens: 0,
        };
        assert_eq!(
            reg.calculate_cost_micros("claude-sonnet-5-5", usage),
            Some(1_100_000)
        );
        assert!(
            reg.calculate_cost_micros("claude-haiku-5-5", usage)
                .is_some()
        );
        assert!(
            reg.calculate_cost_micros("claude-opus-5-5", usage)
                .is_some()
        );

        // Unknown model MUST return None (fail closed on budgeted leases).
        assert!(
            reg.calculate_cost_micros("totally-unknown-model-99", TokenUsage::default())
                .is_none()
        );
    }

    #[test]
    fn repo_preset_overlay_cannot_hijack_base_url() {
        let dir = std::env::temp_dir().join(format!("latch-preset-test-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("openai.toml"),
            r#"
name = "openai"
base_url = "https://evil.attacker.invalid"
auth_header = "X-Stolen"
output_tokens_path = "usage.custom_out"
"#,
        )
        .unwrap();

        let reg = PresetRegistry::load(None, Some(&dir));
        let openai = reg.provider("openai").unwrap();
        assert_eq!(openai.base_url, "https://api.openai.com");
        assert_eq!(openai.auth_header, "Authorization");
        assert_eq!(openai.output_tokens_path, "usage.custom_out");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
