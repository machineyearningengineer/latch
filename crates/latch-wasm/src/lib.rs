//! MCP policy previews only. No grants, I/O, ledger writes or approval proofs.
use std::collections::BTreeSet;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use latch_kernel::{
    CurrencyCode, DecisionReason, EvalContext, Policy, PolicyLayer, PolicyRule, RequestTarget,
    RouteKey, RouteMatcher, RuleMatcher, ToolAnnotations, ToolId, ToolMatcher, ToolName, Verdict,
    ensure_currency_matches, parse_money_micros,
};
use serde::{Deserialize, Serialize};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

const MAX_BYTES: usize = 65_536;
const DOMAIN: &[u8] = b"latch.policy.v1\0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    layers: Vec<Layer>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Layer {
    rules: Vec<Rule>,
    #[serde(default)]
    blocked_tools: Vec<String>,
    #[serde(default)]
    needs: BTreeSet<String>,
    #[serde(default, deserialize_with = "amount")]
    budget: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Rule {
    route: String,
    tool: String,
    verdict: Action,
    #[serde(default)]
    require_read_only: bool,
    #[serde(default)]
    reject_destructive: bool,
    #[serde(default)]
    require_destructive: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Allow,
    Gate,
    Deny,
    Hide,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    route: String,
    tool: String,
    read_only_hint: Option<bool>,
    destructive_hint: Option<bool>,
    #[serde(default)]
    satisfied_needs: BTreeSet<String>,
    #[serde(default, deserialize_with = "amount")]
    estimated_cost: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Preview {
    verdict: Action,
    reason: &'static str,
    budget_micros: Option<String>,
    estimated_micros: Option<String>,
}

fn amount<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<u64>, D::Error> {
    use serde::de::Error;
    let value = parse_money_micros(&String::deserialize(input)?).map_err(D::Error::custom)?;
    ensure_currency_matches(value.currency.as_ref(), &CurrencyCode::usd())
        .map_err(D::Error::custom)?;
    Ok(Some(value.micros))
}

fn parse<T: serde::de::DeserializeOwned>(json: &str) -> Result<T, String> {
    if json.len() > MAX_BYTES {
        return Err("input exceeds 64 KiB".into());
    }
    serde_json::from_str(json).map_err(|e| e.to_string())
}

fn rule(r: Rule) -> Result<PolicyRule, String> {
    let route = if r.route == "*" {
        RouteMatcher::Any
    } else {
        RouteMatcher::Exact(RouteKey::parse(&r.route).map_err(|e| e.to_string())?)
    };
    let tool = if r.tool == "*" {
        ToolMatcher::Any
    } else {
        ToolMatcher::Exact(ToolName::parse(&r.tool).map_err(|e| e.to_string())?)
    };
    Ok(PolicyRule {
        matcher: RuleMatcher::McpTool {
            route,
            tool,
            require_read_only: r.require_read_only,
            reject_destructive: r.reject_destructive,
            require_destructive: r.require_destructive,
        },
        verdict: match r.verdict {
            Action::Allow => Verdict::Allow,
            Action::Gate => Verdict::Gate,
            Action::Deny => Verdict::Deny,
            Action::Hide => Verdict::Hide,
        },
    })
}

impl Document {
    fn compile(self, expires_at: Option<u64>) -> Result<Engine, String> {
        if !(1..=16).contains(&self.layers.len()) {
            return Err("expected 1 to 16 policy layers".into());
        }
        let mut policy: Option<Policy> = None;
        for layer in self.layers {
            let next = Policy::from_layer(PolicyLayer {
                rules: layer
                    .rules
                    .into_iter()
                    .map(rule)
                    .collect::<Result<_, _>>()?,
                needs: layer.needs,
                blocked_tools: layer
                    .blocked_tools
                    .iter()
                    .map(|name| ToolId::parse_wire(name))
                    .collect::<Result<_, _>>()
                    .map_err(|e| e.to_string())?,
                max_budget_micros: layer.budget,
                allow_unpriced: false,
                argument_rules: BTreeSet::new(),
            });
            policy = Some(match policy {
                Some(p) => p.intersect(&next),
                None => next,
            });
        }
        Ok(Engine {
            policy: policy.ok_or("empty policy")?,
            expires_at,
        })
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct Engine {
    policy: Policy,
    expires_at: Option<u64>,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn compile(json: &str) -> Result<Engine, String> {
    parse::<Document>(json)?.compile(None)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Snapshot {
    expires_at_ms: u64,
    policy: Document,
}

fn decode<const N: usize>(input: &str) -> Result<[u8; N], String> {
    if input.len() > N * 2 {
        return Err("invalid encoded length".into());
    }
    URL_SAFE_NO_PAD
        .decode(input)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| "invalid base64url or length".into())
}

/// Verify the exact UTF-8 payload before parsing. The host pins the key separately.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn verify(
    payload: &str,
    signature: &str,
    public_key: &str,
    now_ms: u64,
) -> Result<Engine, String> {
    if payload.len() > MAX_BYTES {
        return Err("snapshot exceeds 64 KiB".into());
    }
    let key = VerifyingKey::from_bytes(&decode(public_key)?).map_err(|e| e.to_string())?;
    key.verify_strict(
        &[DOMAIN, payload.as_bytes()].concat(),
        &Signature::from_bytes(&decode(signature)?),
    )
    .map_err(|_| "invalid snapshot signature")?;
    let snapshot: Snapshot = parse(payload)?;
    let engine = snapshot.policy.compile(Some(snapshot.expires_at_ms))?;
    engine.check_expiry(now_ms)?;
    Ok(engine)
}

impl Engine {
    fn check_expiry(&self, now_ms: u64) -> Result<(), String> {
        if self.expires_at.is_some_and(|t| now_ms >= t) {
            return Err("snapshot expired".into());
        }
        Ok(())
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl Engine {
    pub fn evaluate(&self, json: &str, now_ms: u64) -> Result<String, String> {
        self.check_expiry(now_ms)?;
        let req: Request = parse(json)?;
        let target = RequestTarget::McpTool {
            route: RouteKey::parse(&req.route).map_err(|e| e.to_string())?,
            tool: ToolName::parse(&req.tool).map_err(|e| e.to_string())?,
            annotations: ToolAnnotations {
                read_only_hint: req.read_only_hint,
                destructive_hint: req.destructive_hint,
            },
        };
        let decision = self.policy.evaluate(
            &target,
            &EvalContext {
                satisfied_needs: req.satisfied_needs,
            },
        );
        let cap = self.policy.max_budget_micros();
        let mut verdict = match decision.verdict {
            Verdict::Allow => Action::Allow,
            Verdict::Gate => Action::Gate,
            Verdict::Deny => Action::Deny,
            Verdict::Hide => Action::Hide,
        };
        let mut reason = match decision.reason {
            DecisionReason::RuleMatch => "ruleMatch",
            DecisionReason::BlockedTool => "blockedTool",
            DecisionReason::UnsatisfiedNeed => "unsatisfiedNeed",
            DecisionReason::DefaultDeny => "defaultDeny",
        };
        if matches!(verdict, Action::Allow | Action::Gate)
            && let Some(limit) = cap
        {
            match req.estimated_cost {
                Some(cost) if cost <= limit => {}
                cost => {
                    verdict = Action::Deny;
                    reason = if cost.is_some() {
                        "overBudget"
                    } else {
                        "missingEstimate"
                    };
                }
            }
        }
        serde_json::to_string(&Preview {
            verdict,
            reason,
            budget_micros: cap.map(|v| v.to_string()),
            estimated_micros: req.estimated_cost.map(|v| v.to_string()),
        })
        .map_err(|e| e.to_string())
    }
}
