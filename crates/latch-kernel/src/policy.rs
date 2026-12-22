//! Pure policy evaluator and On-Behalf-Of (`bot ∩ user`) policy intersection.

use std::collections::BTreeSet;

use crate::argument::{ArgumentCheck, ArgumentRule, ArgumentValue, ArgumentViolation};
use crate::canonical::{CanonicalPath, HttpMethod, RouteKey, ToolId, ToolName};
use crate::hop::RequestFrame;

/// Four-state policy verdict ordered from least to most restrictive:
/// `Allow < Gate < Deny < Hide`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Verdict {
    /// Execute silently without operator prompts.
    Allow = 1,
    /// Pause for a single-use BLAKE3 digest-bound approval.
    Gate = 2,
    /// Reject fail-closed.
    Deny = 3,
    /// Reject and omit tool from `tools/list` and compact `search`.
    Hide = 4,
}

impl Verdict {
    /// Monotonic lattice intersection (`bot ∩ user`): always yields the stricter verdict.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        if (self as u8) >= (other as u8) {
            self
        } else {
            other
        }
    }
}

/// The verdict once a call's arguments are known: unchanged when they pass, and
/// at least `Deny` when they do not. `Hide` stays `Hide`.
#[must_use]
pub const fn narrow_by_arguments(verdict: Verdict, pass: bool) -> Verdict {
    if pass {
        verdict
    } else {
        verdict.intersect(Verdict::Deny)
    }
}

/// Optional MCP tool annotations used for policy evaluation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ToolAnnotations {
    pub read_only_hint: Option<bool>,
    pub destructive_hint: Option<bool>,
}

/// Normalized target of an outbound HTTP or MCP call.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RequestTarget {
    Http {
        route: RouteKey,
        method: HttpMethod,
        path: CanonicalPath,
    },
    McpTool {
        route: RouteKey,
        tool: ToolName,
        annotations: ToolAnnotations,
    },
}

impl RequestTarget {
    /// Returns the route key targeted by this request.
    #[must_use]
    pub const fn route(&self) -> &RouteKey {
        match self {
            Self::Http { route, .. } | Self::McpTool { route, .. } => route,
        }
    }

    /// Returns `true` only when the request is provably read-only.
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        match self {
            Self::Http { method, .. } => method.is_read_only(),
            Self::McpTool { annotations, .. } => {
                annotations.read_only_hint == Some(true)
                    && annotations.destructive_hint != Some(true)
            }
        }
    }
}

/// Route selector inside a policy rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteMatcher {
    Any,
    Exact(RouteKey),
}

impl RouteMatcher {
    #[must_use]
    pub fn matches(&self, route: &RouteKey) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(expected) => expected == route,
        }
    }
}

/// HTTP method selector inside a policy rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MethodMatcher {
    Any,
    OneOf(BTreeSet<HttpMethod>),
}

impl MethodMatcher {
    #[must_use]
    pub fn matches(&self, method: HttpMethod) -> bool {
        match self {
            Self::Any => true,
            Self::OneOf(set) => set.contains(&method),
        }
    }
}

/// MCP tool selector inside a policy rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToolMatcher {
    Any,
    Exact(ToolName),
    Prefix(String),
}

impl ToolMatcher {
    #[must_use]
    pub fn matches(&self, tool: &ToolName) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(expected) => expected == tool,
            Self::Prefix(prefix) => !prefix.is_empty() && tool.as_str().starts_with(prefix),
        }
    }
}

/// Target predicate for a single policy rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleMatcher {
    Http {
        route: RouteMatcher,
        methods: MethodMatcher,
        path_prefix: CanonicalPath,
    },
    McpTool {
        route: RouteMatcher,
        tool: ToolMatcher,
        require_read_only: bool,
        reject_destructive: bool,
        require_destructive: bool,
    },
}

impl RuleMatcher {
    #[must_use]
    pub fn matches(&self, target: &RequestTarget) -> bool {
        match (self, target) {
            (
                Self::Http {
                    route: r_match,
                    methods,
                    path_prefix,
                },
                RequestTarget::Http {
                    route,
                    method,
                    path,
                },
            ) => {
                r_match.matches(route)
                    && methods.matches(*method)
                    && path.matches_prefix(path_prefix)
            }
            (
                Self::McpTool {
                    route: r_match,
                    tool: t_match,
                    require_read_only,
                    reject_destructive,
                    require_destructive,
                },
                RequestTarget::McpTool {
                    route,
                    tool,
                    annotations,
                },
            ) => {
                if !r_match.matches(route) || !t_match.matches(tool) {
                    return false;
                }
                if *require_read_only && annotations.read_only_hint != Some(true) {
                    return false;
                }
                if *reject_destructive && annotations.destructive_hint == Some(true) {
                    return false;
                }
                if *require_destructive && annotations.destructive_hint != Some(true) {
                    return false;
                }
                true
            }
            _ => false,
        }
    }
}

/// Single policy rule binding a matcher to a verdict.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicyRule {
    pub matcher: RuleMatcher,
    pub verdict: Verdict,
}

/// A single self-contained policy layer (e.g., user, bot, repo, or org).
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicyLayer {
    pub rules: Vec<PolicyRule>,
    pub blocked_tools: BTreeSet<ToolId>,
    pub needs: BTreeSet<String>,
    pub max_budget_micros: Option<u64>,
    pub allow_unpriced: bool,
    /// Rules on the arguments of calls the layer would otherwise let through.
    pub argument_rules: BTreeSet<ArgumentRule>,
}

impl PolicyLayer {
    /// Evaluates this single layer against a request target and context.
    ///
    /// Precedence (fail-closed, monotonically consistent with `Allow < Gate < Deny < Hide`):
    /// 1. `blocked_tools` or a matching `Hide` rule -> `Hide`
    /// 2. Unsatisfied `need` -> `Deny(UnsatisfiedNeed)`
    /// 3. Matching rules: `Deny` > `Gate` > `Allow`
    /// 4. No matching rule -> `Deny(DefaultDeny)`
    #[must_use]
    pub fn evaluate(&self, target: &RequestTarget, ctx: &EvalContext) -> Evaluation {
        if let RequestTarget::McpTool { route, tool, .. } = target {
            let id = ToolId::new(route.clone(), tool.clone());
            if self.blocked_tools.contains(&id) {
                return Evaluation {
                    verdict: Verdict::Hide,
                    reason: DecisionReason::BlockedTool,
                };
            }
        }

        let mut matched: Option<Verdict> = None;
        for rule in &self.rules {
            if rule.matcher.matches(target) {
                matched = Some(match matched {
                    Some(prev) => prev.intersect(rule.verdict),
                    None => rule.verdict,
                });
            }
        }

        if matched == Some(Verdict::Hide) {
            return Evaluation {
                verdict: Verdict::Hide,
                reason: DecisionReason::RuleMatch,
            };
        }

        for need in &self.needs {
            if !ctx.satisfied_needs.contains(need) {
                return Evaluation {
                    verdict: Verdict::Deny,
                    reason: DecisionReason::UnsatisfiedNeed,
                };
            }
        }

        match matched {
            Some(verdict) => Evaluation {
                verdict,
                reason: DecisionReason::RuleMatch,
            },
            None => Evaluation {
                verdict: Verdict::Deny,
                reason: DecisionReason::DefaultDeny,
            },
        }
    }
}

/// Runtime facts supplied to pure policy evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvalContext {
    pub satisfied_needs: BTreeSet<String>,
}

/// Why a verdict was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecisionReason {
    RuleMatch,
    BlockedTool,
    UnsatisfiedNeed,
    DefaultDeny,
}

/// Outcome of evaluating a [`Policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Evaluation {
    pub verdict: Verdict,
    pub reason: DecisionReason,
}

/// Composable policy supporting exact, order-independent OBO intersection (`bot ∩ user`).
///
/// Stored as a canonical set of [`PolicyLayer`]s so `Policy::intersect` is
/// algebraically commutative, associative, idempotent, and monotonically narrowing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    layers: BTreeSet<PolicyLayer>,
}

impl Policy {
    /// Wraps a single policy layer.
    #[must_use]
    pub fn from_layer(mut layer: PolicyLayer) -> Self {
        layer.rules.sort();
        layer.rules.dedup();
        let mut layers = BTreeSet::new();
        layers.insert(layer);
        Self { layers }
    }

    /// Empty fail-closed policy (denies everything).
    #[must_use]
    pub const fn deny_all() -> Self {
        Self {
            layers: BTreeSet::new(),
        }
    }

    /// Computes `self ∩ other` (e.g., `bot ∩ user` or `org ∩ repo`).
    ///
    /// The intersected policy can never be more permissive than either input.
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        let mut layers = self.layers.clone();
        for layer in &other.layers {
            layers.insert(layer.clone());
        }
        Self { layers }
    }

    /// The first argument rule, in any layer, that `frame` breaks.
    #[must_use]
    pub fn argument_violation(&self, frame: &RequestFrame<'_>) -> Option<ArgumentViolation> {
        self.layers
            .iter()
            .flat_map(|layer| &layer.argument_rules)
            .find(|rule| !rule.permits(frame))
            .map(ArgumentRule::violation)
    }

    /// Evaluates the composed policy fail-closed across all layers.
    ///
    /// This judges a target, for tool lists too, so it does not see argument
    /// rules. [`crate::authorize_hop`] applies them to a call.
    #[must_use]
    pub fn evaluate(&self, target: &RequestTarget, ctx: &EvalContext) -> Evaluation {
        if self.layers.is_empty() {
            return Evaluation {
                verdict: Verdict::Deny,
                reason: DecisionReason::DefaultDeny,
            };
        }

        let mut combined: Option<Evaluation> = None;
        for layer in &self.layers {
            let eval = layer.evaluate(target, ctx);
            let next = match combined {
                None => eval,
                Some(prev) => {
                    let merged = combine_evaluations(prev, eval);
                    debug_assert!(
                        (merged.verdict as u8) >= (prev.verdict as u8)
                            && (merged.verdict as u8) >= (eval.verdict as u8),
                        "policy layer composition must be monotonically restrictive"
                    );
                    merged
                }
            };
            combined = Some(next);
        }

        combined.unwrap_or(Evaluation {
            verdict: Verdict::Deny,
            reason: DecisionReason::DefaultDeny,
        })
    }

    /// Effective budget cap across all layers (`min()` over present caps).
    #[must_use]
    pub fn max_budget_micros(&self) -> Option<u64> {
        self.layers.iter().filter_map(|l| l.max_budget_micros).min()
    }

    /// Returns `true` only if every layer explicitly allows unpriced models.
    #[must_use]
    pub fn allow_unpriced(&self) -> bool {
        !self.layers.is_empty() && self.layers.iter().all(|l| l.allow_unpriced)
    }

    /// Deterministic 32-byte BLAKE3 content hash for content-addressed `policies`.
    #[must_use]
    pub fn content_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        // A policy without argument rules keeps the hash it always had.
        let v2 = self.layers.iter().any(|l| !l.argument_rules.is_empty());
        hasher.update(if v2 {
            b"latch-policy-v2\0"
        } else {
            b"latch-policy-v1\0"
        });
        hasher.update(&(self.layers.len() as u64).to_le_bytes());
        for layer in &self.layers {
            hash_layer(&mut hasher, layer);
            if v2 {
                hash_argument_rules(&mut hasher, &layer.argument_rules);
            }
        }
        *hasher.finalize().as_bytes()
    }
}

/// Computes `min(a, b)` where `None` represents no additional cap.
#[must_use]
pub const fn min_budget_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if x < y { x } else { y }),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn hash_layer(h: &mut blake3::Hasher, layer: &PolicyLayer) {
    h.update(&(layer.rules.len() as u64).to_le_bytes());
    for rule in &layer.rules {
        h.update(&[rule.verdict as u8]);
        hash_matcher(h, &rule.matcher);
    }
    h.update(&(layer.blocked_tools.len() as u64).to_le_bytes());
    for blocked in &layer.blocked_tools {
        hash_len_str(h, &blocked.wire_name());
    }
    h.update(&(layer.needs.len() as u64).to_le_bytes());
    for need in &layer.needs {
        hash_len_str(h, need);
    }
    match layer.max_budget_micros {
        Some(v) => {
            h.update(&[1u8]);
            h.update(&v.to_le_bytes());
        }
        None => {
            h.update(&[0u8]);
        }
    }
    h.update(&[u8::from(layer.allow_unpriced)]);
}

fn hash_matcher(h: &mut blake3::Hasher, matcher: &RuleMatcher) {
    match matcher {
        RuleMatcher::Http {
            route,
            methods,
            path_prefix,
        } => {
            h.update(&[1u8]);
            hash_route_matcher(h, route);
            match methods {
                MethodMatcher::Any => {
                    h.update(&[0u8]);
                }
                MethodMatcher::OneOf(set) => {
                    h.update(&[1u8]);
                    h.update(&(set.len() as u64).to_le_bytes());
                    for m in set {
                        hash_len_str(h, m.as_str());
                    }
                }
            }
            hash_len_str(h, path_prefix.as_str());
        }
        RuleMatcher::McpTool {
            route,
            tool,
            require_read_only,
            reject_destructive,
            require_destructive,
        } => {
            h.update(&[2u8]);
            hash_route_matcher(h, route);
            match tool {
                ToolMatcher::Any => {
                    h.update(&[0u8]);
                }
                ToolMatcher::Exact(t) => {
                    h.update(&[1u8]);
                    hash_len_str(h, t.as_str());
                }
                ToolMatcher::Prefix(p) => {
                    h.update(&[2u8]);
                    hash_len_str(h, p);
                }
            }
            h.update(&[
                u8::from(*require_read_only),
                u8::from(*reject_destructive),
                u8::from(*require_destructive),
            ]);
        }
    }
}

fn hash_argument_rules(h: &mut blake3::Hasher, rules: &BTreeSet<ArgumentRule>) {
    h.update(&(rules.len() as u64).to_le_bytes());
    for rule in rules {
        hash_len_str(h, &rule.name);
        hash_matcher(h, &rule.matcher);
        h.update(&(rule.argument.len() as u64).to_le_bytes());
        for name in &rule.argument {
            hash_len_str(h, name);
        }
        match &rule.check {
            ArgumentCheck::OneOf(values) => {
                h.update(&[1u8]);
                h.update(&(values.len() as u64).to_le_bytes());
                for value in values {
                    match value {
                        ArgumentValue::Text(v) => {
                            h.update(&[1u8]);
                            hash_len_str(h, v);
                        }
                        ArgumentValue::Integer(v) => {
                            h.update(&[2u8]);
                            h.update(&v.to_le_bytes());
                        }
                        ArgumentValue::Boolean(v) => {
                            h.update(&[3u8, u8::from(*v)]);
                        }
                    }
                }
            }
            ArgumentCheck::Matches(patterns) => {
                h.update(&[2u8]);
                h.update(&(patterns.len() as u64).to_le_bytes());
                for pattern in patterns {
                    hash_len_str(h, pattern.as_str());
                }
            }
        }
        h.update(&[u8::from(rule.optional)]);
    }
}

fn hash_route_matcher(h: &mut blake3::Hasher, matcher: &RouteMatcher) {
    match matcher {
        RouteMatcher::Any => {
            h.update(&[0u8]);
        }
        RouteMatcher::Exact(route) => {
            h.update(&[1u8]);
            hash_len_str(h, route.as_str());
        }
    }
}

fn hash_len_str(h: &mut blake3::Hasher, s: &str) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

const fn combine_evaluations(a: Evaluation, b: Evaluation) -> Evaluation {
    if (b.verdict as u8) > (a.verdict as u8) {
        b
    } else if (a.verdict as u8) > (b.verdict as u8) {
        a
    } else if matches!(
        b.reason,
        DecisionReason::UnsatisfiedNeed | DecisionReason::BlockedTool
    ) {
        b
    } else {
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hide_strictly_dominates_unsatisfied_need_in_intersection() {
        let need_policy = Policy::from_layer(PolicyLayer {
            needs: BTreeSet::from(["env_b".to_owned()]),
            ..PolicyLayer::default()
        });
        let hide_policy = Policy::from_layer(PolicyLayer {
            rules: vec![PolicyRule {
                matcher: RuleMatcher::McpTool {
                    route: RouteMatcher::Any,
                    tool: ToolMatcher::Any,
                    require_read_only: false,
                    reject_destructive: false,
                    require_destructive: false,
                },
                verdict: Verdict::Hide,
            }],
            ..PolicyLayer::default()
        });
        let target = RequestTarget::McpTool {
            route: RouteKey::parse("vertex").unwrap(),
            tool: ToolName::parse("list").unwrap(),
            annotations: ToolAnnotations::default(),
        };
        let combined = need_policy.intersect(&hide_policy);
        assert_eq!(
            combined.evaluate(&target, &EvalContext::default()).verdict,
            Verdict::Hide
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_verdict() -> Verdict {
        match kani::any::<u8>() % 4 {
            0 => Verdict::Allow,
            1 => Verdict::Gate,
            2 => Verdict::Deny,
            _ => Verdict::Hide,
        }
    }

    #[kani::proof]
    fn verify_combine_evaluations_monotonic_and_commutative_verdict() {
        let va = any_verdict();
        let vb = any_verdict();
        let ea = Evaluation {
            verdict: va,
            reason: DecisionReason::RuleMatch,
        };
        let eb = Evaluation {
            verdict: vb,
            reason: DecisionReason::RuleMatch,
        };
        let ab = combine_evaluations(ea, eb);
        let ba = combine_evaluations(eb, ea);
        assert_eq!(ab.verdict, ba.verdict);
        assert!((ab.verdict as u8) >= (va as u8));
        assert!((ab.verdict as u8) >= (vb as u8));
    }
}
