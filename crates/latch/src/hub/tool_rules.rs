//! What a push does to a Hub's route, and whether the Hub knows every rule on its tools.
//!
//! An older version sends only a route's blocked tools, and says nothing of its other rules. So
//! the Hub sends no tool calls to such a route until someone says what its rules are.

use std::collections::{BTreeMap, HashMap};

use http::StatusCode;
use latch_kernel::brand::APP_NAME;
use serde::Serialize;

use crate::config::{RouteConfig, UserConfig};
use crate::hub::config::{HubConfig, HubRouteConfig};
use crate::hub::custody_sync::{HubCustodyPushRequest, PushRouteSpec};
use crate::pipe::tool_calls::{Care, Refused};
use crate::tool_rules::ToolRules;

impl HubRouteConfig {
    fn is_mcp(&self) -> bool {
        crate::tool_rules::is_mcp(self.mcp, &self.kind, &self.url)
    }

    /// The rules on this route's tools.
    pub(crate) fn tool_rules(&self) -> ToolRules {
        ToolRules {
            blocked_tools: self.blocked_tools.clone(),
            gate_tools: self.gate_tools.clone(),
            ungated_operations: self.ungated_operations.clone(),
            ungated_listing: self.ungated_listing.clone(),
            ungated_limits: self.ungated_limits.clone(),
            allow_destructive: self.allow_destructive,
            require_env: self.require_env.clone(),
            argument_rules: self.argument_rules.clone(),
            unknown: BTreeMap::new(),
        }
    }
}

/// How closely requests to a route are read for tool calls.
pub(super) fn care(route: &HubRouteConfig) -> Care {
    if route.is_mcp() || route.tool_rules().name_tools() {
        Care::Strict
    } else {
        Care::Plain
    }
}

/// Refuses a tool call on a route whose rules this Hub may not have.
pub(super) fn check_known(route: &HubRouteConfig) -> Result<(), Refused> {
    if route.tool_rules_complete {
        return Ok(());
    }
    let key = &route.key;
    Err((
        StatusCode::FORBIDDEN,
        format!(
            "the hub may not have every tool rule of '{key}', so it sends no tool calls there. Push '{key}' again with a version of {APP_NAME} after 0.4.0. If no laptop has that route, as after `{APP_NAME} add --hub`, check its rules in hub.toml and add this line below key = \"{key}\": tool_rules_complete = true"
        ),
    ))
}

/// The routes [`check_known`] refuses.
pub(super) fn not_known(cfg: &HubConfig) -> Vec<String> {
    let routes = cfg.routes.iter().filter(|r| !r.tool_rules_complete);
    routes.map(|r| r.key.clone()).collect()
}

/// The route as `spec` alone says it is.
pub(super) fn pushed(spec: &PushRouteSpec) -> HubRouteConfig {
    let rules = spec.tool_rules.clone().unwrap_or_default();
    let mut blocked_tools = spec.blocked_tools.clone();
    add_missing(&mut blocked_tools, &rules.blocked_tools);
    HubRouteConfig {
        key: spec.key.clone(),
        kind: spec.kind.clone(),
        url: spec.url.clone(),
        mcp: spec.mcp,
        auth_header: spec.auth_header.clone(),
        auth_prefix: spec.auth_prefix.clone(),
        secret_env: None,
        budget_micros: spec.budget_micros,
        allow_methods: Vec::new(),
        gate_methods: Vec::new(),
        blocked_tools,
        gate_tools: rules.gate_tools,
        ungated_operations: rules.ungated_operations,
        ungated_listing: rules.ungated_listing,
        ungated_limits: rules.ungated_limits,
        allow_destructive: rules.allow_destructive,
        require_env: rules.require_env,
        // A sender with no config of its own for a route knows of no rule to lose.
        tool_rules_complete: rules.unknown.is_empty()
            && (spec.tool_rules.is_some() || spec.tool_rules_unchanged),
        allow_unpriced: spec.allow_unpriced,
        allow_loopback: spec.allow_loopback,
        github_app: None,
        oidc_exchange: None,
        argument_rules: rules.argument_rules,
    }
}

/// Refuses a push with a rule that has the name of another one: neither may be lost.
pub(super) fn check_names(cfg: &HubConfig, pushed: &[PushRouteSpec]) -> Result<(), Refused> {
    for spec in pushed {
        let here = cfg.route(&spec.key).map_or(&[][..], |r| &r.argument_rules);
        let sent = spec
            .tool_rules
            .as_ref()
            .map_or(&[][..], |r| &r.argument_rules);
        for (i, rule) in sent.iter().enumerate() {
            let mut others = here.iter().chain(&sent[..i]);
            if others.any(|other| other.name == rule.name && other != rule) {
                let (key, name) = (&spec.key, &rule.name);
                let why = format!(
                    "'{key}' has another argument rule named '{name}' on the hub, so nothing was changed. Give one of them a new name, or make them the same, then push again"
                );
                return Err((StatusCode::CONFLICT, why));
            }
        }
    }
    Ok(())
}

/// The Hub's route with what a push carries in it. The rest stays the Hub's.
pub(super) fn merge(prev: &HubRouteConfig, spec: &PushRouteSpec) -> HubRouteConfig {
    let out = HubRouteConfig {
        kind: spec.kind.clone(),
        url: spec.url.clone(),
        auth_header: spec
            .auth_header
            .clone()
            .or_else(|| prev.auth_header.clone()),
        auth_prefix: spec
            .auth_prefix
            .clone()
            .or_else(|| prev.auth_prefix.clone()),
        budget_micros: spec.budget_micros.or(prev.budget_micros),
        allow_unpriced: spec.allow_unpriced || prev.allow_unpriced,
        allow_loopback: spec.allow_loopback || prev.allow_loopback,
        ..prev.clone()
    };
    with_rules(out, spec, true)
}

/// The Hub's route with only the rules of a push, where the Hub keeps its own credential and so
/// its own URL. `late` is a push that was called off or answered before.
pub(super) fn rules_only(
    prev: &HubRouteConfig,
    spec: &PushRouteSpec,
    late: bool,
) -> HubRouteConfig {
    with_rules(prev.clone(), spec, !late && spec.url == prev.url)
}

/// Adds the rules of a push to `out`.
///
/// A push never takes a rule away that holds calls back: the Hub's operator may have added it.
/// What lets calls through is the sender's to say, if it says anything and `frees`, which needs
/// the push to be for the route as it is here.
fn with_rules(mut out: HubRouteConfig, spec: &PushRouteSpec, frees: bool) -> HubRouteConfig {
    let new = pushed(spec);
    add_missing(&mut out.blocked_tools, &new.blocked_tools);
    add_missing(&mut out.gate_tools, &new.gate_tools);
    add_missing(&mut out.require_env, &new.require_env);
    for rule in new.argument_rules {
        if !out.argument_rules.iter().any(|old| old.name == rule.name) {
            out.argument_rules.push(rule);
        }
    }
    if out.mcp != Some(true) && (frees || new.mcp == Some(true)) {
        out.mcp = new.mcp.or(out.mcp);
    }
    if frees && spec.tool_rules.is_some() {
        out.ungated_operations = new.ungated_operations;
        out.ungated_listing = new.ungated_listing;
        out.ungated_limits = new.ungated_limits;
        out.allow_destructive = new.allow_destructive;
    }
    if !spec.tool_rules_unchanged && (frees || !new.tool_rules_complete) {
        out.tool_rules_complete = new.tool_rules_complete;
    }
    out
}

fn add_missing(to: &mut Vec<String>, from: &[String]) {
    for item in from {
        if !to.contains(item) {
            to.push(item.clone());
        }
    }
}

pub(super) fn differs(a: &HubRouteConfig, b: &HubRouteConfig) -> bool {
    fn json(route: &impl Serialize) -> Option<serde_json::Value> {
        serde_json::to_value(route).ok()
    }
    json(a) != json(b)
}

/// Gives `spec` the rules this laptop has for its route. Without the route in its config, the
/// laptop knows of none, and the Hub keeps its own.
pub(super) fn add_rules(spec: &mut PushRouteSpec, cfg: &UserConfig) {
    let route = cfg.routes.get(&spec.key);
    spec.mcp = spec.mcp.or(route.and_then(|route| route.mcp));
    spec.tool_rules = route.map(|route| route.tool_rules());
    spec.tool_rules_unchanged = spec.tool_rules.is_none();
    if let Some(rules) = &spec.tool_rules {
        add_missing(&mut spec.blocked_tools, &rules.blocked_tools);
    }
}

/// Whether a push has a rule that an older Hub would drop, or not hold a raw call to.
pub(super) fn ruled(spec: &PushRouteSpec) -> bool {
    spec.tool_rules.as_ref().is_some_and(|rules| {
        rules.name_tools() || !rules.require_env.is_empty() || !rules.argument_rules.is_empty()
    })
}

/// A dry run of a push of `routes`, each with its URL and whether a credential comes with it. That
/// is not in it. Only routes with rules are, unless `moves` a login.
pub(super) fn rehearsal<'r>(
    cfg: &UserConfig,
    routes: impl Iterator<Item = (&'r str, &'r str, bool)>,
    moves: bool,
) -> Option<HubCustodyPushRequest> {
    let specs = routes.filter_map(|(key, url, credential)| {
        let loopback = cfg
            .routes
            .get(key)
            .is_some_and(RouteConfig::allows_loopback);
        let kind = if credential { "api-key" } else { "none" };
        let spec = serde_json::json!({"key": key, "url": url, "allow_loopback": loopback,
            "credential_kind": kind});
        let mut spec = serde_json::from_value(spec).ok()?;
        add_rules(&mut spec, cfg);
        Some(spec)
    });
    let routes: Vec<_> = specs.filter(|spec| moves || ruled(spec)).collect();
    (!routes.is_empty()).then(|| HubCustodyPushRequest {
        dry_run: true,
        routes,
        cancel: Vec::new(),
        replaces: HashMap::new(),
        no_replace: false,
    })
}

#[cfg(test)]
#[path = "tool_rules_tests.rs"]
mod tests;
