//! Argument rules as a config file writes them (PLAN L9).

use std::collections::BTreeSet;

use latch_kernel::{
    ArgumentCheck, ArgumentPattern, ArgumentRule, ArgumentValue, CanonicalPath, HttpMethod,
    MethodMatcher, RouteKey, RouteMatcher, RuleMatcher, ToolMatcher, ToolName,
};
use serde::{Deserialize, Serialize};

/// An allowed value: text, a whole number or a boolean.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AllowedValue {
    Boolean(bool),
    Integer(i64),
    Text(String),
}

impl From<&AllowedValue> for ArgumentValue {
    fn from(value: &AllowedValue) -> Self {
        match value {
            AllowedValue::Boolean(v) => Self::Boolean(*v),
            AllowedValue::Integer(v) => Self::Integer(*v),
            AllowedValue::Text(v) => Self::Text(v.clone()),
        }
    }
}

/// The argument a rule reads: a name, or the names leading to a nested one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ArgumentName {
    One(String),
    Path(Vec<String>),
}

impl ArgumentName {
    fn path(&self) -> &[String] {
        match self {
            Self::One(name) => std::slice::from_ref(name),
            Self::Path(names) => names,
        }
    }
}

/// One rule on an argument of an MCP tool (`tool`), or without `tool` on a
/// query parameter of HTTP requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgumentRuleConfig {
    /// Named in the refusal.
    pub name: String,
    /// The MCP tool the rule covers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// HTTP: the path it covers, with everything below it. Default: all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// HTTP: the methods it covers. Default: all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    pub argument: ArgumentName,
    /// Exact values it may have.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<AllowedValue>,
    /// Or patterns it may match (see [`ArgumentPattern`]).
    #[serde(default, rename = "match", skip_serializing_if = "Vec::is_empty")]
    pub matches: Vec<String>,
    /// Lets a call leave it out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub optional: bool,
}

impl ArgumentRuleConfig {
    /// The kernel's rule, or what is wrong with this one.
    pub fn compile(&self, route: &RouteKey) -> Result<ArgumentRule, String> {
        let bad = |what: String| format!("argument rule '{}': {what}", self.name);
        if self.name.trim().is_empty() {
            return Err("an argument rule has no name".to_owned());
        }
        let argument = self.argument.path().to_vec();
        if argument.is_empty() || argument.iter().any(String::is_empty) {
            return Err(bad("argument is empty".to_owned()));
        }
        let check = match (self.allow.is_empty(), self.matches.is_empty()) {
            (false, true) => ArgumentCheck::OneOf(self.allow.iter().map(Into::into).collect()),
            (true, false) => ArgumentCheck::Matches(
                self.matches
                    .iter()
                    .map(|p| ArgumentPattern::parse(p).map_err(|e| bad(format!("'{p}': {e}"))))
                    .collect::<Result<_, _>>()?,
            ),
            _ => return Err(bad("set either allow or match".to_owned())),
        };
        let matcher = if let Some(tool) = &self.tool {
            if self.path.is_some() || !self.methods.is_empty() {
                return Err(bad(
                    "path and methods are for rules without a tool".to_owned()
                ));
            }
            RuleMatcher::McpTool {
                route: RouteMatcher::Exact(route.clone()),
                tool: ToolMatcher::Exact(
                    ToolName::parse(tool).map_err(|e| bad(format!("tool '{tool}': {e}")))?,
                ),
                require_read_only: false,
                reject_destructive: false,
                require_destructive: false,
            }
        } else {
            if argument.len() > 1 {
                return Err(bad(
                    "a query parameter has one name; set tool for an MCP tool".into(),
                ));
            }
            self.http_matcher(route).map_err(bad)?
        };
        Ok(ArgumentRule {
            name: self.name.clone(),
            matcher,
            argument,
            check,
            optional: self.optional,
        })
    }

    fn http_matcher(&self, route: &RouteKey) -> Result<RuleMatcher, String> {
        let methods = self
            .methods
            .iter()
            .map(|m| HttpMethod::parse(m).map_err(|e| format!("'{m}': {e}")))
            .collect::<Result<BTreeSet<_>, _>>()?;
        Ok(RuleMatcher::Http {
            route: RouteMatcher::Exact(route.clone()),
            methods: if methods.is_empty() {
                MethodMatcher::Any
            } else {
                MethodMatcher::OneOf(methods)
            },
            path_prefix: match &self.path {
                Some(path) => {
                    CanonicalPath::parse(path).map_err(|e| format!("path '{path}': {e}"))?
                }
                None => CanonicalPath::root(),
            },
        })
    }
}

/// Every rule of a route, or the first thing wrong with one. Two rules may not
/// share a name, since a refusal gives only that.
pub fn compile_rules(
    route: &RouteKey,
    rules: &[ArgumentRuleConfig],
) -> Result<BTreeSet<ArgumentRule>, String> {
    let mut names = BTreeSet::new();
    rules
        .iter()
        .map(|rule| {
            if !names.insert(rule.name.as_str()) {
                return Err(format!("two argument rules are named '{}'", rule.name));
            }
            rule.compile(route)
        })
        .collect()
}

/// [`compile_rules`] for policy: should a bad rule get past the checks on
/// loading, the route refuses every call.
#[must_use]
pub fn rules_or_refusal(route: &RouteKey, rules: &[ArgumentRuleConfig]) -> BTreeSet<ArgumentRule> {
    compile_rules(route, rules).unwrap_or_else(|_| refuse_route(route))
}

/// One rule for HTTP and one for MCP that nothing passes.
fn refuse_route(route: &RouteKey) -> BTreeSet<ArgumentRule> {
    let route = || RouteMatcher::Exact(route.clone());
    [
        RuleMatcher::Http {
            route: route(),
            methods: MethodMatcher::Any,
            path_prefix: CanonicalPath::root(),
        },
        RuleMatcher::McpTool {
            route: route(),
            tool: ToolMatcher::Any,
            require_read_only: false,
            reject_destructive: false,
            require_destructive: false,
        },
    ]
    .map(|matcher| ArgumentRule {
        name: "invalid argument rule".to_owned(),
        matcher,
        argument: Vec::new(),
        check: ArgumentCheck::OneOf(BTreeSet::new()),
        optional: false,
    })
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(toml: &str) -> Result<ArgumentRule, String> {
        toml::from_str::<ArgumentRuleConfig>(toml)
            .map_err(|e| e.to_string())?
            .compile(&RouteKey::parse("ci").unwrap())
    }

    #[test]
    fn a_rule_reads_values_of_each_type() {
        let rule = compile("name='r'\nargument='env'\nallow=['test', 5, true]").unwrap();
        let ArgumentCheck::OneOf(values) = rule.check else {
            panic!("expected values");
        };
        assert_eq!(
            values,
            BTreeSet::from([
                ArgumentValue::Text("test".to_owned()),
                ArgumentValue::Integer(5),
                ArgumentValue::Boolean(true),
            ])
        );
        assert!(!rule.optional);
    }

    #[test]
    fn a_rule_that_cannot_be_applied_is_an_error() {
        for (toml, why) in [
            ("name=''\nargument='e'\nallow=['x']", "no name"),
            ("name='r'\nargument=''\nallow=['x']", "argument is empty"),
            ("name='r'\nargument='e'", "either allow or match"),
            ("name='r'\nargument='e'\nallow=[]", "either allow or match"),
            (
                "name='r'\nargument='e'\nallow=['x']\nmatch=['y']",
                "either allow or match",
            ),
            ("name='r'\nargument='e'\nmatch=['a***']", "'a***'"),
            (
                "name='r'\nargument='e'\nallow=['x']\nmethods=['FETCH ME']",
                "'FETCH ME'",
            ),
            (
                "name='r'\nargument='e'\nallow=['x']\npath='deploy'",
                "path 'deploy'",
            ),
            (
                "name='r'
argument='e'
allow=['x']
tol='deploy'",
                "unknown field",
            ),
            (
                "name='r'
argument='e'
allow=['x']
tool='a b'",
                "tool 'a b'",
            ),
            (
                "name='r'
argument='e'
allow=['x']
tool='t'
path='/x'",
                "without a tool",
            ),
            (
                "name='r'
argument=['a','b']
allow=['x']",
                "one name",
            ),
            (
                "name='r'
argument=[]
tool='t'
allow=['x']",
                "argument is empty",
            ),
            ("name='r'\nargument='e'\nallow=[1.5]", "allow"),
        ] {
            let err = compile(toml).expect_err(toml);
            assert!(err.contains(why), "{toml}: {err}");
        }
    }

    #[test]
    fn a_rule_that_slipped_past_loading_refuses_the_route() {
        let route = RouteKey::parse("ci").unwrap();
        let bad: ArgumentRuleConfig = toml::from_str("name='r'\nargument='e'").unwrap();
        let rules = rules_or_refusal(&route, &[bad]);
        assert_eq!(rules.len(), 2, "one for HTTP, one for MCP");
        let target = latch_kernel::RequestTarget::McpTool {
            route,
            tool: ToolName::parse("read").unwrap(),
            annotations: latch_kernel::ToolAnnotations::default(),
        };
        let frame = latch_kernel::RequestFrame::new(target, b"{}");
        assert!(!rules.iter().all(|r| r.permits(&frame)));
    }
}
