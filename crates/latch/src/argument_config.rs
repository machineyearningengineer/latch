//! Argument rules as a config file writes them (PLAN L9).

use std::collections::BTreeSet;

use latch_kernel::{
    ArgumentCheck, ArgumentPattern, ArgumentRule, ArgumentValue, CanonicalPath, HttpMethod,
    MethodMatcher, RouteKey, RouteMatcher, RuleMatcher,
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

/// One rule on a query parameter of a route's HTTP requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryRuleConfig {
    /// Named in the refusal.
    pub name: String,
    /// The path the rule covers, with everything below it. Default: all.
    #[serde(default = "root_path")]
    pub path: String,
    /// The methods it covers. Default: all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// The query parameter.
    pub argument: String,
    /// Exact values it may have.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<AllowedValue>,
    /// Or patterns it may match (see [`ArgumentPattern`]).
    #[serde(default, rename = "match", skip_serializing_if = "Vec::is_empty")]
    pub matches: Vec<String>,
    /// Lets a request leave it out.
    #[serde(default)]
    pub optional: bool,
}

fn root_path() -> String {
    "/".to_owned()
}

impl QueryRuleConfig {
    /// The kernel's rule, or what is wrong with this one.
    pub fn compile(&self, route: &RouteKey) -> Result<ArgumentRule, String> {
        let bad = |what: String| format!("argument rule '{}': {what}", self.name);
        if self.name.trim().is_empty() {
            return Err("an argument rule has no name".to_owned());
        }
        if self.argument.is_empty() {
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
        let methods = if self.methods.is_empty() {
            MethodMatcher::Any
        } else {
            MethodMatcher::OneOf(
                self.methods
                    .iter()
                    .map(|m| HttpMethod::parse(m).map_err(|e| bad(format!("'{m}': {e}"))))
                    .collect::<Result<_, _>>()?,
            )
        };
        Ok(ArgumentRule {
            name: self.name.clone(),
            matcher: RuleMatcher::Http {
                route: RouteMatcher::Exact(route.clone()),
                methods,
                path_prefix: CanonicalPath::parse(&self.path)
                    .map_err(|e| bad(format!("path '{}': {e}", self.path)))?,
            },
            argument: vec![self.argument.clone()],
            check,
            optional: self.optional,
        })
    }
}

/// Every rule of a route, or the first thing wrong with one. Two rules may not
/// share a name, since a refusal gives only that.
pub fn compile_query_rules(
    route: &RouteKey,
    rules: &[QueryRuleConfig],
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

/// Refuses every HTTP request on `route`: what a rule that does not compile
/// becomes, should one get past the checks on loading.
#[must_use]
pub fn refuse_route(route: &RouteKey) -> ArgumentRule {
    ArgumentRule {
        name: "invalid argument rule".to_owned(),
        matcher: RuleMatcher::Http {
            route: RouteMatcher::Exact(route.clone()),
            methods: MethodMatcher::Any,
            path_prefix: CanonicalPath::root(),
        },
        argument: Vec::new(),
        check: ArgumentCheck::OneOf(BTreeSet::new()),
        optional: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(toml: &str) -> Result<ArgumentRule, String> {
        toml::from_str::<QueryRuleConfig>(toml)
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
                "name='r'\nargument='e'\nallow=['x']\ntool='deploy'",
                "unknown field",
            ),
            ("name='r'\nargument='e'\nallow=[1.5]", "allow"),
        ] {
            let err = compile(toml).expect_err(toml);
            assert!(err.contains(why), "{toml}: {err}");
        }
    }
}
