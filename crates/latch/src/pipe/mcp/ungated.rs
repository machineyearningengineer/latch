//! Rolling counts of ungated calls, so a cap can send a runaway caller back to the gate.
//!
//! Counts live in memory: a daemon restart starts every window afresh.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use latch_kernel::{Policy, RouteKey};
use serde_json::Value;

use crate::config::CallCap;
use crate::tool_rules::ToolRules;

const MINUTE: Duration = Duration::from_secs(60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Default)]
pub(crate) struct UngatedCalls(Mutex<HashMap<(String, String), VecDeque<Instant>>>);

impl UngatedCalls {
    /// This call's policy: its ungated exemption holds only while the tool's caps allow.
    pub(crate) fn policy(
        &self,
        rules: &ToolRules,
        route_key: &RouteKey,
        route: &str,
        tool: &str,
        arguments: &Value,
    ) -> Policy {
        let ungated = rules.ungated(tool, arguments)
            && self.take(route, tool, rules.ungated_limits.get(tool), Instant::now());
        rules.compile_policy(route_key, ungated.then_some(tool))
    }

    /// Records one ungated call and returns true, or returns false when a cap is spent.
    pub(crate) fn take(
        &self,
        route: &str,
        tool: &str,
        cap: Option<&CallCap>,
        now: Instant,
    ) -> bool {
        let Some(cap) = cap else {
            return true;
        };
        let mut all = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let calls = all.entry((route.to_owned(), tool.to_owned())).or_default();
        while calls.front().is_some_and(|t| now.duration_since(*t) >= DAY) {
            calls.pop_front();
        }
        let last_minute = calls
            .iter()
            .rev()
            .take_while(|t| now.duration_since(**t) < MINUTE)
            .count();
        let spent = |limit: Option<u32>, used: usize| {
            limit.is_some_and(|l| used >= usize::try_from(l).unwrap_or(usize::MAX))
        };
        if spent(cap.per_minute, last_minute) || spent(cap.per_day, calls.len()) {
            return false;
        }
        calls.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_fall_back_to_the_gate_and_recover() {
        let calls = UngatedCalls::default();
        let cap = CallCap {
            per_minute: Some(2),
            per_day: Some(3),
        };
        let t = Instant::now();
        assert!(calls.take("r", "exa", Some(&cap), t));
        assert!(calls.take("r", "exa", Some(&cap), t));
        assert!(!calls.take("r", "exa", Some(&cap), t), "per-minute cap");
        assert!(calls.take("r", "other", Some(&cap), t), "caps are per tool");
        assert!(calls.take("r", "exa", None, t), "no cap, no limit");
        let later = t + MINUTE;
        assert!(calls.take("r", "exa", Some(&cap), later));
        assert!(!calls.take("r", "exa", Some(&cap), later), "per-day cap");
        assert!(
            calls.take("r", "exa", Some(&cap), t + DAY),
            "day rolls over"
        );
    }
}
