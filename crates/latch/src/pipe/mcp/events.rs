//! Upstream events (SEP-3415, PLAN L3): what a route's server offers, polled or streamed to one
//! agent session under its lease.
//!
//! latch keeps no events and no cursors. A cursor is the upstream's own: a stream that ends,
//! whatever the reason, is opened again by the agent from the last one it read, and the
//! upstream says with `truncated` if events were lost in between.
//!
//! To policy an event is a read-only tool of its route, named as the event with `_` for each
//! character a tool name may not have: `blocked_tools = ["browser_control"]` hides
//! `browser.control`. One that policy would gate is refused, as no approval covers a stream.

use std::time::{Duration, Instant};

use latch_kernel::{
    RequestFrame, RequestTarget, RouteKey, ToolAnnotations, ToolName, Verdict, authorize_hop,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::call::current_env_context;
use super::session::SessionGrant;
use super::stdio::{Asked, Heard, same_launch};
use super::{McpError, McpRouter};
use crate::config::RouteConfig;

pub(crate) const EVENTS_EXTENSION: &str = "io.modelcontextprotocol/events";

const INVALID_PARAMS: i64 = -32602;
const NOT_FOUND: i64 = -32023;
const FORBIDDEN: i64 = -32024;

/// Most event streams one agent session may have open.
pub(crate) const MAX_STREAMS: usize = 16;

/// How long one server may take to list its events.
const LIST_WAIT: Duration = Duration::from_secs(5);

/// How often an open stream checks that its session and route still allow it.
const RECHECK: Duration = Duration::from_secs(2);

/// The `error` of an `events/*` request, as JSON-RPC carries it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Refused {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl Refused {
    fn new(code: i64, message: &str) -> Self {
        Self {
            code,
            message: message.to_owned(),
            data: None,
        }
    }

    pub(crate) fn no_events() -> Self {
        Self::new(NOT_FOUND, "Unknown event: this route offers no events")
    }

    pub(crate) fn failed(why: &str) -> Self {
        Self::new(-32603, why)
    }

    pub(crate) fn too_many_streams() -> Self {
        Self {
            data: Some(json!({"limit": "subscriptions", "max": MAX_STREAMS})),
            ..Self::new(-32025, "too many event streams open")
        }
    }

    fn forbidden(why: &str) -> Self {
        Self::new(FORBIDDEN, why)
    }

    /// An upstream's own error, if it is one.
    fn upstream(error: &Value) -> Self {
        match (error["code"].as_i64(), error["message"].as_str()) {
            (Some(code), Some(message)) => Self {
                data: error.get("data").filter(|d| !d.is_null()).cloned(),
                ..Self::new(code, message)
            },
            _ => Self::failed("the server sent a malformed error"),
        }
    }
}

/// A `notifications/events/<kind>` for an open stream, without its `_meta`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventNote {
    pub kind: String,
    pub params: Value,
}

pub(crate) fn policy_name(event: &str) -> Option<ToolName> {
    let name: String = event
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '-' => c,
            _ => '_',
        })
        .collect();
    ToolName::parse(&name).ok()
}

fn target(route: &RouteKey, event: &str) -> Option<RequestTarget> {
    Some(RequestTarget::McpTool {
        route: route.clone(),
        tool: policy_name(event)?,
        annotations: ToolAnnotations {
            read_only_hint: Some(true),
            ..Default::default()
        },
    })
}

/// The members of `params` an upstream reads, under the event's own name. An agent's `_meta`
/// is dropped.
fn upstream_params(event: &str, params: &Value, keys: &[&str]) -> Value {
    let mut out = json!({ "name": event });
    for key in keys {
        if let Some(value) = params.get(*key) {
            out[*key] = value.clone();
        }
    }
    out
}

impl McpRouter {
    /// The events `route`'s server offers and policy lets an agent see, as it describes them.
    /// None if it offers none, cannot say in time, or is not a kept-alive stdio server.
    pub(crate) async fn list_events(&self, route: &str, session: Option<[u8; 16]>) -> Vec<Value> {
        if self.ensure_home(Some(route), None).await.is_err() {
            return Vec::new();
        }
        let Ok((cfg, _, revoked)) = self.route_snapshot(route, session).await else {
            return Vec::new();
        };
        let Ok(key) = RouteKey::parse(route) else {
            return Vec::new();
        };
        if cfg.kind != "stdio" {
            return Vec::new();
        }
        let listing = async {
            let mut asked = self
                .stdio_pool
                .ask_events(
                    route,
                    cfg.listed_for(session),
                    &cfg,
                    "events/list",
                    json!({}),
                    LIST_WAIT,
                    || None,
                )
                .await
                .ok()?;
            asked.reply().await?.ok()
        };
        let listing = super::unless_revoked(revoked, listing);
        let Ok(Some(Some(mut listed))) = tokio::time::timeout(LIST_WAIT, listing).await else {
            return Vec::new();
        };
        let Value::Array(mut events) = listed["events"].take() else {
            return Vec::new();
        };
        let policy = cfg.compile_policy(&key, None);
        let ctx = current_env_context(&cfg);
        events.retain(|event| {
            event["name"]
                .as_str()
                .and_then(|name| target(&key, name))
                .is_some_and(|t| policy.evaluate(&t, &ctx).verdict == Verdict::Allow)
        });
        events
    }

    /// Answers `events/poll` for `event` on the session's own process.
    pub(crate) async fn poll_events(
        &self,
        route: &str,
        event: &str,
        params: &Value,
        session: &SessionGrant,
    ) -> Result<Value, Refused> {
        let keys = ["arguments", "cursor", "maxAgeMs", "maxEvents"];
        let params = upstream_params(event, params, &keys);
        let (mut asked, cfg) = self
            .ask_event(route, event, "events/poll", params, session)
            .await?;
        let reply = tokio::time::timeout(cfg.silence(), asked.reply())
            .await
            .map_err(|_| Refused::failed("the server did not answer"))?
            .ok_or_else(|| Refused::failed("the server stopped"))?;
        // Revoked while the server answered: the events stay here.
        self.still_may_hear(route, event, &cfg, session).await?;
        let mut result = reply.map_err(|e| Refused::upstream(&e))?;
        let Some(events) = result["events"].as_array_mut() else {
            return Err(Refused::failed("the server sent a malformed reply"));
        };
        events.retain(|e| e["name"] == event);
        Ok(result)
    }

    /// Answers `events/stream` for `event` on the session's own process, sending each
    /// notification to `notes` until the stream ends. `Err` if it never opened. The caller
    /// closes it by dropping this, which cancels it upstream. `opening` is dropped once the
    /// server has been asked.
    pub(crate) async fn stream_events(
        &self,
        route: &str,
        event: &str,
        params: &Value,
        session: &SessionGrant,
        notes: mpsc::Sender<EventNote>,
        opening: impl Send,
    ) -> Result<(), Refused> {
        let start = Instant::now();
        let keys = ["arguments", "cursor", "maxAgeMs", "heartbeatMs"];
        let params = upstream_params(event, params, &keys);
        let opened = self
            .ask_event(route, event, "events/stream", params, session)
            .await;
        drop(opening);
        let (verdict, status) = match &opened {
            Ok(_) => (Verdict::Allow, 200),
            Err(e) if e.code == FORBIDDEN => (Verdict::Deny, 403),
            Err(_) => (Verdict::Allow, 502),
        };
        self.record_audit(session.lease_id(), route, verdict as i64, status, start);
        let (mut asked, cfg) = opened?;
        let mut active = false;
        let mut recheck = tokio::time::interval(RECHECK);
        loop {
            let heard = tokio::select! {
                heard = asked.next() => heard,
                _ = recheck.tick() => {
                    match self.still_may_hear(route, event, &cfg, session).await {
                        Ok(true) => continue,
                        // Another server now: the agent opens the stream again.
                        Ok(false) => return Ok(()),
                        Err(why) => return end(why, active, &notes).await,
                    }
                }
            };
            let note = match heard {
                Some(Heard::Note { kind, params }) => EventNote { kind, params },
                Some(Heard::Reply(Err(error))) if !active => return Err(Refused::upstream(&error)),
                // Over: the server closed it, stopped, or outran the agent.
                Some(Heard::Reply(_)) | None => return Ok(()),
            };
            match note.kind.as_str() {
                "active" => active = true,
                "event" if note.params["name"] == event => {
                    // Checked for each event: one that arrives after a revoke stays here.
                    if let Err(why) = self.still_may_hear(route, event, &cfg, session).await {
                        return end(why, active, &notes).await;
                    }
                }
                "heartbeat" | "error" | "terminated" => {}
                _ => continue,
            }
            let last = note.kind == "terminated";
            if notes.send(note).await.is_err() || last {
                return Ok(());
            }
        }
    }

    async fn ask_event(
        &self,
        route: &str,
        event: &str,
        method: &str,
        params: Value,
        session: &SessionGrant,
    ) -> Result<(Asked, RouteConfig), Refused> {
        let id = Some(session.lease_id());
        let Ok((cfg, _, revoked)) = self.route_snapshot(route, id).await else {
            return Err(Refused::no_events());
        };
        self.may_hear(route, event, &cfg, session).await?;
        if cfg.kind != "stdio" {
            return Err(Refused::no_events());
        }
        // Checked again just before each line goes out, as a call is.
        let check = self.session_check(session);
        let recheck = || {
            let check = check.clone();
            let recheck = move || check.verify().map(|_| ());
            Some(Box::new(recheck) as Box<dyn Fn() -> Result<(), McpError> + Send + Sync>)
        };
        let pool = &self.stdio_pool;
        let asked = pool.ask_events(route, id, &cfg, method, params, cfg.silence(), recheck);
        let asked = super::unless_revoked(revoked, asked)
            .await
            .unwrap_or_else(|| Err(Refused::failed(&McpError::RouteRevoked.to_string())))?;
        Ok((asked, cfg))
    }

    /// [`Self::may_hear`] under the route's settings as they are now. False if they start
    /// another server than `asked`, the settings the request went out under.
    async fn still_may_hear(
        &self,
        route: &str,
        event: &str,
        asked: &RouteConfig,
        session: &SessionGrant,
    ) -> Result<bool, Refused> {
        let Ok((now, ..)) = self.route_snapshot(route, Some(session.lease_id())).await else {
            return Err(Refused::no_events());
        };
        self.may_hear(route, event, &now, session).await?;
        Ok(same_launch(&now, asked))
    }

    /// Whether `session` may hear `event` now: its lease holds and covers the route, and policy
    /// allows the event.
    async fn may_hear(
        &self,
        route: &str,
        event: &str,
        cfg: &RouteConfig,
        session: &SessionGrant,
    ) -> Result<(), Refused> {
        self.ensure_home(Some(route), Some(session))
            .await
            .map_err(|e| Refused::forbidden(&e.to_string()))?;
        let key = RouteKey::parse(route).map_err(|_| Refused::no_events())?;
        let target = target(&key, event)
            .ok_or_else(|| Refused::new(INVALID_PARAMS, "Invalid event name"))?;
        let lease = self
            .verify_session(session)
            .map_err(|e| Refused::forbidden(&e.to_string()))?;
        let policy = cfg.compile_policy(&key, None);
        let frame = RequestFrame::new(target, event.as_bytes());
        let ctx = current_env_context(cfg);
        authorize_hop(&lease, &policy, None, &frame, &ctx, None)
            .map(|_| ())
            .map_err(|e| Refused::forbidden(&format!("event not allowed: {e}")))
    }
}

/// Ends a stream its session may no longer hear.
async fn end(why: Refused, active: bool, notes: &mpsc::Sender<EventNote>) -> Result<(), Refused> {
    if !active {
        return Err(why);
    }
    let note = EventNote {
        kind: "terminated".to_owned(),
        params: json!({ "error": why }),
    };
    let _ = notes.send(note).await;
    Ok(())
}

#[cfg(test)]
#[path = "events_tests.rs"]
mod tests;
