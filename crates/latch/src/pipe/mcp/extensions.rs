//! MCP `2026-07-28` additive extensions: `io.modelcontextprotocol/events`, Tasks (`SEP-2663`),
//! Elicitation (`SEP-1036`) bound to `gates`, and lease-filtered Skills passthrough.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use latch_kernel::{RouteKey, RouteScope, ToolId, ToolName, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex, broadcast};

use crate::config::UserConfig;
use crate::custody::oauth::now_unix_ms;

const MAX_EVENT_RING: usize = 1024;
const MAX_TASKS: usize = 256;

/// Event item emitted on `io.modelcontextprotocol/events`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpEvent {
    pub cursor: u64,
    pub timestamp_ms: i64,
    pub topic: String,
    pub route: Option<String>,
    pub payload: Value,
}

/// Active subscription handle returned by `events/subscriptions/listen`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventSubscription {
    pub subscription_id: String,
    pub topic_prefix: String,
    pub route: Option<String>,
    pub created_at_ms: i64,
}

/// Lifecycle state for an MCP `SEP-2663` Task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Working,
    InputRequired,
    Completed,
    Failed,
    Cancelled,
}

/// Tracked MCP `SEP-2663` Task, optionally bound to a single-use `gates` row (`SEP-1036`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpTask {
    pub task_id: String,
    pub route: String,
    pub tool: String,
    pub status: TaskStatus,
    pub gate_id: Option<String>,
    pub elicitation_prompt: Option<String>,
    pub result: Option<Value>,
    pub error: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Lease-filtered MCP Skill descriptor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillEntry {
    pub id: String,
    pub name: String,
    pub description: String,
    pub required_routes: Vec<String>,
    pub required_tools: Vec<String>,
    pub instructions: String,
}

/// In-memory hub for MCP `2026-07-28` extensions (`events`, `tasks`/`elicitation`, `skills`).
#[derive(Clone)]
pub struct McpExtensions {
    next_cursor: Arc<AtomicU64>,
    events: Arc<Mutex<VecDeque<McpEvent>>>,
    event_tx: broadcast::Sender<McpEvent>,
    subscriptions: Arc<Mutex<BTreeMap<String, EventSubscription>>>,
    tasks: Arc<Mutex<BTreeMap<String, McpTask>>>,
}

impl Default for McpExtensions {
    fn default() -> Self {
        Self::new()
    }
}

impl McpExtensions {
    #[must_use]
    pub fn new() -> Self {
        let (event_tx, _) = broadcast::channel(256);
        Self {
            next_cursor: Arc::new(AtomicU64::new(1)),
            events: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_EVENT_RING))),
            event_tx,
            subscriptions: Arc::new(Mutex::new(BTreeMap::new())),
            tasks: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Capabilities JSON advertised on MCP `initialize` for `2026-07-28` clients.
    #[must_use]
    pub fn capabilities_json() -> Value {
        json!({
            "tools": {},
            "extensions": {
                "io.modelcontextprotocol/events": {
                    "list": true,
                    "poll": true,
                    "subscriptions": true
                },
                "io.modelcontextprotocol/tasks": {
                    "version": "SEP-2663",
                    "cancel": true
                },
                "io.modelcontextprotocol/elicitation": {
                    "version": "SEP-1036",
                    "gateBound": true
                },
                "io.modelcontextprotocol/skills": {
                    "leaseFiltered": true
                }
            }
        })
    }

    /// Appends an event to the bounded ring buffer and notifies pollers/subscribers.
    pub async fn publish_event(
        &self,
        topic: &str,
        route: Option<&str>,
        payload: Value,
    ) -> McpEvent {
        let cursor = self.next_cursor.fetch_add(1, Ordering::SeqCst);
        let ev = McpEvent {
            cursor,
            timestamp_ms: now_unix_ms(),
            topic: topic.to_owned(),
            route: route.map(str::to_owned),
            payload,
        };
        {
            let mut ring = self.events.lock().await;
            if ring.len() >= MAX_EVENT_RING {
                ring.pop_front();
            }
            ring.push_back(ev.clone());
        }
        let _ = self.event_tx.send(ev.clone());
        ev
    }

    /// `io.modelcontextprotocol/events/list`: lists recent events with optional route/topic filter.
    pub async fn list_events(
        &self,
        route_filter: Option<&str>,
        topic_prefix: Option<&str>,
        limit: usize,
    ) -> Vec<McpEvent> {
        let ring = self.events.lock().await;
        let filtered: Vec<McpEvent> = ring
            .iter()
            .filter(|e| route_filter.is_none_or(|r| e.route.as_deref() == Some(r)))
            .filter(|e| topic_prefix.is_none_or(|p| e.topic.starts_with(p)))
            .cloned()
            .collect();
        let skip = filtered.len().saturating_sub(limit.max(1));
        filtered.into_iter().skip(skip).collect()
    }

    /// `io.modelcontextprotocol/events/poll`: returns events strictly after `after_cursor`,
    /// optionally long-polling up to `wait` if none are available yet.
    pub async fn poll_events(
        &self,
        after_cursor: u64,
        route_filter: Option<&str>,
        wait: Duration,
    ) -> Vec<McpEvent> {
        let mut rx = self.event_tx.subscribe();
        let immediate = self.events_after(after_cursor, route_filter).await;
        if !immediate.is_empty() || wait.is_zero() {
            return immediate;
        }

        let deadline = tokio::time::Instant::now() + wait.min(Duration::from_secs(30));
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Vec::new();
            }
            match tokio::time::timeout(rem, rx.recv()).await {
                Ok(Ok(ev)) => {
                    if ev.cursor > after_cursor
                        && route_filter.is_none_or(|r| ev.route.as_deref() == Some(r))
                    {
                        return vec![ev];
                    }
                }
                _ => return self.events_after(after_cursor, route_filter).await,
            }
        }
    }

    /// `io.modelcontextprotocol/events/subscriptions/listen`: registers a topic/route listener.
    pub async fn subscribe(
        &self,
        topic_prefix: String,
        route: Option<String>,
    ) -> EventSubscription {
        let sub = EventSubscription {
            subscription_id: uuid::Uuid::now_v7().to_string(),
            topic_prefix,
            route,
            created_at_ms: now_unix_ms(),
        };
        let mut guard = self.subscriptions.lock().await;
        if guard.len() >= 128
            && let Some(oldest) = guard.keys().next().cloned()
        {
            guard.remove(&oldest);
        }
        guard.insert(sub.subscription_id.clone(), sub.clone());
        sub
    }

    /// Creates a tracked `SEP-2663` Task (optionally in `InputRequired` state bound to a `gate_id`).
    pub async fn create_task(
        &self,
        route: &str,
        tool: &str,
        gate_id: Option<String>,
        elicitation_prompt: Option<String>,
    ) -> McpTask {
        let now = now_unix_ms();
        let status = if gate_id.is_some() {
            TaskStatus::InputRequired
        } else {
            TaskStatus::Working
        };
        let task = McpTask {
            task_id: uuid::Uuid::now_v7().to_string(),
            route: route.to_owned(),
            tool: tool.to_owned(),
            status,
            gate_id,
            elicitation_prompt,
            result: None,
            error: None,
            created_at_ms: now,
            updated_at_ms: now,
        };
        {
            let mut guard = self.tasks.lock().await;
            if guard.len() >= MAX_TASKS
                && let Some(oldest) = guard.keys().next().cloned()
            {
                guard.remove(&oldest);
            }
            guard.insert(task.task_id.clone(), task.clone());
        }
        self.publish_event(
            "tasks/created",
            Some(route),
            json!({
                "task_id": task.task_id,
                "tool": task.tool,
                "status": task.status,
                "gate_id": task.gate_id,
            }),
        )
        .await;
        task
    }

    /// Transitions a task to `Completed`, `Failed`, or `Cancelled`.
    pub async fn finish_task(
        &self,
        task_id: &str,
        status: TaskStatus,
        result: Option<Value>,
        error: Option<String>,
    ) -> Option<McpTask> {
        let updated = {
            let mut guard = self.tasks.lock().await;
            let task = guard.get_mut(task_id)?;
            task.status = status;
            task.result = result;
            task.error = error;
            task.updated_at_ms = now_unix_ms();
            task.clone()
        };
        self.publish_event(
            "tasks/updated",
            Some(&updated.route),
            json!({
                "task_id": updated.task_id,
                "status": updated.status,
            }),
        )
        .await;
        Some(updated)
    }

    /// Fetches a task by ID (`tasks/get`).
    pub async fn get_task(&self, task_id: &str) -> Option<McpTask> {
        self.tasks.lock().await.get(task_id).cloned()
    }

    /// Lists tracked tasks (`tasks/list`).
    pub async fn list_tasks(&self) -> Vec<McpTask> {
        self.tasks.lock().await.values().cloned().collect()
    }

    /// Cancels a non-terminal task (`tasks/cancel`).
    pub async fn cancel_task(&self, task_id: &str) -> Option<McpTask> {
        self.finish_task(
            task_id,
            TaskStatus::Cancelled,
            None,
            Some("cancelled by caller".to_owned()),
        )
        .await
    }

    async fn events_after(&self, after_cursor: u64, route_filter: Option<&str>) -> Vec<McpEvent> {
        let ring = self.events.lock().await;
        ring.iter()
            .filter(|e| e.cursor > after_cursor)
            .filter(|e| route_filter.is_none_or(|r| e.route.as_deref() == Some(r)))
            .cloned()
            .collect()
    }
}

/// Loads skill definitions from `skills_dir` (`*.toml` or `*/SKILL.md`) and filters
/// strictly against the active lease's `RouteScope` and each route's `blocked_tools` (`Hide`).
#[must_use]
pub fn load_lease_filtered_skills(
    skills_dir: &Path,
    cfg: &UserConfig,
    lease_routes: &RouteScope,
) -> Vec<SkillEntry> {
    if !skills_dir.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(skills_dir) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(skill) = toml::from_str::<SkillEntry>(&raw) else {
            continue;
        };
        if skill_permitted_by_lease(&skill, cfg, lease_routes) {
            out.push(skill);
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

fn skill_permitted_by_lease(
    skill: &SkillEntry,
    cfg: &UserConfig,
    lease_routes: &RouteScope,
) -> bool {
    for route_str in &skill.required_routes {
        let Ok(rk) = RouteKey::parse(route_str) else {
            return false;
        };
        if !lease_routes.contains(&rk) || !cfg.routes.contains_key(route_str) {
            return false;
        }
    }

    for tool_ref in &skill.required_tools {
        let Ok(tool_id) = ToolId::parse_wire(tool_ref) else {
            return false;
        };
        if !lease_routes.contains(tool_id.route()) {
            return false;
        }
        let Some(route_cfg) = cfg.routes.get(tool_id.route().as_str()) else {
            return false;
        };
        let policy = route_cfg.to_kernel_policy(tool_id.route());
        let Ok(tool_name) = ToolName::parse(tool_id.tool().as_str()) else {
            return false;
        };
        let target = latch_kernel::RequestTarget::McpTool {
            route: tool_id.route().clone(),
            tool: tool_name,
            annotations: latch_kernel::ToolAnnotations::default(),
        };
        let ctx = latch_kernel::EvalContext {
            satisfied_needs: BTreeSet::new(),
        };
        if matches!(
            policy.evaluate(&target, &ctx).verdict,
            Verdict::Hide | Verdict::Deny
        ) {
            return false;
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RouteConfig;

    #[tokio::test]
    async fn events_publish_poll_and_tasks_bound_to_gate() {
        let ext = McpExtensions::new();
        let e1 = ext
            .publish_event("tool/called", Some("systems-learning"), json!({"ok": true}))
            .await;
        let polled = ext
            .poll_events(0, Some("systems-learning"), Duration::from_millis(10))
            .await;
        assert_eq!(polled.len(), 1);
        assert_eq!(polled[0].cursor, e1.cursor);

        let task = ext
            .create_task(
                "porkbun",
                "update_dns",
                Some("gate-123".to_owned()),
                Some("Update DNS A record?".to_owned()),
            )
            .await;
        assert_eq!(task.status, TaskStatus::InputRequired);
        assert_eq!(task.gate_id.as_deref(), Some("gate-123"));

        let done = ext
            .finish_task(
                &task.task_id,
                TaskStatus::Completed,
                Some(json!({"ok": true})),
                None,
            )
            .await
            .unwrap();
        assert_eq!(done.status, TaskStatus::Completed);
    }

    #[test]
    fn skills_filtered_by_lease_routes_and_hidden_blocked_tools() {
        let dir = std::env::temp_dir().join(format!("latch-skills-test-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        std::fs::write(
            dir.join("reader.toml"),
            r#"
id = "book-reader"
name = "Book Reader"
description = "Read chapters"
required_routes = ["systems-learning"]
required_tools = ["systems-learning__get_collection"]
instructions = "Use get_collection."
"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("decider.toml"),
            r#"
id = "proposal-decider"
name = "Proposal Decider"
description = "Uses hidden blocked tool"
required_routes = ["systems-learning"]
required_tools = ["systems-learning__decide_proposal"]
instructions = "Should be filtered out."
"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("other-route.toml"),
            r#"
id = "dns-editor"
name = "DNS Editor"
description = "Outside lease scope"
required_routes = ["porkbun"]
required_tools = []
instructions = "Should be filtered out when lease excludes porkbun."
"#,
        )
        .unwrap();

        let mut cfg = UserConfig::default();
        cfg.routes.insert(
            "systems-learning".to_owned(),
            RouteConfig {
                kind: "stdio".to_owned(),
                description: None,
                url: None,
                command: Some("/usr/bin/env".to_owned()),
                args: Vec::new(),
                cwd: None,
                lifecycle: "keep-alive".to_owned(),
                blocked_tools: vec!["decide_proposal".to_owned()],
                gate_tools: Vec::new(),
                ungated_operations: std::collections::BTreeMap::new(),
                ungated_limits: std::collections::BTreeMap::new(),
                allow_destructive: false,
                require_env: Vec::new(),
                oauth: None,
                actions: std::collections::BTreeMap::new(),
            },
        );
        cfg.routes.insert(
            "porkbun".to_owned(),
            RouteConfig {
                kind: "oauth2".to_owned(),
                description: None,
                url: Some("https://mcp.porkbun.com/mcp/no-purchases".to_owned()),
                command: None,
                args: Vec::new(),
                cwd: None,
                lifecycle: "keep-alive".to_owned(),
                blocked_tools: Vec::new(),
                gate_tools: Vec::new(),
                ungated_operations: std::collections::BTreeMap::new(),
                ungated_limits: std::collections::BTreeMap::new(),
                allow_destructive: false,
                require_env: Vec::new(),
                oauth: None,
                actions: std::collections::BTreeMap::new(),
            },
        );

        let lease_scope = RouteScope::Only(BTreeSet::from([
            RouteKey::parse("systems-learning").unwrap()
        ]));
        let visible = load_lease_filtered_skills(&dir, &cfg, &lease_scope);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].id, "book-reader");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
