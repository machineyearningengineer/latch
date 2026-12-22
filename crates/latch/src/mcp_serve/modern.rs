//! MCP `2026-07-28` requests: no `initialize`, a protocol version and client capabilities in
//! every request's `_meta`, `server/discover`, `resultType` on every result, and the Tasks
//! extension. A task waits on the operator; `tasks/update` never answers a gate.

use std::path::Path;

use latch_kernel::brand;
use serde_json::{Value, json};

use crate::daemon::ipc::{DataRequest, DataResponse, send_data};
use crate::pipe::mcp::extensions::McpExtensions;
use crate::pipe::mcp::protocol::{McpCallResult, SUPPORTED_PROTOCOL_VERSIONS};

/// The stateless protocol revision, negotiated per request rather than by `initialize`.
pub const MODERN_PROTOCOL_VERSION: &str = "2026-07-28";
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const TASKS_EXTENSION: &str = "io.modelcontextprotocol/tasks";

/// A request in the `2026-07-28` era.
pub struct Modern {
    /// The client declared the Tasks extension on this request.
    pub tasks: bool,
}

/// `Ok(None)` for a legacy request. A session that called `initialize` stays legacy.
pub fn negotiate(
    id: &Value,
    method: &str,
    params: &Value,
    legacy_session: bool,
) -> Result<Option<Modern>, Value> {
    let meta = &params["_meta"];
    let version = meta.get(VERSION_KEY);
    if legacy_session
        || method == "initialize"
        || (version.is_none() && method != "server/discover")
    {
        return Ok(None);
    }
    let Some(version) = version else {
        return Ok(Some(Modern { tasks: false }));
    };
    if version.as_str() != Some(MODERN_PROTOCOL_VERSION) {
        return Err(error(
            id,
            -32022,
            "unsupported protocol version",
            Some(json!({ "supported": [MODERN_PROTOCOL_VERSION], "requested": version })),
        ));
    }
    let Some(capabilities) = meta.get(CAPABILITIES_KEY).filter(|c| c.is_object()) else {
        return Err(error(
            id,
            -32602,
            &format!("missing _meta {CAPABILITIES_KEY}"),
            None,
        ));
    };
    Ok(Some(Modern {
        tasks: capabilities["extensions"].get(TASKS_EXTENSION).is_some(),
    }))
}

/// Replies to the methods this era adds or removes; `None` for shared methods.
pub async fn handle(
    id: &Value,
    method: &str,
    params: &Value,
    data_sock: Option<&Path>,
) -> Option<Value> {
    let task_id = params["taskId"].as_str().unwrap_or_default().to_owned();
    let result = match (method, data_sock) {
        ("server/discover", _) => {
            let mut capabilities = McpExtensions::capabilities_json();
            if data_sock.is_some() {
                capabilities["extensions"][TASKS_EXTENSION] = json!({});
            }
            let mut versions = vec![MODERN_PROTOCOL_VERSION];
            versions.extend(SUPPORTED_PROTOCOL_VERSIONS);
            Ok(json!({
                "supportedVersions": versions,
                "capabilities": capabilities,
                "ttlMs": 0,
                "cacheScope": "private",
            }))
        }
        ("ping", _) => return Some(error(id, -32601, "ping was removed in 2026-07-28", None)),
        ("tasks/get", Some(sock)) => daemon_task(sock, DataRequest::GetTask { task_id }).await,
        // Input responses never settle a task: a gate is decided only by the operator.
        ("tasks/update", Some(sock)) => daemon_task(sock, DataRequest::GetTask { task_id })
            .await
            .map(|_| json!({})),
        ("tasks/cancel", Some(sock)) => daemon_task(sock, DataRequest::CancelTask { task_id })
            .await
            .map(|_| json!({})),
        ("tasks/get" | "tasks/update" | "tasks/cancel", None) => {
            Err(format!("unknown task '{task_id}'"))
        }
        _ => return None,
    };
    Some(match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(message) => error(id, -32602, &message, None),
    })
}

/// Adds `resultType` (default `complete`) and `serverInfo` to a successful reply.
pub fn decorate(mut reply: Value) -> Value {
    if let Some(result) = reply.get_mut("result").and_then(Value::as_object_mut) {
        result
            .entry("resultType")
            .or_insert_with(|| "complete".into());
        let meta = result.entry("_meta").or_insert_with(|| json!({}));
        meta["io.modelcontextprotocol/serverInfo"] =
            json!({ "name": brand::APP_NAME, "version": env!("CARGO_PKG_VERSION") });
    }
    reply
}

/// The `tools/call` result for the daemon's reply to `StartTask`; `None` if it predates tasks.
pub fn task_started(
    reply: Result<DataResponse, crate::daemon::ipc::IpcError>,
) -> Result<Option<Value>, String> {
    let reply = match reply {
        Ok(reply) => reply,
        // An ungated call may have run before the reply was lost. Never send it again.
        Err(e) if e.after_send() => {
            let unknown = McpCallResult::outcome_unknown(&e.to_string());
            return serde_json::to_value(unknown)
                .map(Some)
                .map_err(|e| e.to_string());
        }
        Err(e) => return Err(e.to_string()),
    };
    match reply {
        DataResponse::Task { task } => Ok(Some(as_create_task(task))),
        DataResponse::CallResult { result } => Ok(Some(
            serde_json::to_value(result).map_err(|e| e.to_string())?,
        )),
        DataResponse::Error { code, .. } if code == "bad_request" => Ok(None),
        DataResponse::Error { message, .. } => Err(message),
        _ => Err("unexpected daemon response".to_owned()),
    }
}

/// `CreateTaskResult`: the task's fields with `resultType: "task"`.
fn as_create_task(mut task: Value) -> Value {
    task["resultType"] = "task".into();
    task
}

async fn daemon_task(data_sock: &Path, request: DataRequest) -> Result<Value, String> {
    match send_data(data_sock, &request)
        .await
        .map_err(|e| e.to_string())?
    {
        DataResponse::Task { task } => Ok(task),
        DataResponse::Error { message, .. } => Err(message),
        _ => Err("unexpected daemon response".to_owned()),
    }
}

fn error(id: &Value, code: i32, message: &str, data: Option<Value>) -> Value {
    let mut err = json!({ "code": code, "message": message });
    if let Some(data) = data {
        err["data"] = data;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": err })
}
