//! The tool lists of `on-demand` stdio servers, cached so listing never launches one.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::RouteConfig;
use crate::pipe::mcp::protocol::McpToolDef;

const TOOL_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Serialize, Deserialize)]
struct ToolCache {
    fingerprint: String,
    tools: Vec<McpToolDef>,
}

/// Identifies what an `on-demand` server would launch: version, command, args, cwd, and the
/// resolved program's size + mtime (so upgrading the server binary invalidates the cache).
pub(super) fn launch_fingerprint(cfg: &RouteConfig) -> String {
    let program = cfg.command.as_deref().unwrap_or_default();
    let resolved = if program.contains('/') {
        Some(PathBuf::from(program))
    } else {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join(program))
                .find(|p| p.is_file())
        })
    };
    let binary = resolved
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| (m.len(), m.modified().ok()));
    let spec = format!(
        "{}\0{program}\0{:?}\0{:?}\0{binary:?}",
        env!("CARGO_PKG_VERSION"),
        cfg.args,
        cfg.cwd
    );
    blake3::hash(spec.as_bytes()).to_hex().to_string()
}

pub(super) fn read_tool_cache(path: &Path, fingerprint: &str) -> Option<Vec<McpToolDef>> {
    let age = std::fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .elapsed()
        .ok()?;
    if age > TOOL_CACHE_TTL {
        return None;
    }
    let cache: ToolCache = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    (cache.fingerprint == fingerprint).then_some(cache.tools)
}

/// Best-effort atomic write; a failed write only means the next list launches the server again.
pub(super) fn write_tool_cache(path: &Path, fingerprint: &str, tools: &[McpToolDef]) {
    let Some(dir) = path.parent() else { return };
    let Ok(bytes) = serde_json::to_vec(&ToolCache {
        fingerprint: fingerprint.to_owned(),
        tools: tools.to_vec(),
    }) else {
        return;
    };
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    if std::fs::create_dir_all(dir).is_ok() && std::fs::write(&tmp, bytes).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}
