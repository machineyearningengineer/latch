//! The MCP entry `latch up --setup` gives each coding agent it finds: one server, `latch`, that
//! holds every tool latch serves. An existing entry is never replaced.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use latch_kernel::brand;
use serde_json::{Map, Value, json};

use crate::process::{find_on_path, scrubbed_command};

/// Where these CLIs keep their settings, when not in the usual place.
const SETTINGS_ENV: [&str; 2] = ["CLAUDE_CONFIG_DIR", "CODEX_HOME"];

fn args(agent: &str) -> [&str; 4] {
    ["mcp", "serve", "--agent", agent]
}

/// The agents with a CLI of their own: its name, theirs, and what latch calls them.
const CLIS: [(&str, &str, &str); 2] = [
    ("claude", "Claude Code", "claude-code"),
    ("codex", "Codex", "codex"),
];

/// Sets up every agent found and says what happened to each. `Err` lines name what is missing.
pub(super) fn set_up(latch: &Path, home: &Path) -> Vec<Result<String, String>> {
    let mut lines = Vec::new();
    for (cli, label, agent) in CLIS {
        if let Some(program) = find_on_path(cli) {
            let said = with_cli(&program, latch, home, agent, cli == "claude");
            lines.push(match said {
                Ok(said) => Ok(format!("{label} {said}")),
                Err(said) => Err(format!("{label} {said}")),
            });
        }
    }
    let cursor = home.join(".cursor");
    if cursor.is_dir() {
        lines.push(match cursor_entry(&cursor.join("mcp.json"), latch) {
            Ok(said) => Ok(format!("Cursor {said}")),
            Err(said) => Err(format!("Cursor {said}")),
        });
    }
    if lines.is_empty() {
        let entry = json!({"mcpServers": {brand::APP_NAME: entry(latch, "<name>")}});
        lines.push(Ok(format!("none found. Give yours this server: {entry}")));
    }
    lines
}

/// The agents on this machine, by the names their entries give latch.
pub(super) fn here(home: &Path) -> Vec<&'static str> {
    let clis = CLIS.iter().filter(|(cli, ..)| find_on_path(cli).is_some());
    let mut here: Vec<_> = clis.map(|&(_, _, agent)| agent).collect();
    if home.join(".cursor").is_dir() {
        here.push("cursor");
    }
    here
}

/// The agents here that have no latch server, for `latch doctor`. Changes nothing.
pub(super) fn without(home: &Path) -> Vec<String> {
    let app = brand::APP_NAME;
    let mut lacking = Vec::new();
    for (cli, label, _) in CLIS {
        let said = find_on_path(cli).and_then(|p| server(&p, home));
        if said.is_some_and(|(has, said)| !has && said.contains(NONE)) {
            lacking.push(label);
        }
    }
    let cursor = home.join(".cursor");
    let config = std::fs::read_to_string(cursor.join("mcp.json")).unwrap_or_default();
    let config: Value = serde_json::from_str(&config).unwrap_or_default();
    if cursor.is_dir() && config["mcpServers"][app].is_null() {
        lacking.push("Cursor");
    }
    let line = |label| format!("{label} has no {app} server (run: {app} up --setup)");
    lacking.into_iter().map(line).collect()
}

const NONE: &str = "no mcp server named";

/// Runs an agent's CLI in the home directory: elsewhere it may answer for one project only.
fn run(program: &Path, home: &Path, args: &[&str]) -> Option<std::process::Output> {
    let env = SETTINGS_ENV
        .iter()
        .filter_map(|&key| Some((key, std::env::var_os(key)?)));
    scrubbed_command(program, env)
        .ok()?
        .args(args)
        .current_dir(home)
        .stdin(Stdio::null())
        .output()
        .ok()
}

/// Whether the agent has a latch server, and what its CLI says of it, in lower case.
fn server(program: &Path, home: &Path) -> Option<(bool, String)> {
    let got = run(program, home, &["mcp", "get", brand::APP_NAME])?;
    let said = [got.stdout, got.stderr].concat();
    let said = String::from_utf8_lossy(&said).to_lowercase();
    Some((got.status.success(), said))
}

fn entry(latch: &Path, agent: &str) -> Value {
    json!({"command": latch, "args": args(agent)})
}

fn kept(has_agent: bool, agent: &str) -> String {
    let app = brand::APP_NAME;
    if has_agent {
        format!("already has a {app} server")
    } else {
        format!("kept its own {app} server. For a browser, add to its arguments: --agent {agent}")
    }
}

fn with_cli(
    program: &Path,
    latch: &Path,
    home: &Path,
    agent: &str,
    claude: bool,
) -> Result<String, String> {
    let app = brand::APP_NAME;
    let by_hand = || {
        format!(
            "was not changed. Add this server to it yourself: {}",
            entry(latch, agent)
        )
    };
    let (has, said) = server(program, home).ok_or_else(by_hand)?;
    if has {
        return Ok(kept(said.contains("--agent"), agent));
    }
    // `add` may replace an entry, so add only when the agent says there is none.
    if !said.contains(NONE) {
        return Err(by_hand());
    }
    let latch = latch.to_string_lossy();
    let mut add = vec!["mcp", "add"];
    if claude {
        add.extend(["--scope", "user"]);
    }
    add.extend([app, "--", latch.as_ref()]);
    add.extend(args(agent));
    match run(program, home, &add) {
        Some(out) if out.status.success() => Ok(format!("now has the {app} server")),
        _ => Err(by_hand()),
    }
}

/// Adds the server to Cursor's `mcp.json`, keeping everything else in it.
fn cursor_entry(path: &Path, latch: &Path) -> Result<String, String> {
    let app = brand::APP_NAME;
    let agent = "cursor";
    // A linked settings file stays a link, also while what it links to is away.
    let linked = path.is_symlink();
    let path: PathBuf = match path.canonicalize() {
        Err(e) if linked => {
            return Err(format!(
                "was not changed: {} links to a missing file: {e}",
                path.display()
            ));
        }
        found => found.unwrap_or_else(|_| path.to_owned()),
    };
    let bad = |why: &str| format!("was not changed: {} {why}", path.display());
    let (text, mode) = match std::fs::read_to_string(&path) {
        Ok(text) => {
            use std::os::unix::fs::PermissionsExt as _;
            let meta = std::fs::metadata(&path).map_err(|e| bad(&e.to_string()))?;
            (Some(text), meta.permissions().mode() & 0o777)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, 0o600),
        Err(e) => return Err(bad(&e.to_string())),
    };
    let mut config: Map<String, Value> = match &text {
        Some(text) => serde_json::from_str(text).map_err(|_| bad("is not a JSON object"))?,
        None => Map::new(),
    };
    let servers = config
        .entry("mcpServers")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| bad("has no list of servers"))?;
    if let Some(had) = servers.get(app) {
        let named = had["args"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == "--agent"));
        return Ok(kept(named, agent));
    }
    servers.insert(app.to_owned(), entry(latch, agent));
    let next = serde_json::to_string_pretty(&config).map_err(|e| bad(&e.to_string()))? + "\n";
    if std::fs::read_to_string(&path).ok() != text {
        return Err(bad("changed meanwhile. Run this again"));
    }
    crate::oidc::store::write_atomic(&path, next.as_bytes(), mode)
        .map_err(|e| bad(&e.to_string()))?;
    Ok(format!("now has the {app} server"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn cursor_gains_one_server_and_loses_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.json");
        let latch = Path::new("/opt/latch");
        let mine = r#"{"theme": 1, "mcpServers": {"mine": {"command": "x"}}}"#;
        std::fs::write(&path, mine).unwrap();
        assert!(cursor_entry(&path, latch).unwrap().starts_with("now has"));
        let first = std::fs::read_to_string(&path).unwrap();
        let config: Value = serde_json::from_str(&first).unwrap();
        assert_eq!(config["theme"], 1);
        assert_eq!(config["mcpServers"]["mine"]["command"], "x");
        assert_eq!(config["mcpServers"]["latch"], entry(latch, "cursor"));
        assert_eq!(
            cursor_entry(&path, latch).unwrap(),
            "already has a latch server"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first);

        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(dir.path().join("away.json"), &link).unwrap();
        assert!(cursor_entry(&link, latch).is_err());
        assert!(link.is_symlink());

        // The person's own entry stays, and hears what it lacks.
        let own = r#"{"mcpServers": {"latch": {"command": "latch", "args": ["mcp", "serve"]}}}"#;
        std::fs::write(&path, own).unwrap();
        assert!(cursor_entry(&path, latch).unwrap().contains("--agent"));
        for broken in ["{", "[]", r#"{"mcpServers": 1}"#] {
            std::fs::write(&path, broken).unwrap();
            assert!(cursor_entry(&path, latch).is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), broken);
        }
    }
}
