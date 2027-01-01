//! The order of `crates/latch/src`'s modules: each may use only the ones before it.

use std::path::Path;

const SRC: &str = "crates/latch/src/";

/// Lowest first. ARCHITECTURE.md says what the groups are.
const LAYERS: &[&str] = &[
    // No knowledge of latch's state.
    "process",
    "secret",
    "action_card",
    "argument_config",
    "body",
    "open_limit",
    "presets",
    "tailscale",
    "clock",
    "compat",
    "daemon_lock",
    // State and settings.
    "store",
    "crypto",
    "safe_http",
    "oidc",
    "trust",
    "config",
    // Credentials, and who may use them.
    "upstream",
    "custody",
    "budget",
    "gate",
    "browser",
    // Calls.
    "pipe",
    "grant_bundle",
    "hub",
    "daemon",
    "run",
    "mcp_serve",
    // Commands.
    "add",
    "import",
    "web_intake",
    "local_clone",
    "peer_transfer",
    "cli",
];

/// Upward imports that are still there: the file, what it uses, and why. Only ever remove from it,
/// and lower its length.
const STILL_UPWARD: [(&str, &str, &str); 9] = [
    (
        "clock.rs",
        "custody",
        "`now_unix_ms` belongs in clock, but is in custody/oauth.rs",
    ),
    (
        "custody/new_url.rs",
        "daemon",
        "a login tells the running daemon of its new URL before it stores the token",
    ),
    (
        "daemon/update.rs",
        "mcp_serve",
        "`STATE_FORM` is in mcp_serve/handover.rs",
    ),
    (
        "gate.rs",
        "pipe",
        "a wait pauses the script's time limit and tells the agent, both kept in pipe/mcp",
    ),
    (
        "local_clone.rs",
        "peer_transfer",
        "a clone is sent by peer_transfer, which reads and writes the clone",
    ),
    (
        "pipe/mcp/call.rs",
        "mcp_serve",
        "the tool catalog is in mcp_serve/catalog.rs",
    ),
    (
        "pipe/mcp/eval_host.rs",
        "mcp_serve",
        "the tool catalog and schema check are in mcp_serve",
    ),
    (
        "pipe/mcp/mod.rs",
        "mcp_serve",
        "the tool catalog is in mcp_serve/catalog.rs",
    ),
    (
        "trust.rs",
        "mcp_serve",
        "`VirtualTool`, a setting of latch.toml, is in mcp_serve/surface.rs",
    ),
];

/// What breaks the order in `files`, each a path from the repository root and its text.
pub fn violations(files: &[(String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    let mut needed = vec![false; STILL_UPWARD.len()];
    for (rel, text) in files {
        let Some(file) = rel.strip_prefix(SRC) else {
            continue;
        };
        for (line, name) in upward(file, text) {
            match STILL_UPWARD
                .iter()
                .position(|(from, to, _)| *from == file && *to == name)
            {
                Some(known) => needed[known] = true,
                None => found.push(format!(
                    "{rel}:{line}: upward import of crate::{name}; move what both need down (xtask/src/layers.rs)"
                )),
            }
        }
    }
    for ((file, name, _), needed) in STILL_UPWARD.iter().zip(needed) {
        if !needed {
            found.push(format!(
                "{SRC}{file} no longer uses crate::{name}: take it off STILL_UPWARD in xtask/src/layers.rs"
            ));
        }
    }
    found
}

/// The modules `file` uses that are not below its own, each with its line. Tests may use any.
fn upward(file: &str, text: &str) -> Vec<(usize, String)> {
    let path = Path::new(file).with_extension("");
    let mut modules: Vec<_> = path.iter().filter_map(|part| part.to_str()).collect();
    if modules.last() == Some(&"mod") {
        modules.pop();
    }
    let Some(&own) = modules.first() else {
        return Vec::new();
    };
    if matches!(own, "lib" | "main") || modules.iter().any(|m| m.ends_with("tests")) {
        return Vec::new();
    }
    let Some(level) = LAYERS.iter().position(|layer| *layer == own) else {
        return vec![(1, format!("{own}, which LAYERS does not list"))];
    };
    let code = without_tests(text);
    // Both name a module of the crate from here.
    let roots = ["crate::".to_owned(), "super::".repeat(modules.len())];
    let mut found = Vec::new();
    for root in &roots {
        for (at, _) in code.match_indices(root.as_str()) {
            let before = &code[..at];
            if before.ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == ':') {
                continue;
            }
            for name in first_names(&code[at + root.len()..]) {
                if LAYERS[level + 1..].contains(&name) {
                    found.push((before.matches('\n').count() + 1, name.to_owned()));
                }
            }
        }
    }
    found
}

/// The first name of a path, or of each path in a `{...}` group.
fn first_names(rest: &str) -> Vec<&str> {
    let name = |path: &'_ str| {
        let path = path.trim_start();
        let end = path.find(|c: char| !c.is_alphanumeric() && c != '_');
        path.len() - path[end.unwrap_or(path.len())..].len()
    };
    let Some(group) = rest.strip_prefix('{') else {
        return vec![&rest[..name(rest)]];
    };
    let (mut names, mut depth, mut start) = (Vec::new(), 0, 0);
    for (at, c) in group.char_indices() {
        match c {
            '{' => depth += 1,
            ',' | '}' if depth == 0 => {
                let path = group[start..at].trim_start();
                names.push(&path[..name(path)]);
                start = at + 1;
                if c == '}' {
                    break;
                }
            }
            '}' => depth -= 1,
            _ => {}
        }
    }
    names
}

/// `text` without comments and test items, line for line. An item ends at the first line as far
/// in as its attribute that closes it, as rustfmt writes it.
fn without_tests(text: &str) -> String {
    let mut code = String::new();
    let mut test: Option<usize> = None;
    for line in text.lines() {
        let line = crate::strip_line_comment(line).trim_end();
        let item = line.trim_start();
        let indent = line.len() - item.len();
        if ["#[cfg(test)]", "#[test]", "#[tokio::test"]
            .iter()
            .any(|test| item.starts_with(test))
        {
            test.get_or_insert(indent);
        }
        match test {
            Some(at) if at == indent && item.ends_with([';', '}', ',']) => test = None,
            Some(_) => {}
            None => code.push_str(line),
        }
        code.push('\n');
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(file: &str, text: &str) -> Vec<(usize, String)> {
        upward(file, text)
    }

    #[test]
    fn an_upward_import_is_found_however_it_is_written() {
        let daemon = |line| vec![(line, "daemon".to_owned())];
        for (file, text, line) in [
            ("store/mod.rs", "use crate::daemon::ipc;", 1),
            ("store/m2.rs", "\nfn f() { crate::daemon::run() }", 2),
            ("store/m2.rs", "use super::super::daemon;", 1),
            ("budget.rs", "use super::daemon::ipc;", 1),
            (
                "budget.rs",
                "use crate::{\n    clock,\n    store::{Store, m2},\n    daemon::ipc,\n};",
                1,
            ),
            (
                "budget.rs",
                "#[cfg(test)]\nmod tests {\n    use crate::cli;\n}\nuse crate::daemon;",
                5,
            ),
            (
                "budget.rs",
                "#[cfg(test)]\n#[path = \"t.rs\"]\nmod t;\nuse crate::daemon;",
                4,
            ),
        ] {
            assert_eq!(names(file, text), daemon(line), "{file}: {text}");
        }
        assert!(!names("new_module.rs", "").is_empty());
    }

    #[test]
    fn what_is_below_and_what_tests_use_is_allowed() {
        for (file, text) in [
            ("daemon/mod.rs", "use crate::store::Store;"),
            ("daemon/mod.rs", "use crate::daemon::ipc;"),
            ("hub/inbox/api.rs", "use super::pipe;"),
            ("store/mod.rs", "// crate::daemon takes the lock"),
            (
                "store/mod.rs",
                "#[test]\nfn f() {\n    crate::daemon::x();\n}",
            ),
            ("store/queries_tests.rs", "use crate::daemon;"),
            ("main.rs", "use crate::cli;"),
        ] {
            assert_eq!(names(file, text), [], "{file}: {text}");
        }
    }
}
