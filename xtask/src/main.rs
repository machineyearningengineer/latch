//! Mechanical repository, type-boundary, lint, and test gates (`cargo xtask gate`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

mod kani;
mod layers;
mod seam;

const MAX_RS_LINES: usize = 800;
const MAX_RS_BYTES: usize = 36 * 1024;
const MAX_ANY_TRACKED_BYTES: usize = 100 * 1024;

const ALLOWED_ROOT_FILES: &[&str] = &[
    ".gitignore",
    "AGENTS.md",
    "ARCHITECTURE.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "Cargo.lock",
    "Cargo.toml",
    "DESIGN.md",
    "Dockerfile",
    "LICENSE-AGPL-3.0",
    "LICENSE-APACHE",
    "README.md",
    "SECURITY.md",
    "TRADEMARKS.md",
    "clippy.toml",
    "deny.toml",
];

const ALLOWED_ROOT_DIRS: &[&str] = &[
    ".cargo", ".github", "assets", "bench", "crates", "docs", "fuzz", "npm", "scripts", "seam",
    "site", "spec", "xtask",
];

const BANNED_KERNEL_DEPS: &[&str] = &[
    "tokio",
    "reqwest",
    "hyper",
    "rusqlite",
    "sqlx",
    "mio",
    "socket2",
    "rustls",
    "quinn",
    "iroh",
    "getrandom",
    "rand",
];

const BANNED_KERNEL_PATTERNS: &[&str] = &[
    "std::net",
    "std::fs",
    "std::process",
    "std::env",
    "std::os::unix::net",
    "tokio::",
    "reqwest::",
    "hyper::",
    "rusqlite::",
    "SecretBytes",
];

const BANNED_RAW_ENV_LITERALS: &[&str] = &["\"LATCH_LEASE\"", "\"OSC7577_TOKEN\"", "\".latch\""];

/// The files outside `crates/latch/src/browser/` that may use it. Browser Relay owns what a browser
/// does; latch only says whether an agent may, so the rest of latch stays free of browsers.
const BROWSER_USERS: &[&str] = &[
    "crates/latch/src/cli/browser.rs",
    "crates/latch/src/cli/m2/browser_gates.rs",
    "crates/latch/src/cli/relay.rs",
    "crates/latch/src/daemon/mod.rs",
    "crates/latch/src/hub/inbox/browser.rs",
    "crates/latch/src/pipe/mcp/mod.rs",
    "crates/latch/src/pipe/mcp/stdio.rs",
    "crates/latch/src/pipe/mcp/stdio/lease.rs",
];

/// How code outside `crates/latch/src/browser/` names something in it.
const BROWSER_PATHS: &[&str] = &[
    "crate::browser",
    "browser::card",
    "browser::policy",
    "browser::provider",
    "browser::sockets",
];

const SQL_DML_PATTERNS: &[&str] = &["SELECT ", "INSERT INTO ", "UPDATE ", "DELETE FROM "];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let task = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .cloned()
        .unwrap_or_else(|| "gate".to_owned());
    let locked = args.iter().any(|a| a == "--locked");
    let root = match workspace_root() {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("xtask error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let result = match task.as_str() {
        "gate" => run_all(&root, locked),
        "quick" => run_quick(&root, locked),
        "fmt" => run_fmt(&root),
        "clippy" => run_clippy(&root, locked),
        "msrv" => run_msrv(&root, locked),
        "gate-repo" => run_gate_repo(&root),
        "gate-types" => run_gate_types(&root),
        "gate-sql" => run_gate_sql(&root, locked),
        "test" => run_tests(&root, locked),
        "seam" => seam::run(&root, &args, locked),
        "kani" => kani::run(&root, &args),
        other => Err(format!(
            "unknown xtask '{other}' (expected: gate | quick | fmt | clippy | msrv | gate-repo | gate-types | gate-sql | test | seam | kani)"
        )),
    };

    match result {
        Ok(()) => {
            println!("xtask '{task}': PASS");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("xtask '{task}': FAIL — {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_all(root: &Path, locked: bool) -> Result<(), String> {
    run_fmt(root)?;
    run_clippy(root, locked)?;
    run_msrv(root, locked)?;
    run_gate_repo(root)?;
    run_gate_types(root)?;
    seam::gate(root)?;
    run_optional_external_checks(root)?;
    run_tests(root, locked)?;
    Ok(())
}

/// Fast inner-loop gate: formatting, repo/type gates, and library unit tests (the SQL audit is one).
fn run_quick(root: &Path, locked: bool) -> Result<(), String> {
    run_fmt(root)?;
    run_gate_repo(root)?;
    run_gate_types(root)?;
    let mut args = vec!["test", "--workspace", "--lib"];
    if locked {
        args.push("--locked");
    }
    run_cmd(root, "cargo", &args)
}

fn run_optional_external_checks(root: &Path) -> Result<(), String> {
    if Command::new("shellcheck")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        run_cmd(
            root,
            "shellcheck",
            &[
                "scripts/install.sh",
                "scripts/check-release.sh",
                "scripts/ci/native-deps.sh",
                "scripts/nanocode/check.sh",
                "scripts/wasm/check.sh",
                "scripts/wasm/build.sh",
                "scripts/bump-version.sh",
                "scripts/render-homebrew-formula.sh",
                "scripts/live/oidc-aws.sh",
                "scripts/live/oidc-gcp.sh",
                "scripts/live/common.sh",
            ],
        )?;
    }
    if Command::new("cargo")
        .args(["deny", "--version"])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        run_cmd(
            root,
            "cargo",
            &["deny", "check", "advisories", "licenses", "bans", "sources"],
        )?;
    }
    Ok(())
}

/// The SQL audit alone. The library tests run it too; CI also runs it this way, because this
/// builds `latch-cli` without the features that the rest of the workspace turns on.
fn run_gate_sql(root: &Path, locked: bool) -> Result<(), String> {
    let mut args = vec![
        "test",
        "-p",
        "latch-cli",
        "--lib",
        "store::queries::tests::gate_sql_all_registered_queries_indexed",
    ];
    if locked {
        args.push("--locked");
    }
    args.extend(["--", "--exact"]);
    run_cmd(root, "cargo", &args)
}

fn run_fmt(root: &Path) -> Result<(), String> {
    run_cmd(root, "cargo", &["fmt", "--all", "--", "--check"])
}

fn run_clippy(root: &Path, locked: bool) -> Result<(), String> {
    let mut args = vec!["clippy", "--workspace", "--all-targets"];
    if locked {
        args.push("--locked");
    }
    args.extend(["--", "-D", "warnings"]);
    run_cmd(root, "cargo", &args)
}

/// Checks the workspace on its oldest supported Rust, as CI's `msrv` job does. Says so when that
/// toolchain is not installed.
fn run_msrv(root: &Path, locked: bool) -> Result<(), String> {
    let manifest = root.join("Cargo.toml");
    let manifest =
        fs::read_to_string(&manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let toolchain = msrv_toolchain(&manifest).ok_or("Cargo.toml has no `rust-version`")?;
    let rustc = Command::new("rustup")
        .args(["which", "--toolchain", &toolchain, "rustc"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok());
    let Some(rustc) = rustc else {
        println!("xtask 'msrv': SKIPPED, `rustup toolchain install {toolchain}` to run it");
        return Ok(());
    };
    let mut args = vec!["run", &toolchain, "cargo", "check", "--workspace"];
    args.push("--all-targets");
    if locked {
        args.push("--locked");
    }
    // Named outright: another install's `rustc`, as Homebrew's, may come first on `PATH`, and
    // `rustup run` would check with that one.
    let status = Command::new("rustup")
        .current_dir(root)
        .env("RUSTC", rustc.trim())
        .args(&args)
        .status()
        .map_err(|e| format!("failed executing `rustup {}`: {e}", args.join(" ")))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("the workspace does not build on Rust {toolchain}"))
    }
}

/// The toolchain of the workspace's `rust-version`: a version of two parts is its first release.
fn msrv_toolchain(manifest: &str) -> Option<String> {
    let value = manifest
        .lines()
        .find_map(|line| line.trim().strip_prefix("rust-version"))?;
    let version = value.trim_start().strip_prefix('=')?.trim();
    let version = version.strip_prefix('"')?.split('"').next()?;
    Some(match version.split('.').count() {
        2 => format!("{version}.0"),
        _ => version.to_owned(),
    })
}

fn run_tests(root: &Path, locked: bool) -> Result<(), String> {
    let mut args = vec!["test", "--workspace"];
    if locked {
        args.push("--locked");
    }
    run_cmd(root, "cargo", &args)
}

fn run_gate_repo(root: &Path) -> Result<(), String> {
    // Check both git-tracked and untracked (non-ignored) files so new files are gated immediately.
    let output = Command::new("git")
        .current_dir(root)
        .args(["ls-files", "--cached", "--others", "--exclude-standard"])
        .output()
        .map_err(|e| format!("failed to run git ls-files: {e}"))?;
    if !output.status.success() {
        return Err("git ls-files returned non-zero status".to_owned());
    }

    let stdout = String::from_utf8(output.stdout)
        .map_err(|e| format!("non-UTF-8 path from git ls-files: {e}"))?;

    let mut violations = Vec::new();

    for rel in stdout.lines().filter(|l| !l.is_empty()) {
        let path = root.join(rel);
        if !path.is_file() {
            continue;
        }

        if let Some((top, _rest)) = rel.split_once('/') {
            if !ALLOWED_ROOT_DIRS.contains(&top) {
                violations.push(format!("disallowed top-level directory: {rel}"));
            }
        } else if !ALLOWED_ROOT_FILES.contains(&rel) {
            violations.push(format!("disallowed root file: {rel}"));
        }

        let meta = fs::metadata(&path).map_err(|e| format!("stat failed for {rel}: {e}"))?;
        let byte_len = meta.len() as usize;
        // Cargo writes the lockfile; its size follows the dependency tree.
        if byte_len > MAX_ANY_TRACKED_BYTES && rel != "Cargo.lock" {
            violations.push(format!(
                "{rel}: {byte_len} bytes exceeds max {MAX_ANY_TRACKED_BYTES}"
            ));
        }

        if rel.ends_with(".rs") {
            let content =
                fs::read_to_string(&path).map_err(|e| format!("read failed for {rel}: {e}"))?;
            let line_count = content.lines().count();
            if line_count > MAX_RS_LINES {
                violations.push(format!(
                    "{rel}: {line_count} lines exceeds max {MAX_RS_LINES}"
                ));
            }
            if byte_len > MAX_RS_BYTES {
                violations.push(format!(
                    "{rel}: {byte_len} bytes exceeds Rust source max {MAX_RS_BYTES}"
                ));
            }
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "gate-repo violations:\n  - {}",
            violations.join("\n  - ")
        ))
    }
}

fn run_gate_types(root: &Path) -> Result<(), String> {
    let mut violations = Vec::new();

    // 1. Check root Cargo.toml does not set `panic = "abort"` (incompatible with mlua Luau C++ FFI error unwind).
    let root_toml = root.join("Cargo.toml");
    let root_toml_text = fs::read_to_string(&root_toml)
        .map_err(|e| format!("failed reading {}: {e}", root_toml.display()))?;
    for (idx, raw_line) in root_toml_text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or_default().trim();
        if line.contains("panic") && line.contains("\"abort\"") {
            violations.push(format!(
                "Cargo.toml:{}: `panic = \"abort\"` breaks mlua Luau FFI error unwinding in release builds",
                idx + 1
            ));
        }
    }

    // 2. Check latch-kernel Cargo.toml dependencies (only before [dev-dependencies]).
    let kernel_toml = root.join("crates/latch-kernel/Cargo.toml");
    let toml_text = fs::read_to_string(&kernel_toml)
        .map_err(|e| format!("failed reading {}: {e}", kernel_toml.display()))?;
    let mut in_dev_deps = false;
    for (idx, raw_line) in toml_text.lines().enumerate() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_dev_deps = line.starts_with("[dev-dependencies");
            continue;
        }
        if in_dev_deps || line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some((dep_name, _)) = line.split_once('=') {
            let name = dep_name.trim().trim_end_matches(".workspace");
            if BANNED_KERNEL_DEPS.contains(&name) {
                violations.push(format!(
                    "crates/latch-kernel/Cargo.toml:{}: banned runtime/IO dependency '{name}'",
                    idx + 1
                ));
            }
        }
    }

    // 2. Check latch-kernel src/**/*.rs for forbidden I/O / async / secret types.
    let mut kernel_files = Vec::new();
    collect_rs_files(&root.join("crates/latch-kernel/src"), &mut kernel_files)?;
    for file in kernel_files {
        let rel = display_rel(root, &file);
        let text = fs::read_to_string(&file).map_err(|e| format!("read {rel}: {e}"))?;
        for (idx, raw_line) in text.lines().enumerate() {
            let line = strip_line_comment(raw_line);
            for &pat in BANNED_KERNEL_PATTERNS {
                if line.contains(pat) {
                    violations.push(format!(
                        "{rel}:{}: forbidden token '{pat}' in latch-kernel",
                        idx + 1
                    ));
                }
            }
        }
    }

    // 3. Verify AuthorizedHop enforcement on AuthorizedHttpClient::build_request (and no raw reqwest::Client in proxies).
    let upstream_rs = root.join("crates/latch/src/upstream.rs");
    let upstream_text = fs::read_to_string(&upstream_rs)
        .map_err(|e| format!("read {}: {e}", upstream_rs.display()))?;
    if !upstream_text.contains("struct AuthorizedHttpClient")
        || !upstream_text.contains("fn build_request")
        || !upstream_text.contains("AuthorizedHop")
    {
        violations.push(
            "crates/latch/src/upstream.rs: AuthorizedHttpClient::build_request must require AuthorizedHop"
                .to_owned(),
        );
    }

    // 4. Verify child Command spawns go exclusively through crates/latch/src/process.rs
    //    with env_clear() + SCRUBBED_ENV_KEYS, and no raw hardcoded env/config literals leak.
    let process_rs = root.join("crates/latch/src/process.rs");
    let process_text = fs::read_to_string(&process_rs)
        .map_err(|e| format!("read {}: {e}", process_rs.display()))?;
    if !process_text.contains(".env_clear()") || !process_text.contains("SCRUBBED_ENV_KEYS") {
        violations.push(
            "crates/latch/src/process.rs: must call .env_clear() and scrub brand::SCRUBBED_ENV_KEYS"
                .to_owned(),
        );
    }

    let mut shell_files = Vec::new();
    collect_rs_files(&root.join("crates/latch/src"), &mut shell_files)?;
    let mut sources = Vec::new();
    for file in shell_files {
        let rel = display_rel(root, &file);
        let text = fs::read_to_string(&file).map_err(|e| format!("read {rel}: {e}"))?;
        let mut in_cfg_test = false;
        for (idx, raw_line) in text.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.starts_with("#[cfg(test)]") {
                in_cfg_test = true;
            }
            if in_cfg_test {
                continue;
            }
            let line = strip_line_comment(raw_line);
            if rel != "crates/latch/src/process.rs" && line.contains("Command::new") {
                violations.push(format!(
                    "{rel}:{}: direct Command::new forbidden; use crate::process::scrubbed_command",
                    idx + 1
                ));
            }
            for &lit in BANNED_RAW_ENV_LITERALS {
                if line.contains(lit) {
                    violations.push(format!(
                        "{rel}:{}: hardcoded brand literal {lit} forbidden; use latch_kernel::brand",
                        idx + 1
                    ));
                }
            }
            if crosses_browser_fence(&rel, line) {
                violations.push(format!(
                    "{rel}:{}: only the files in BROWSER_USERS may use crate::browser",
                    idx + 1
                ));
            }
            if rel != "crates/latch/src/store/queries.rs"
                && rel != "crates/latch/src/store/browser/queries.rs"
                && rel != "crates/latch/src/store/queries_custody.rs"
                && rel != "crates/latch/src/store/queries_inbox.rs"
                && rel != "crates/latch/src/store/schema.rs"
            {
                for &sql_pat in SQL_DML_PATTERNS {
                    if line.contains(sql_pat) {
                        violations.push(format!(
                            "{rel}:{}: inline SQL '{sql_pat}' forbidden; register in crates/latch/src/store/queries.rs, browser/queries.rs, queries_custody.rs or queries_inbox.rs",
                            idx + 1
                        ));
                    }
                }
            }
            if matches!(
                rel.as_str(),
                "crates/latch/src/pipe/http_proxy/mod.rs"
                    | "crates/latch/src/pipe/http_proxy/leases.rs"
                    | "crates/latch/src/hub/proxy.rs"
                    | "crates/latch/src/hub/state.rs"
            ) && line.contains("reqwest::Client")
            {
                violations.push(format!(
                    "{rel}:{}: raw reqwest::Client forbidden in proxies; use crate::upstream::AuthorizedHttpClient",
                    idx + 1
                ));
            }
            if rel != "crates/latch/src/safe_http.rs"
                && (line.contains("reqwest::Client::new")
                    || line.contains("reqwest::Client::builder")
                    || line.contains("reqwest::get("))
            {
                violations.push(format!(
                    "{rel}:{}: raw reqwest client construction forbidden; use crate::safe_http::build_safe_client",
                    idx + 1
                ));
            }
            if rel != "crates/latch/src/pipe/mcp/eval.rs" && line.contains("mlua") {
                violations.push(format!(
                    "{rel}:{}: `mlua` must remain strictly isolated inside crates/latch/src/pipe/mcp/eval.rs",
                    idx + 1
                ));
            }
        }
        sources.push((rel, text));
    }

    // 5. Modules use only the ones below them.
    violations.extend(layers::violations(&sources));

    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "gate-types violations:\n  - {}",
            violations.join("\n  - ")
        ))
    }
}

fn crosses_browser_fence(rel: &str, line: &str) -> bool {
    !rel.starts_with("crates/latch/src/browser/")
        && !BROWSER_USERS.contains(&rel)
        && BROWSER_PATHS.iter().any(|path| line.contains(path))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed reading directory {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn strip_line_comment(line: &str) -> &str {
    match line.find("//") {
        Some(pos) => &line[..pos],
        None => line,
    }
}

fn display_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn run_cmd(root: &Path, program: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(program)
        .current_dir(root)
        .args(args)
        .status()
        .map_err(|e| format!("failed executing `{program} {}`: {e}", args.join(" ")))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "`{program} {}` exited with {status}",
            args.join(" ")
        ))
    }
}

fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot locate workspace root from xtask".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The gate checks the version the manifest promises, which is the one CI's `msrv` job uses.
    #[test]
    fn the_gate_checks_the_rust_version_ci_does() {
        let root = workspace_root().unwrap_or_default();
        let read = |path: &str| fs::read_to_string(root.join(path)).unwrap_or_default();
        let toolchain = msrv_toolchain(&read("Cargo.toml")).unwrap_or_default();
        assert!(toolchain.split('.').count() == 3, "{toolchain:?}");
        let ci = read(".github/workflows/ci.yml");
        assert!(ci.contains(&format!("dtolnay/rust-toolchain@{toolchain}\n")));
        assert_eq!(
            msrv_toolchain("rust-version = \"1.90.1\"").as_deref(),
            Some("1.90.1")
        );
        assert_eq!(msrv_toolchain("[package]"), None);
    }

    /// The repository paths under `spec/` and `scripts/` that `text` names, without documents and
    /// what only a comment names.
    fn named_paths(text: &str) -> Vec<&str> {
        text.lines()
            .filter(|line| !line.trim_start().starts_with(['#', '/']))
            .flat_map(|line| ["spec/", "scripts/"].map(|dir| (line, dir)))
            .flat_map(|(line, dir)| {
                line.match_indices(dir)
                    .map(move |(at, _)| (&line[at..], dir))
            })
            .filter_map(|(rest, dir)| {
                let end = rest
                    .find(|c: char| !c.is_ascii_alphanumeric() && !"/._-".contains(c))
                    .unwrap_or(rest.len());
                let path = rest[..end].trim_end_matches('.');
                (path != dir && !path.ends_with(".md")).then_some(path)
            })
            .collect()
    }

    /// A workflow with a path filter that misses one of its inputs passes by not running. This
    /// checks the `spec/` and `scripts/` files. It does not follow the Rust code P2 replays.
    #[test]
    fn workflow_filters_cover_inputs() {
        let root = workspace_root().unwrap_or_default();
        let read = |path: &str| fs::read_to_string(root.join(path)).unwrap_or_default();
        let weekly = read(".github/workflows/weekly.yml");
        for name in ["p2", "p5", "p6"] {
            let file = format!(".github/workflows/{name}.yml");
            let workflow = read(&file);
            let (triggers, jobs) = workflow.split_once("\njobs:\n").unwrap_or_default();
            let filter: Vec<&str> = triggers
                .lines()
                .filter_map(|line| line.strip_prefix("      - "))
                .collect();
            let covered = |path: &str| {
                filter.iter().any(|entry| match entry.strip_suffix("**") {
                    Some(dir) => format!("{path}/").starts_with(dir),
                    None => *entry == path,
                })
            };
            assert!(covered(&file), "{file} does not list itself");
            let inputs = named_paths(jobs);
            assert!(inputs.contains(&"scripts/formal-tools.sh"), "{inputs:?}");
            for input in inputs {
                assert!(covered(input), "{file} does not list {input}");
                // What a script it runs reads in turn.
                if input.ends_with(".sh") || input.ends_with(".mjs") {
                    let script = read(input).replace("'../", "'spec/");
                    for path in named_paths(&script) {
                        assert!(covered(path), "{file} does not list {path}, for {input}");
                    }
                }
            }
            // Main runs it whatever changed.
            assert!(weekly.contains(&format!("uses: ./{file}\n")), "{file}");
        }
        // The edge updater installs a commit once CI passed on its push to main.
        assert!(!read(".github/workflows/ci.yml").contains("paths"));
    }

    #[test]
    fn only_listed_files_reach_the_browser_module() {
        let line = "use crate::browser::policy;";
        assert!(crosses_browser_fence("crates/latch/src/budget.rs", line));
        assert!(!crosses_browser_fence(
            "crates/latch/src/daemon/mod.rs",
            line
        ));
        assert!(!crosses_browser_fence(
            "crates/latch/src/browser/card.rs",
            line
        ));
        // The command and the table module have names of their own.
        let own = "super::browser::command(rest, true)";
        assert!(!crosses_browser_fence("crates/latch/src/cli/hub.rs", own));
        // A file that no longer needs it leaves the list.
        let root = workspace_root().unwrap_or_default();
        for user in BROWSER_USERS {
            let text = fs::read_to_string(root.join(user)).unwrap_or_default();
            let uses = |line: &str| BROWSER_PATHS.iter().any(|path| line.contains(path));
            assert!(
                text.lines().any(|line| uses(strip_line_comment(line))),
                "{user}"
            );
        }
    }
}
