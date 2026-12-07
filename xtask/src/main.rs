//! Mechanical repository, type-boundary, lint, and test gates (`cargo xtask gate`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const MAX_RS_LINES: usize = 800;
const MAX_RS_BYTES: usize = 36 * 1024;
const MAX_ANY_TRACKED_BYTES: usize = 100 * 1024;

const ALLOWED_ROOT_FILES: &[&str] = &[
    ".gitignore",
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
];

const ALLOWED_ROOT_DIRS: &[&str] = &[
    ".cargo", ".github", "assets", "bench", "crates", "docs", "npm", "scripts", "site", "xtask",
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

const SQL_DML_PATTERNS: &[&str] = &["SELECT ", "INSERT INTO ", "UPDATE ", "DELETE FROM "];

fn main() -> ExitCode {
    let task = std::env::args().nth(1).unwrap_or_else(|| "gate".to_owned());
    let root = match workspace_root() {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("xtask error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let result = match task.as_str() {
        "gate" => run_all(&root),
        "fmt" => run_fmt(&root),
        "clippy" => run_clippy(&root),
        "gate-repo" => run_gate_repo(&root),
        "gate-types" => run_gate_types(&root),
        "gate-sql" => run_gate_sql(&root),
        "test" => run_tests(&root),
        other => Err(format!(
            "unknown xtask '{other}' (expected: gate | fmt | clippy | gate-repo | gate-types | gate-sql | test)"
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

fn run_all(root: &Path) -> Result<(), String> {
    run_fmt(root)?;
    run_clippy(root)?;
    run_gate_repo(root)?;
    run_gate_types(root)?;
    run_gate_sql(root)?;
    run_tests(root)?;
    Ok(())
}

fn run_gate_sql(root: &Path) -> Result<(), String> {
    run_cmd(
        root,
        "cargo",
        &[
            "test",
            "-p",
            "latch-cli",
            "--lib",
            "store::queries::tests::gate_sql_all_registered_queries_indexed",
            "--",
            "--exact",
        ],
    )
}

fn run_fmt(root: &Path) -> Result<(), String> {
    run_cmd(root, "cargo", &["fmt", "--all", "--", "--check"])
}

fn run_clippy(root: &Path) -> Result<(), String> {
    run_cmd(
        root,
        "cargo",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    )
}

fn run_tests(root: &Path) -> Result<(), String> {
    run_cmd(root, "cargo", &["test", "--workspace"])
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
        if byte_len > MAX_ANY_TRACKED_BYTES {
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

    // 3. Verify AuthorizedHop enforcement on UpstreamClient::send.
    let upstream_rs = root.join("crates/latch/src/upstream.rs");
    let upstream_text = fs::read_to_string(&upstream_rs)
        .map_err(|e| format!("read {}: {e}", upstream_rs.display()))?;
    if !upstream_text.contains("fn send") || !upstream_text.contains("AuthorizedHop") {
        violations.push(
            "crates/latch/src/upstream.rs: UpstreamClient::send must require AuthorizedHop"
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
            if rel != "crates/latch/src/store/queries.rs"
                && rel != "crates/latch/src/store/schema.rs"
            {
                for &sql_pat in SQL_DML_PATTERNS {
                    if line.contains(sql_pat) {
                        violations.push(format!(
                            "{rel}:{}: inline SQL '{sql_pat}' forbidden; register in crates/latch/src/store/queries.rs",
                            idx + 1
                        ));
                    }
                }
            }
            if rel != "crates/latch/src/pipe/mcp/eval.rs" && line.contains("mlua") {
                violations.push(format!(
                    "{rel}:{}: `mlua` must remain strictly isolated inside crates/latch/src/pipe/mcp/eval.rs",
                    idx + 1
                ));
            }
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "gate-types violations:\n  - {}",
            violations.join("\n  - ")
        ))
    }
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
