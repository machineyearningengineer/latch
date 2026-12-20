//! `cargo xtask seam`: generate, check and export the seam contract
//! (`seam/`, docs/SEAM.md "Wire").
//!
//! - `generate`: regenerate `seam/v1/ts` with the pinned generators in
//!   `scripts/seam`, and the fixtures from their Rust builders;
//! - `check`: fail if the generated TypeScript differs from what is
//!   committed, then run the fixtures through both decoders;
//! - `export --out DIR`: copy the `seam/` tree of `HEAD` to DIR with a
//!   `SHA256SUMS` manifest, and print the manifest's SHA-256 (the digest
//!   Relay's `seam.lock` records).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::run_cmd;

const SCHEMA: &str = "seam/v1/seam.schema.json";
const TS_DIR: &str = "seam/v1/ts";
const CODEGEN_DIR: &str = "scripts/seam";
const MANIFEST: &str = "SHA256SUMS";

pub fn run(root: &Path, args: &[String], locked: bool) -> Result<(), String> {
    let sub = args
        .iter()
        .skip_while(|a| *a != "seam")
        .nth(1)
        .map(String::as_str);
    match sub {
        Some("generate") => generate(root, locked),
        Some("check") => {
            check_generated(root)?;
            check_fixtures(root, locked)
        }
        Some("export") => {
            let out = args
                .iter()
                .skip_while(|a| *a != "--out")
                .nth(1)
                .ok_or("seam export needs --out DIR")?;
            let digest = export(root, Path::new(out))?;
            println!("{digest}");
            Ok(())
        }
        _ => Err("expected: seam generate | seam check | seam export --out DIR".to_owned()),
    }
}

/// The checks `cargo xtask gate` runs; the Rust fixtures run with the
/// workspace tests.
pub fn gate(root: &Path) -> Result<(), String> {
    check_generated(root)?;
    run_cmd(root, "node", &["seam/v1/ts/check-fixtures.mjs"])
}

fn generate(root: &Path, locked: bool) -> Result<(), String> {
    ensure_codegen(root)?;
    let validate_dir = root.join(TS_DIR).join("validate");
    if validate_dir.exists() {
        fs::remove_dir_all(&validate_dir).map_err(|e| format!("remove {TS_DIR}/validate: {e}"))?;
    }
    run_cmd(root, "node", &["scripts/seam/gen-ts.mjs", SCHEMA, TS_DIR])?;
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).env("SEAM_WRITE_FIXTURES", "1").args([
        "test",
        "-p",
        "latch-seam",
        "--test",
        "fixtures",
    ]);
    if locked {
        cmd.arg("--locked");
    }
    let status = cmd.status().map_err(|e| format!("cargo test: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("writing the fixtures failed".to_owned())
    }
}

/// Regenerates the TypeScript into a scratch directory and compares it with
/// the committed files byte for byte.
fn check_generated(root: &Path) -> Result<(), String> {
    ensure_codegen(root)?;
    let scratch = root.join("target").join("seam-check");
    if scratch.exists() {
        fs::remove_dir_all(&scratch).map_err(|e| format!("clear {}: {e}", scratch.display()))?;
    }
    fs::create_dir_all(&scratch).map_err(|e| format!("create {}: {e}", scratch.display()))?;
    let out = scratch.to_string_lossy().into_owned();
    run_cmd(root, "node", &["scripts/seam/gen-ts.mjs", SCHEMA, &out])?;
    let generated = files_under(&scratch)?;
    let committed: Vec<PathBuf> = files_under(&root.join(TS_DIR))?
        .into_iter()
        .filter(|p| {
            p.starts_with("validate")
                || p == Path::new("validate.mjs")
                || p == Path::new("types.ts")
        })
        .collect();
    let mut differ = Vec::new();
    for rel in &generated {
        let want = fs::read(scratch.join(rel)).map_err(|e| format!("read: {e}"))?;
        if fs::read(root.join(TS_DIR).join(rel)).ok().as_deref() != Some(want.as_slice()) {
            differ.push(rel.display().to_string());
        }
    }
    for rel in &committed {
        if !generated.contains(rel) {
            differ.push(format!("{} (no longer generated)", rel.display()));
        }
    }
    if differ.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "generated TypeScript differs from {SCHEMA} (run `cargo xtask seam generate`): {}",
            differ.join(", ")
        ))
    }
}

fn check_fixtures(root: &Path, locked: bool) -> Result<(), String> {
    run_cmd(root, "node", &["seam/v1/ts/check-fixtures.mjs"])?;
    let mut args = vec!["test", "-p", "latch-seam"];
    if locked {
        args.push("--locked");
    }
    run_cmd(root, "cargo", &args)
}

/// Installs the pinned generators from `scripts/seam/package-lock.json`
/// unless the installed ones came from this exact lockfile.
fn ensure_codegen(root: &Path) -> Result<(), String> {
    let dir = root.join(CODEGEN_DIR);
    let lock = fs::read(dir.join("package-lock.json"))
        .map_err(|e| format!("read {CODEGEN_DIR}/package-lock.json: {e}"))?;
    let want = hex(&Sha256::digest(&lock));
    let stamp = dir.join("node_modules").join(".latch-seam-lock");
    if fs::read_to_string(&stamp).is_ok_and(|have| have == want) {
        return Ok(());
    }
    run_cmd(
        &dir,
        "npm",
        &["ci", "--ignore-scripts", "--no-audit", "--no-fund"],
    )?;
    fs::write(&stamp, want).map_err(|e| format!("write {}: {e}", stamp.display()))
}

fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .map_err(|e| format!("git {}: {e}", args.join(" ")))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Copies every file under `seam/` in `HEAD` to `out`, from the committed
/// blobs rather than the working tree, writes the `SHA256SUMS` manifest and
/// returns its SHA-256 in hex. Only regular files are exported.
fn export(root: &Path, out: &Path) -> Result<String, String> {
    if out.exists()
        && fs::read_dir(out)
            .map_err(|e| format!("read {}: {e}", out.display()))?
            .next()
            .is_some()
    {
        return Err(format!("{} is not empty", out.display()));
    }
    let listed = git(
        root,
        &["ls-tree", "-r", "-z", "--full-tree", "HEAD", "--", "seam"],
    )?;
    // Each entry: "<mode> <type> <object>\t<path>".
    let mut entries: Vec<(String, String)> = Vec::new();
    for entry in listed.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        let entry =
            String::from_utf8(entry.to_vec()).map_err(|e| format!("non-UTF-8 path: {e}"))?;
        let (meta, path) = entry
            .split_once('\t')
            .ok_or_else(|| format!("unexpected ls-tree entry {entry}"))?;
        let mut meta = meta.split(' ');
        let (mode, object) = (meta.next().unwrap_or(""), meta.nth(1).unwrap_or(""));
        if mode != "100644" && mode != "100755" {
            return Err(format!(
                "{path} has mode {mode}; the export holds regular files only"
            ));
        }
        entries.push((path.to_owned(), object.to_owned()));
    }
    entries.sort();
    if entries.is_empty() {
        return Err("HEAD has no seam/ tree".to_owned());
    }
    let mut manifest = String::new();
    for (path, object) in &entries {
        let rel = path
            .strip_prefix("seam/")
            .ok_or_else(|| format!("unexpected path {path}"))?;
        if rel == MANIFEST {
            return Err(format!("seam/{MANIFEST} is reserved for the export"));
        }
        let bytes = git(root, &["cat-file", "blob", object])?;
        if bytes.contains(&b'\r') {
            return Err(format!(
                "{path} has a carriage return; the export is LF only"
            ));
        }
        let dest = out.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        fs::write(&dest, &bytes).map_err(|e| format!("write {}: {e}", dest.display()))?;
        let _ = writeln!(manifest, "{}  {rel}", hex(&Sha256::digest(&bytes)));
    }
    fs::write(out.join(MANIFEST), &manifest).map_err(|e| format!("write {MANIFEST}: {e}"))?;
    Ok(hex(&Sha256::digest(manifest.as_bytes())))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Every file under `dir`, relative to it, sorted.
fn files_under(dir: &Path) -> Result<Vec<PathBuf>, String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
        for entry in fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
            let path = entry
                .map_err(|e| format!("read {}: {e}", dir.display()))?
                .path();
            if path.is_dir() {
                walk(base, &path, out)?;
            } else if let Ok(rel) = path.strip_prefix(base) {
                out.push(rel.to_path_buf());
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out)?;
    out.sort();
    Ok(out)
}
