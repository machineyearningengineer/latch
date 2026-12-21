//! `cargo xtask kani`: prove the kernel laws in `spec/kani` with Kani.
//!
//! - `kani setup`: install the pinned `kani-verifier` and its toolchain;
//! - `kani version`: print the pinned version (CI keys its Kani cache on it);
//! - `kani`: check the installed Kani is the pinned version, then prove every
//!   harness in `spec/kani/src` except those in [`KNOWN_FAILING`];
//! - `kani --law N`: the same, for law `N`'s harnesses only (CI runs one law
//!   per job);
//! - `kani --harness NAME`: prove one harness, known-failing or not;
//! - `kani --kernel`: prove the harnesses inside `latch-kernel` itself
//!   (`policy.rs`, verdict combination).
//!
//! A missing or different Kani fails the task; it never skips.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::run_cmd;

const KANI_VERSION: &str = "0.68.0";
const HARNESS_DIR: &str = "spec/kani/src";

/// Harnesses that state a law the kernel does not satisfy yet, with the issue
/// that tracks the fix. They are skipped here so a fix cannot break `main`;
/// the lane that fixes the law deletes its entry in the same PR.
const KNOWN_FAILING: &[(&str, &str)] = &[(
    "law5_tool_wire::law5_tool_id_wire_bijective",
    "route keys ending in `_` break the wire bijection; lane A, issue #52",
)];

/// The `memcmp` unwind bound for each law's harnesses, by module prefix.
/// Every other loop is bounded by the harness's `#[kani::unwind]`; `memcmp`
/// gets its own bound because it compares whole strings and signed messages,
/// which are far longer than any other loop runs. CBMC unrolls a comparison
/// of symbolic length all the way to the bound, so each law gets the
/// smallest bound that covers its longest comparison; a bound that is too
/// small fails the proof with an unwinding assertion, never passes it.
const MEMCMP_BOUNDS: &[(&str, u32)] = &[
    ("law1_", 8),
    ("law2_", 146),
    ("law3_", 8),
    ("law4_", 20),
    ("law5_", 12),
    ("law6_", 172),
    ("law7_", 146),
    ("law8_", 24),
];

pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let rest: Vec<&str> = args
        .iter()
        .skip_while(|a| *a != "kani")
        .skip(1)
        .map(String::as_str)
        .collect();
    match rest.as_slice() {
        ["setup"] => setup(root),
        ["version"] => {
            println!("{KANI_VERSION}");
            Ok(())
        }
        [] => {
            check_version(root)?;
            prove_all(root, "")
        }
        ["--law", law] if !law.is_empty() && law.bytes().all(|b| b.is_ascii_digit()) => {
            check_version(root)?;
            prove_all(root, &format!("law{law}_"))
        }
        ["--harness", name] => {
            check_version(root)?;
            prove(root, &[name])
        }
        ["--kernel"] => {
            check_version(root)?;
            run_cmd(root, "cargo", &["kani", "-p", "latch-kernel"])
        }
        _ => Err(
            "expected: kani | kani setup | kani version | kani --law N | kani --harness NAME | kani --kernel"
                .to_owned(),
        ),
    }
}

fn setup(root: &Path) -> Result<(), String> {
    run_cmd(
        root,
        "cargo",
        &[
            "install",
            "--locked",
            "kani-verifier",
            "--version",
            KANI_VERSION,
        ],
    )?;
    run_cmd(root, "cargo", &["kani", "setup"])
}

fn check_version(root: &Path) -> Result<(), String> {
    let output = Command::new("cargo")
        .current_dir(root)
        .args(["kani", "--version"])
        .output()
        .map_err(|e| format!("cannot run `cargo kani --version`: {e}"))?;
    let version = String::from_utf8_lossy(&output.stdout);
    if output.status.success() && version.split_whitespace().any(|w| w == KANI_VERSION) {
        Ok(())
    } else {
        Err(format!(
            "Kani {KANI_VERSION} is required (found `{}`); run `cargo xtask kani setup`",
            version.trim()
        ))
    }
}

/// Proves every harness whose module starts with `module_prefix` (all of
/// them for `""`), skipping [`KNOWN_FAILING`].
fn prove_all(root: &Path, module_prefix: &str) -> Result<(), String> {
    let harnesses = harnesses(root)?;
    for (name, why) in KNOWN_FAILING {
        if !harnesses.iter().any(|h| h == name) {
            return Err(format!(
                "KNOWN_FAILING names `{name}`, which is not a harness"
            ));
        }
        if name.starts_with(module_prefix) {
            println!("kani: skipping {name}: {why}");
        }
    }
    let run: Vec<&str> = harnesses
        .iter()
        .map(String::as_str)
        .filter(|h| h.starts_with(module_prefix))
        .filter(|h| !KNOWN_FAILING.iter().any(|(name, _)| name == h))
        .collect();
    if run.is_empty() {
        return Err(format!("no harnesses in modules `{module_prefix}*`"));
    }
    prove(root, &run)
}

/// Proves `harnesses`, one law at a time so each gets its `memcmp` bound.
fn prove(root: &Path, harnesses: &[&str]) -> Result<(), String> {
    if let Some(stray) = harnesses
        .iter()
        .find(|h| !MEMCMP_BOUNDS.iter().any(|(law, _)| h.starts_with(law)))
    {
        return Err(format!("`{stray}` has no entry in MEMCMP_BOUNDS"));
    }
    let mut failed = Vec::new();
    for (law, bound) in MEMCMP_BOUNDS {
        let group: Vec<&str> = harnesses
            .iter()
            .copied()
            .filter(|h| h.starts_with(law))
            .collect();
        if !group.is_empty() && prove_group(root, &group, *bound).is_err() {
            failed.push(law.trim_end_matches('_'));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("kani: proofs failed for {}", failed.join(", ")))
    }
}

fn prove_group(root: &Path, harnesses: &[&str], memcmp_bound: u32) -> Result<(), String> {
    let unwindset = format!("memcmp.0:{memcmp_bound}");
    let mut args = vec![
        "kani",
        "-p",
        "latch-kani",
        "-Z",
        "stubbing",
        "-Z",
        "unstable-options",
        // Two CBMC processes at a time: the largest harnesses take several GB
        // each, and a hosted runner has 16 GB.
        "-j",
        "2",
        "--output-format",
        "terse",
        "--exact",
    ];
    for harness in harnesses {
        args.extend(["--harness", harness]);
    }
    // Kani requires `--cbmc-args` to come last.
    args.extend(["--cbmc-args", "--unwindset", &unwindset]);
    run_cmd(root, "cargo", &args)
}

/// Every `fn law…` in the harness sources, qualified by its module.
/// The harness a source line declares: `fn law…(` directly, or `name!(law…,`
/// through a macro that expands to one `#[kani::proof]` fn per call.
fn harness_name(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let (rest, end) = match line.strip_prefix("fn ") {
        Some(rest) => (rest, '('),
        None => (&line[line.find("!(")? + 2..], ','),
    };
    let name = &rest[..rest.find(end)?];
    let law = name.strip_prefix("law")?;
    let digits = law.bytes().take_while(u8::is_ascii_digit).count();
    let valid = digits > 0
        && law[digits..].starts_with('_')
        && name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric());
    valid.then_some(name)
}

fn harnesses(root: &Path) -> Result<Vec<String>, String> {
    let dir = root.join(HARNESS_DIR);
    let mut found = Vec::new();
    let entries = fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        let Some(module) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !module.starts_with("law") {
            continue;
        }
        let text =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        for line in text.lines() {
            if let Some(name) = harness_name(line) {
                found.push(format!("{module}::{name}"));
            }
        }
    }
    found.sort();
    if found.is_empty() {
        return Err(format!("no `fn law…` harnesses under {HARNESS_DIR}"));
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harness_names_come_from_fns_and_macro_calls() {
        assert_eq!(
            harness_name("    fn law1_associative() {"),
            Some("law1_associative")
        );
        assert_eq!(
            harness_name("attack!(law4_dotdot, 8, \"/..\");"),
            Some("law4_dotdot")
        );
        assert_eq!(
            harness_name("fn witness_soundness(obo: Option<Policy>) {"),
            None
        );
        assert_eq!(harness_name("let x = vec![law];"), None);
        assert_eq!(harness_name("assert!(law_ok(x));"), None);
    }

    #[test]
    fn every_harness_has_a_memcmp_bound_and_known_failing_exists() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let found = harnesses(root).unwrap();
        for harness in &found {
            assert!(
                MEMCMP_BOUNDS
                    .iter()
                    .any(|(law, _)| harness.starts_with(law)),
                "{harness} has no memcmp bound"
            );
        }
        for (name, _) in KNOWN_FAILING {
            assert!(found.iter().any(|h| h == name), "{name} is not a harness");
        }
        for law in 1..=8 {
            assert!(
                found.iter().any(|h| h.starts_with(&format!("law{law}_"))),
                "law {law} has no harness"
            );
        }
    }
}
