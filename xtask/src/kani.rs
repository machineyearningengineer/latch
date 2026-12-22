//! `cargo xtask kani`: prove the kernel laws in `spec/kani` with Kani.
//!
//! - `kani setup`: install the pinned `kani-verifier` and its toolchain;
//! - `kani version`: print the pinned version (CI keys its Kani cache on it);
//! - `kani`: check the installed Kani is the pinned version, then prove every
//!   harness in `spec/kani/src` except those in [`KNOWN_FAILING`];
//! - `kani --law N`: the same, for law `N`'s harnesses only (CI runs one law
//!   per job);
//! - `kani --harness NAME`: prove one harness, known-failing or not;
//! - `kani harnesses`: print, as the last line, a JSON array of the harnesses
//!   `kani` would prove (CI runs one job per harness);
//! - `kani --kernel`: prove the harnesses inside `latch-kernel` itself
//!   (`policy.rs`, verdict combination).
//!
//! Harnesses come from `cargo kani list`, which reads them from the compiled
//! crate, so a harness the compiler sees is never left out. Every law must
//! have at least one harness, and `--kernel` at least one. A missing or
//! different Kani fails the task; it never skips.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::run_cmd;

const KANI_VERSION: &str = "0.68.0";
const HARNESS_CRATE: &str = "spec/kani";
const KERNEL_CRATE: &str = "crates/latch-kernel";

/// Harnesses that state a law the kernel does not satisfy yet, with the issue
/// that tracks the fix. They are skipped here so a fix cannot break `main`;
/// the lane that fixes the law deletes its entry in the same PR.
const KNOWN_FAILING: &[(&str, &str)] = &[];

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
        ["harnesses"] => {
            check_version(root)?;
            let run = to_prove(root, "")?;
            let quoted: Vec<String> = run.iter().map(|h| format!("\"{h}\"")).collect();
            println!("[{}]", quoted.join(","));
            Ok(())
        }
        ["--harness", name] => {
            check_version(root)?;
            if !law_harnesses(root)?.iter().any(|h| h == name) {
                return Err(format!("`{name}` is not a harness in {HARNESS_CRATE}"));
            }
            prove(root, &[name])
        }
        ["--kernel"] => {
            check_version(root)?;
            prove_kernel(root)
        }
        _ => Err(
            "expected: kani | kani setup | kani version | kani harnesses | kani --law N | kani --harness NAME | kani --kernel"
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
    let run = to_prove(root, module_prefix)?;
    let run: Vec<&str> = run.iter().map(String::as_str).collect();
    prove(root, &run)
}

/// The harnesses whose module starts with `module_prefix`, less
/// [`KNOWN_FAILING`]; an error if that leaves none.
fn to_prove(root: &Path, module_prefix: &str) -> Result<Vec<String>, String> {
    let harnesses = law_harnesses(root)?;
    for (name, why) in KNOWN_FAILING {
        if !harnesses.iter().any(|h| h == name) {
            return Err(format!(
                "KNOWN_FAILING names `{name}`, which is not a harness"
            ));
        }
        if name.starts_with(module_prefix) {
            eprintln!("kani: skipping {name}: {why}");
        }
    }
    let run: Vec<String> = harnesses
        .into_iter()
        .filter(|h| h.starts_with(module_prefix))
        .filter(|h| !KNOWN_FAILING.iter().any(|(name, _)| name == h))
        .collect();
    if run.is_empty() {
        return Err(format!("no harnesses in modules `{module_prefix}*`"));
    }
    Ok(run)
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
        // One CBMC process at a time: the largest harnesses take over 7 GB,
        // and two of them overflow a 16 GB hosted runner.
        "-j",
        "1",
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

/// latch-kernel's own harnesses, each named, so an empty list fails instead
/// of passing: Kani 0.68 reports success when nothing matches.
fn prove_kernel(root: &Path) -> Result<(), String> {
    let harnesses = list(root, KERNEL_CRATE)?;
    if harnesses.is_empty() {
        return Err(format!("no Kani harnesses in {KERNEL_CRATE}"));
    }
    let mut args = vec!["kani", "-p", "latch-kernel", "--exact"];
    for harness in &harnesses {
        args.extend(["--harness", harness.as_str()]);
    }
    run_cmd(root, "cargo", &args)
}

/// Every harness in `spec/kani`, checked to belong to a law with a `memcmp`
/// bound, with every law 1 to 8 present.
fn law_harnesses(root: &Path) -> Result<Vec<String>, String> {
    let found = list(root, HARNESS_CRATE)?;
    check_inventory(&found)?;
    Ok(found)
}

fn check_inventory(found: &[String]) -> Result<(), String> {
    if let Some(stray) = found
        .iter()
        .find(|h| !MEMCMP_BOUNDS.iter().any(|(law, _)| h.starts_with(law)))
    {
        return Err(format!(
            "`{stray}` is not in a `lawN_` module with a MEMCMP_BOUNDS entry"
        ));
    }
    for law in 1..=8 {
        if !found.iter().any(|h| h.starts_with(&format!("law{law}_"))) {
            return Err(format!("law {law} has no Kani harness"));
        }
    }
    Ok(())
}

/// The harnesses `cargo kani list` finds in the crate at `crate_dir`. It
/// writes `kani-list.json` into the directory it runs in; this reads and
/// removes it.
fn list(root: &Path, crate_dir: &str) -> Result<Vec<String>, String> {
    let dir = root.join(crate_dir);
    let out = dir.join("kani-list.json");
    let _ = fs::remove_file(&out);
    let flags: &[&str] = if crate_dir == HARNESS_CRATE {
        &["kani", "list", "-Z", "stubbing", "--format", "json"]
    } else {
        &["kani", "list", "--format", "json"]
    };
    run_cmd(&dir, "cargo", flags)?;
    let text = fs::read_to_string(&out).map_err(|e| format!("read {}: {e}", out.display()))?;
    let _ = fs::remove_file(&out);
    parse_list(&text)
}

/// The harness names in a `kani-list.json`: every string in its
/// `standard-harnesses` object that is a path (`module::name`). A contract
/// harness is refused, since nothing here runs one.
fn parse_list(text: &str) -> Result<Vec<String>, String> {
    let section = |key: &str| -> Result<&str, String> {
        let start = text
            .find(&format!("\"{key}\""))
            .ok_or_else(|| format!("kani-list.json has no `{key}`"))?;
        let body = &text[start..];
        let open = body.find('{').ok_or("kani-list.json is malformed")?;
        let close = body.find('}').ok_or("kani-list.json is malformed")?;
        Ok(&body[open + 1..close])
    };
    if section("contract-harnesses")?.contains("::") {
        return Err("contract harnesses are not run by cargo xtask kani".to_owned());
    }
    let mut found: Vec<String> = section("standard-harnesses")?
        .split('"')
        .skip(1)
        .step_by(2)
        .filter(|s| s.contains("::"))
        .map(str::to_owned)
        .collect();
    found.sort();
    found.dedup();
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = r#"{
  "kani-version": "0.68.0",
  "file-version": "0.1",
  "standard-harnesses": {
    "spec/kani/src/ideal.rs": [
      "law2_fail_closed::law2_fail_closed_need",
      "law6_attenuation::law6_codec_round_trip"
    ],
    "spec/kani/src/law4_traversal.rs": [
      "law4_traversal::law4_dotdot"
    ]
  },
  "contract-harnesses": {},
  "contracts": [],
  "totals": { "standard-harnesses": 3 }
}"#;

    #[test]
    fn list_gives_every_standard_harness_and_no_paths() {
        assert_eq!(
            parse_list(LIST).unwrap(),
            [
                "law2_fail_closed::law2_fail_closed_need",
                "law4_traversal::law4_dotdot",
                "law6_attenuation::law6_codec_round_trip",
            ]
        );
    }

    #[test]
    fn list_refuses_contract_harnesses() {
        let with_contract = LIST.replace(
            r#""contract-harnesses": {}"#,
            r#""contract-harnesses": { "a.rs": ["law1_x::law1_y"] }"#,
        );
        assert!(parse_list(&with_contract).is_err());
    }

    #[test]
    fn inventory_needs_every_law_and_a_bound() {
        let mut all: Vec<String> = (1..=8).map(|n| format!("law{n}_m::law{n}_h")).collect();
        assert!(check_inventory(&all).is_ok());
        all.push("other::harness".to_owned());
        assert!(check_inventory(&all).is_err());
        all.pop();
        all.remove(3);
        assert!(check_inventory(&all).is_err());
    }

    #[test]
    fn known_failing_names_law_harnesses() {
        for (name, _) in KNOWN_FAILING {
            assert!(name.starts_with("law"), "{name}");
        }
    }
}
