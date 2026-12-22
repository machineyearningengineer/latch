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
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::run_cmd;

const KANI_VERSION: &str = "0.68.0";
const HARNESS_CRATE: &str = "spec/kani";
const KERNEL_CRATE: &str = "crates/latch-kernel";

/// Harnesses that state a law the kernel does not satisfy yet, with the issue
/// that tracks the fix. They are skipped here so a fix cannot break `main`;
/// the lane that fixes the law deletes its entry in the same PR.
const KNOWN_FAILING: &[(&str, &str)] = &[];

/// Every harness the laws need, by name. `cargo kani list` must find each,
/// so deleting or renaming one fails the task instead of shrinking the
/// proof; a harness found beyond these is proved too.
const REQUIRED: &[&str] = &[
    "law1_intersection::law1_associative",
    "law1_intersection::law1_commutative_and_idempotent",
    "law1_intersection::law1_narrowing",
    "law2_fail_closed::law2_fail_closed_need",
    "law3_path::law3_canonical_path_idempotent_and_safe",
    "law4_traversal::law4_backslash",
    "law4_traversal::law4_dot",
    "law4_traversal::law4_dotdot",
    "law4_traversal::law4_dotdot_etc",
    "law4_traversal::law4_double_encoded_dot",
    "law4_traversal::law4_empty_segment",
    "law4_traversal::law4_encoded_backslash",
    "law4_traversal::law4_encoded_dot",
    "law4_traversal::law4_encoded_dotdot",
    "law4_traversal::law4_encoded_nul",
    "law4_traversal::law4_encoded_slash",
    "law4_traversal::law4_fragment",
    "law4_traversal::law4_inner_dot",
    "law4_traversal::law4_inner_dotdot",
    "law4_traversal::law4_query",
    "law4_traversal::law4_space",
    "law5_tool_wire::law5_tool_id_wire_bijective",
    "law5_tool_wire::law5_tool_id_wire_parse_inverse",
    "law6_attenuation::law6_codec_round_trip",
    "law6_attenuation::law6_revoked_root_refused",
    "law6_attenuation::law6_stripped_caveat_refused",
    "law6_attenuation::law6_tampered_signature_refused",
    "law6_attenuation::law6_widening_a_to_a",
    "law6_attenuation::law6_widening_a_to_ab",
    "law6_attenuation::law6_widening_a_to_all",
    "law6_attenuation::law6_widening_a_to_b",
    "law6_attenuation::law6_widening_a_to_none",
    "law6_attenuation::law6_widening_ab_to_a",
    "law6_attenuation::law6_widening_ab_to_b",
    "law6_attenuation::law6_widening_all_to_a",
    "law6_attenuation::law6_widening_all_to_all",
    "law7_witness::law7_witness_soundness_with_obo",
    "law7_witness::law7_witness_soundness_without_obo",
    "law8_money::law8_money_decimal_parse_format_exact",
];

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
        if REQUIRED.contains(name) {
            return Err(format!(
                "`{name}` is required and cannot be skipped; mark its law not proven instead"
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
    let results = results_path(root);
    args.extend(["--export-json", &results]);
    // Kani requires `--cbmc-args` to come last.
    args.extend(["--cbmc-args", "--unwindset", &unwindset]);
    run_kani(root, &args, harnesses, Covers::Required)
}

/// Where Kani writes its per-check results (`--export-json`).
fn results_path(root: &Path) -> String {
    root.join("target/kani-results.json")
        .to_string_lossy()
        .into_owned()
}

/// latch-kernel's own harnesses, each named, so an empty list fails instead
/// of passing: Kani 0.68 reports success when nothing matches.
fn prove_kernel(root: &Path) -> Result<(), String> {
    let harnesses = list(root, KERNEL_CRATE)?;
    if harnesses.is_empty() {
        return Err(format!("no Kani harnesses in {KERNEL_CRATE}"));
    }
    let results = results_path(root);
    let mut args = vec![
        "kani",
        "-p",
        "latch-kernel",
        "-Z",
        "unstable-options",
        "--export-json",
        &results,
        "--exact",
    ];
    let names: Vec<&str> = harnesses.iter().map(String::as_str).collect();
    for harness in &names {
        args.extend(["--harness", harness]);
    }
    run_kani(root, &args, &names, Covers::Optional)
}

/// Runs `cargo` with `args`, echoing its output, and fails unless it exits 0,
/// Kani checked exactly the harnesses in `names` and every `kani::cover!` was
/// satisfied: Kani 0.68 exits 0 with an unsatisfied cover, which would let a
/// harness whose interesting case became unreachable pass. Then checks the
/// per-check results Kani wrote with `--export-json`.
fn run_kani(root: &Path, args: &[&str], names: &[&str], covers: Covers) -> Result<(), String> {
    let results = results_path(root);
    match fs::remove_file(&results) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("remove {results}: {e}")),
    }
    let mut child = Command::new("cargo")
        .current_dir(root)
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed executing `cargo {}`: {e}", args.join(" ")))?;
    let stdout = child.stdout.take().ok_or("no stdout from cargo kani")?;
    let mut output = String::new();
    for line in BufReader::new(stdout).lines() {
        let line = line.map_err(|e| format!("read cargo kani output: {e}"))?;
        println!("{line}");
        output.push_str(&line);
        output.push('\n');
    }
    let status = child
        .wait()
        .map_err(|e| format!("wait for cargo kani: {e}"))?;
    if !status.success() {
        return Err(format!("`cargo {}` exited with {status}", args.join(" ")));
    }
    check_output(&output, names.len(), covers)?;
    let json = fs::read_to_string(&results).map_err(|e| format!("read {results}: {e}"))?;
    check_results(&json, names, covers)
}

/// Checks Kani's `--export-json` results. Kani reports success while every
/// assertion is unreachable, as long as no check fails, and its summary does
/// not say which checks are the law's own. So each harness listed in `names`
/// must have a result, and every check located in the harness's own source
/// file in the `assertion` category (its `assert!`s, unwraps and the
/// division checks Kani files there too) must have succeeded, and every
/// cover there been satisfied: none unreachable, undetermined or failed.
/// Other checks there must not fail or be undetermined. At least one
/// assertion must be checked, and with `Covers::Required` at least one
/// cover.
fn check_results(json: &str, names: &[&str], covers: Covers) -> Result<(), String> {
    let root: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("kani results: {e}"))?;
    let str_at = |v: &serde_json::Value, path: &[&str]| -> Option<String> {
        let mut v = v;
        for key in path {
            v = v.get(key)?;
        }
        v.as_str().map(str::to_owned)
    };
    let metadata = root["harness_metadata"]
        .as_array()
        .ok_or("kani results: no harness_metadata")?;
    let results = root["verification_results"]["results"]
        .as_array()
        .ok_or("kani results: no verification_results")?;
    let mut seen = Vec::new();
    for result in results {
        let name =
            str_at(result, &["harness_id"]).ok_or("kani results: a result without a harness")?;
        let file = metadata
            .iter()
            .find(|m| str_at(m, &["pretty_name"]).as_deref() == Some(name.as_str()))
            .and_then(|m| str_at(m, &["source", "file"]))
            .ok_or_else(|| format!("kani results: no source file for {name}"))?;
        let checks = result["checks"]
            .as_array()
            .ok_or_else(|| format!("kani results: no checks for {name}"))?;
        let (mut assertions, mut cover_count) = (0, 0);
        for check in checks {
            if str_at(check, &["location", "file"]).as_deref() != Some(file.as_str()) {
                continue;
            }
            let status = str_at(check, &["status"]).unwrap_or_default();
            let category = str_at(check, &["category"]).unwrap_or_default();
            // Generated checks (pointer, overflow) on a branch the harness
            // never takes may be unreachable; assertions and covers may not.
            let ok = match category.as_str() {
                "cover" => {
                    cover_count += 1;
                    status == "Satisfied"
                }
                "assertion" => {
                    assertions += 1;
                    status == "Success"
                }
                _ => status == "Success" || status == "Unreachable",
            };
            if !ok {
                let line = str_at(check, &["location", "line"]).unwrap_or_default();
                let what = str_at(check, &["description"]).unwrap_or_default();
                return Err(format!(
                    "kani: harness {name}: {category} at {file}:{line} is {status}: {what}"
                ));
            }
        }
        if assertions == 0 {
            return Err(format!(
                "kani: harness {name}: no assertion in {file} was checked"
            ));
        }
        if covers == Covers::Required && cover_count == 0 {
            return Err(format!("kani: harness {name}: no cover in {file}"));
        }
        seen.push(name);
    }
    seen.sort();
    let mut want: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    want.sort();
    if seen != want {
        return Err(format!(
            "kani results: expected harnesses {want:?}, got {seen:?}"
        ));
    }
    Ok(())
}

/// Whether each harness must report a satisfied `kani::cover!`. The law
/// harnesses each carry at least one, which shows their assumptions leave
/// some input; latch-kernel's own harnesses carry none.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Covers {
    Required,
    Optional,
}

/// Checks Kani's output: `expected` harnesses checked, and in each harness's
/// block one `VERIFICATION:- SUCCESSFUL`, a `** 0 of N failed` summary with
/// N > 0 (a harness whose body never runs checks nothing and still passes),
/// and every cover property satisfied, with at least one when `covers` is
/// `Required`.
fn check_output(output: &str, expected: usize, covers: Covers) -> Result<(), String> {
    let mut blocks: Vec<(&str, Vec<&str>)> = Vec::new();
    for line in output.lines() {
        if let Some(name) = line.strip_prefix("Checking harness ") {
            blocks.push((name.trim_end_matches("..."), Vec::new()));
        } else if let Some((_, lines)) = blocks.last_mut() {
            lines.push(line.trim());
        }
    }
    if blocks.len() != expected {
        return Err(format!(
            "kani: expected {expected} harnesses checked, saw {}",
            blocks.len()
        ));
    }
    for (name, lines) in &blocks {
        check_harness(lines, covers).map_err(|e| format!("kani: harness {name}: {e}"))?;
    }
    Ok(())
}

fn check_harness(lines: &[&str], covers: Covers) -> Result<(), String> {
    let verified = lines
        .iter()
        .filter(|l| **l == "VERIFICATION:- SUCCESSFUL")
        .count();
    if verified != 1 {
        return Err("not verified".to_owned());
    }
    let mut checks = 0;
    let mut cover_lines = 0;
    for line in lines {
        let Some(rest) = line.strip_prefix("** ") else {
            continue;
        };
        // `** N of M failed` or `** N of M cover properties satisfied`, either
        // of which may end with a note such as ` (2 unreachable)` or
        // ` (1 undetermined, 2 unreachable)`. Kani counts unreachable checks
        // in M and still reports success, so a harness whose assertions are
        // all unreachable would otherwise pass.
        if let Some((counts, note)) = rest.split_once(" cover properties satisfied") {
            let (n, m) = counts_of(counts, line)?;
            let (unreachable, undetermined) = note_of(note, line)?;
            if n != m || unreachable > 0 || undetermined > 0 {
                return Err(format!("an unsatisfied cover: `{line}`"));
            }
            if m == 0 {
                return Err(format!("no cover properties: `{line}`"));
            }
            cover_lines += 1;
        } else if let Some((counts, note)) = rest.split_once(" failed") {
            let (n, m) = counts_of(counts, line)?;
            let (unreachable, undetermined) = note_of(note, line)?;
            if n != 0 || undetermined > 0 {
                return Err(format!("a failed or undetermined check: `{line}`"));
            }
            if m <= unreachable {
                return Err(format!("no reachable properties checked: `{line}`"));
            }
            checks += 1;
        }
    }
    if checks != 1 {
        return Err(format!(
            "expected one `** 0 of N failed` summary, saw {checks}"
        ));
    }
    if covers == Covers::Required && cover_lines != 1 {
        return Err(
            "no cover summary: each law harness needs a satisfied `kani::cover!`".to_owned(),
        );
    }
    Ok(())
}

/// The unreachable and undetermined counts in a summary's note, such as
/// ` (1 undetermined, 2 unreachable)`. Anything else in the note is refused.
fn note_of(note: &str, line: &str) -> Result<(u64, u64), String> {
    let note = note.trim();
    if note.is_empty() {
        return Ok((0, 0));
    }
    let unreadable = || format!("unreadable summary: `{line}`");
    let inner = note
        .strip_prefix('(')
        .and_then(|n| n.strip_suffix(')'))
        .ok_or_else(unreadable)?;
    let (mut unreachable, mut undetermined) = (0, 0);
    // Kani 0.68 joins the notes with `,` (cbmc_property_renderer.rs).
    for part in inner.split(',') {
        let (count, kind) = part.trim().split_once(' ').ok_or_else(unreadable)?;
        let count: u64 = count.parse().map_err(|_| unreadable())?;
        match kind {
            "unreachable" => unreachable += count,
            "undetermined" => undetermined += count,
            _ => return Err(unreadable()),
        }
    }
    Ok((unreachable, undetermined))
}

fn counts_of(counts: &str, line: &str) -> Result<(u64, u64), String> {
    let parse = |s: Option<&str>| s.and_then(|s| s.trim().parse::<u64>().ok());
    let mut parts = counts.split(" of ");
    match (parse(parts.next()), parse(parts.next()), parts.next()) {
        (Some(n), Some(m), None) => Ok((n, m)),
        _ => Err(format!("unreadable summary: `{line}`")),
    }
}

/// Every harness in `spec/kani`, checked to belong to a law with a `memcmp`
/// bound, with every law 1 to 8 present.
fn law_harnesses(root: &Path) -> Result<Vec<String>, String> {
    let found = list(root, HARNESS_CRATE)?;
    check_inventory(&found)?;
    Ok(found)
}

fn check_inventory(found: &[String]) -> Result<(), String> {
    if let Some(missing) = REQUIRED.iter().find(|r| !found.iter().any(|h| h == *r)) {
        return Err(format!("required harness `{missing}` is missing"));
    }
    if let Some(stray) = found.iter().find(|h| {
        !h.split_once("::")
            .is_some_and(|(module, _)| MEMCMP_BOUNDS.iter().any(|(law, _)| module.starts_with(law)))
    }) {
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

/// The harness names in a `kani-list.json`: every name in its
/// `standard-harnesses`, which must number what its `totals` says. A
/// contract harness is refused, since nothing here runs one.
fn parse_list(text: &str) -> Result<Vec<String>, String> {
    let json: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("kani-list.json: {e}"))?;
    let names = |key: &str| -> Result<Vec<String>, String> {
        let files = json
            .get(key)
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| format!("kani-list.json has no `{key}` object"))?;
        let mut names = Vec::new();
        for (file, list) in files {
            let list = list
                .as_array()
                .ok_or_else(|| format!("kani-list.json: `{key}.{file}` is not a list"))?;
            for name in list {
                let name = name
                    .as_str()
                    .ok_or_else(|| format!("kani-list.json: a name in `{key}.{file}`"))?;
                names.push(name.to_owned());
            }
        }
        let total = json
            .get("totals")
            .and_then(|t| t.get(key))
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("kani-list.json has no `totals.{key}`"))?;
        if u64::try_from(names.len()).ok() != Some(total) {
            return Err(format!(
                "kani-list.json lists {} `{key}` but totals say {total}",
                names.len()
            ));
        }
        Ok(names)
    };
    if !names("contract-harnesses")?.is_empty() {
        return Err("contract harnesses are not run by cargo xtask kani".to_owned());
    }
    let mut found = names("standard-harnesses")?;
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
  "totals": { "standard-harnesses": 3, "contract-harnesses": 0, "functions-under-contract": 0 }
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
    fn list_keeps_a_harness_at_the_crate_root() {
        let rooted = LIST
            .replace(
                r#""law4_traversal::law4_dotdot""#,
                r#""law4_traversal::law4_dotdot", "root_proof""#,
            )
            .replace(r#""standard-harnesses": 3"#, r#""standard-harnesses": 4"#);
        assert!(
            parse_list(&rooted)
                .unwrap()
                .contains(&"root_proof".to_owned())
        );
        // And the inventory refuses it, since it belongs to no law.
        let mut found: Vec<String> = REQUIRED.iter().map(|s| (*s).to_owned()).collect();
        found.push("root_proof".to_owned());
        assert!(check_inventory(&found).is_err());
    }

    #[test]
    fn list_must_match_its_totals() {
        let short = LIST.replace(r#""standard-harnesses": 3"#, r#""standard-harnesses": 4"#);
        assert!(parse_list(&short).is_err());
    }

    #[test]
    fn list_refuses_contract_harnesses() {
        let with_contract = LIST
            .replace(
                r#""contract-harnesses": {}"#,
                r#""contract-harnesses": { "a.rs": ["law1_x::law1_y"] }"#,
            )
            .replace(r#""contract-harnesses": 0"#, r#""contract-harnesses": 1"#);
        assert_eq!(
            parse_list(&with_contract).unwrap_err(),
            "contract harnesses are not run by cargo xtask kani"
        );
    }

    #[test]
    fn inventory_needs_every_required_harness_and_a_bound() {
        let mut all: Vec<String> = REQUIRED.iter().map(|s| (*s).to_owned()).collect();
        assert!(check_inventory(&all).is_ok());
        all.push("law3_path::law3_extra".to_owned());
        assert!(check_inventory(&all).is_ok());
        all.push("other::harness".to_owned());
        assert!(check_inventory(&all).is_err());
        all.pop();
        // A crate-root harness named like a law module is not in one.
        all.push("law1_root".to_owned());
        assert!(check_inventory(&all).is_err());
        all.pop();
        let forward = all
            .iter()
            .position(|h| h == "law5_tool_wire::law5_tool_id_wire_bijective")
            .unwrap();
        all.remove(forward);
        assert!(check_inventory(&all).is_err());
    }

    #[test]
    fn required_harnesses_cover_every_law() {
        for law in 1..=8 {
            assert!(
                REQUIRED
                    .iter()
                    .any(|h| h.starts_with(&format!("law{law}_")))
            );
        }
    }

    const RUN: &str = "Checking harness a...\n\nVERIFICATION RESULT:\n ** 0 of 3 failed (1 unreachable)\n\n ** 2 of 2 cover properties satisfied\n\n\nVERIFICATION:- SUCCESSFUL\nChecking harness b...\n\nVERIFICATION RESULT:\n ** 0 of 1 failed\n\n ** 1 of 1 cover properties satisfied\n\nVERIFICATION:- SUCCESSFUL\n";

    #[test]
    fn output_needs_every_harness_verified_and_every_cover_satisfied() {
        assert!(check_output(RUN, 2, Covers::Required).is_ok());
        assert!(check_output(RUN, 3, Covers::Required).is_err());
        let unsatisfied = RUN.replace("2 of 2 cover", "1 of 2 cover");
        assert!(check_output(&unsatisfied, 2, Covers::Required).is_err());
        // Kani 0.68's line when assumptions make covers unreachable.
        let unreachable = RUN.replace(
            "2 of 2 cover properties satisfied",
            "0 of 2 cover properties satisfied (2 unreachable)",
        );
        assert!(check_output(&unreachable, 2, Covers::Required).is_err());
        let failed = RUN.replacen("VERIFICATION:- SUCCESSFUL", "VERIFICATION:- FAILED", 1);
        assert!(check_output(&failed, 2, Covers::Required).is_err());
        // Both successes in one block do not make up for the other.
        let moved = RUN.replacen("\nVERIFICATION:- SUCCESSFUL\nChecking", "\nChecking", 1)
            + "VERIFICATION:- SUCCESSFUL\n";
        assert!(check_output(&moved, 2, Covers::Required).is_err());
    }

    #[test]
    fn output_refuses_a_harness_that_checks_nothing() {
        // A body that never runs: Kani 0.68 reports success with no checks.
        let empty = RUN.replace(" ** 0 of 1 failed", " ** 0 of 0 failed");
        assert!(check_output(&empty, 2, Covers::Optional).is_err());
        let missing = RUN.replace(" ** 0 of 1 failed\n", "");
        assert!(check_output(&missing, 2, Covers::Optional).is_err());
        let no_covers = RUN.replace(" ** 1 of 1 cover properties satisfied\n", "");
        assert!(check_output(&no_covers, 2, Covers::Required).is_err());
        assert!(check_output(&no_covers, 2, Covers::Optional).is_ok());
        let zero_covers = RUN.replace("1 of 1 cover", "0 of 0 cover");
        assert!(check_output(&zero_covers, 2, Covers::Optional).is_err());
    }

    #[test]
    fn output_refuses_unreachable_or_undetermined_checks() {
        // A satisfied cover, then contradictory assumptions: the only
        // assertion is unreachable and Kani still reports success.
        let all_unreachable = RUN.replace(" ** 0 of 1 failed", " ** 0 of 1 failed (1 unreachable)");
        let no_covers = all_unreachable.replace(" ** 1 of 1 cover properties satisfied\n", "");
        for covers in [Covers::Required, Covers::Optional] {
            assert!(check_output(&all_unreachable, 2, covers).is_err());
            let undetermined =
                RUN.replace(" ** 0 of 1 failed", " ** 0 of 1 failed (1 undetermined)");
            assert!(check_output(&undetermined, 2, covers).is_err());
            let both = RUN.replace(
                "0 of 3 failed (1 unreachable)",
                "0 of 3 failed (1 undetermined,1 unreachable)",
            );
            assert!(check_output(&both, 2, covers).is_err());
            let odd = RUN.replace("(1 unreachable)", "(1 skipped)");
            assert!(check_output(&odd, 2, covers).is_err());
        }
        assert!(check_output(&no_covers, 2, Covers::Optional).is_err());
        // Some unreachable checks are fine while others are reached.
        assert!(check_output(RUN, 2, Covers::Required).is_ok());
    }

    fn results(checks: &str) -> String {
        format!(
            r#"{{"harness_metadata":[{{"pretty_name":"law9::h","source":{{"file":"spec/kani/src/law9.rs"}}}}],
            "verification_results":{{"results":[{{"harness_id":"law9::h","status":"Success","checks":[{checks}]}}]}}}}"#
        )
    }

    fn check(status: &str, category: &str, file: &str) -> String {
        format!(
            r#"{{"status":"{status}","category":"{category}","description":"d","location":{{"file":"{file}","line":"1"}}}}"#
        )
    }

    #[test]
    fn results_need_every_own_check_reached() {
        let law = "spec/kani/src/law9.rs";
        let good = [
            check("Success", "assertion", law),
            check("Satisfied", "cover", law),
            check("Unreachable", "pointer_dereference", "src/elsewhere.rs"),
        ]
        .join(",");
        assert!(check_results(&results(&good), &["law9::h"], Covers::Required).is_ok());
        assert!(check_results(&results(&good), &["law9::h", "law9::g"], Covers::Required).is_err());
        // A satisfied cover, then contradictory assumptions: the law's own
        // assertion is unreachable, and Kani still reports success.
        let hidden = [
            check("Satisfied", "cover", law),
            check("Unreachable", "assertion", law),
        ]
        .join(",");
        for covers in [Covers::Required, Covers::Optional] {
            assert!(check_results(&results(&hidden), &["law9::h"], covers).is_err());
        }
        let undetermined = [
            check("Undetermined", "assertion", law),
            check("Satisfied", "cover", law),
        ]
        .join(",");
        assert!(check_results(&results(&undetermined), &["law9::h"], Covers::Optional).is_err());
        // A generated check on a branch never taken may be unreachable, but
        // not undetermined.
        let mut arithmetic = [
            check("Success", "assertion", law),
            check("Satisfied", "cover", law),
            check("Unreachable", "arithmetic_overflow", law),
        ];
        assert!(
            check_results(
                &results(&arithmetic.join(",")),
                &["law9::h"],
                Covers::Required
            )
            .is_ok()
        );
        arithmetic[2] = check("Undetermined", "arithmetic_overflow", law);
        assert!(
            check_results(
                &results(&arithmetic.join(",")),
                &["law9::h"],
                Covers::Required
            )
            .is_err()
        );
        let no_cover = check("Success", "assertion", law);
        assert!(check_results(&results(&no_cover), &["law9::h"], Covers::Required).is_err());
        assert!(check_results(&results(&no_cover), &["law9::h"], Covers::Optional).is_ok());
        let only_elsewhere = check("Success", "assertion", "src/elsewhere.rs");
        assert!(check_results(&results(&only_elsewhere), &["law9::h"], Covers::Optional).is_err());
    }

    #[test]
    fn known_failing_names_law_harnesses() {
        for (name, _) in KNOWN_FAILING {
            assert!(name.starts_with("law"), "{name}");
            assert!(!REQUIRED.contains(name), "{name} is required");
        }
    }
}
