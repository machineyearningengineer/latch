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

mod loops;
mod verdict;

use verdict::{Covers, Owner, check_jobs, check_output, check_results};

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
    "law1_intersection::law1_arguments_narrow",
    "law1_intersection::law1_caps_narrow_higher_both",
    "law1_intersection::law1_caps_narrow_higher_first",
    "law1_intersection::law1_caps_narrow_higher_neither",
    "law1_intersection::law1_caps_narrow_higher_second",
    "law1_intersection::law1_caps_narrow_lower_both",
    "law1_intersection::law1_caps_narrow_lower_first",
    "law1_intersection::law1_caps_narrow_lower_neither",
    "law1_intersection::law1_caps_narrow_lower_second",
    "law1_intersection::law1_caps_narrow_same",
    "law1_intersection::law1_narrowing_higher",
    "law1_intersection::law1_narrowing_lower",
    "law1_intersection::law1_narrowing_same",
    "law1_intersection::law1_order_of_argument_rules_000",
    "law1_intersection::law1_order_of_argument_rules_001",
    "law1_intersection::law1_order_of_argument_rules_010",
    "law1_intersection::law1_order_of_argument_rules_011",
    "law1_intersection::law1_order_of_argument_rules_100",
    "law1_intersection::law1_order_of_argument_rules_101",
    "law1_intersection::law1_order_of_argument_rules_110",
    "law1_intersection::law1_order_of_argument_rules_111",
    "law1_intersection::law1_order_of_blocked_tools_000",
    "law1_intersection::law1_order_of_blocked_tools_001",
    "law1_intersection::law1_order_of_blocked_tools_010",
    "law1_intersection::law1_order_of_blocked_tools_011",
    "law1_intersection::law1_order_of_blocked_tools_100",
    "law1_intersection::law1_order_of_blocked_tools_101",
    "law1_intersection::law1_order_of_blocked_tools_110",
    "law1_intersection::law1_order_of_blocked_tools_111",
    "law1_intersection::law1_order_of_http_rules",
    "law1_intersection::law1_order_of_method_sets_000",
    "law1_intersection::law1_order_of_method_sets_001",
    "law1_intersection::law1_order_of_method_sets_010",
    "law1_intersection::law1_order_of_method_sets_011",
    "law1_intersection::law1_order_of_method_sets_100",
    "law1_intersection::law1_order_of_method_sets_101",
    "law1_intersection::law1_order_of_method_sets_110",
    "law1_intersection::law1_order_of_method_sets_111",
    "law1_intersection::law1_order_of_methods_000",
    "law1_intersection::law1_order_of_methods_001",
    "law1_intersection::law1_order_of_methods_010",
    "law1_intersection::law1_order_of_methods_011",
    "law1_intersection::law1_order_of_methods_100",
    "law1_intersection::law1_order_of_methods_101",
    "law1_intersection::law1_order_of_methods_110",
    "law1_intersection::law1_order_of_methods_111",
    "law1_intersection::law1_order_of_needs_000",
    "law1_intersection::law1_order_of_needs_001",
    "law1_intersection::law1_order_of_needs_010",
    "law1_intersection::law1_order_of_needs_011",
    "law1_intersection::law1_order_of_needs_100",
    "law1_intersection::law1_order_of_needs_101",
    "law1_intersection::law1_order_of_needs_110",
    "law1_intersection::law1_order_of_needs_111",
    "law1_intersection::law1_order_of_paths",
    "law1_intersection::law1_order_of_routes",
    "law1_intersection::law1_order_of_tool_rules",
    "law1_intersection::law1_order_of_tools",
    "law1_intersection::law1_union_absorbs_higher",
    "law1_intersection::law1_union_absorbs_lower",
    "law1_intersection::law1_union_is_associative_111",
    "law1_intersection::law1_union_is_associative_113",
    "law1_intersection::law1_union_is_associative_123",
    "law1_intersection::law1_union_is_associative_131",
    "law1_intersection::law1_union_is_associative_132",
    "law1_intersection::law1_union_is_associative_133",
    "law1_intersection::law1_union_is_associative_213",
    "law1_intersection::law1_union_is_associative_231",
    "law1_intersection::law1_union_is_associative_311",
    "law1_intersection::law1_union_is_associative_312",
    "law1_intersection::law1_union_is_associative_313",
    "law1_intersection::law1_union_is_associative_321",
    "law1_intersection::law1_union_is_associative_331",
    "law1_intersection::law1_union_is_commutative",
    "law1_intersection::law1_union_is_idempotent",
    "law2_fail_closed::law2_hop_refuses_missing_need",
    "law2_fail_closed::law2_missing_need_denies_1_1",
    "law2_fail_closed::law2_missing_need_denies_1_2",
    "law2_fail_closed::law2_missing_need_denies_1_3",
    "law2_fail_closed::law2_missing_need_denies_2_1",
    "law2_fail_closed::law2_missing_need_denies_2_2",
    "law2_fail_closed::law2_missing_need_denies_2_3",
    "law2_fail_closed::law2_missing_need_denies_3_1",
    "law2_fail_closed::law2_missing_need_denies_3_2",
    "law2_fail_closed::law2_missing_need_denies_3_3",
    "law2_fail_closed::law2_missing_need_denies_empty_context",
    "law2_fail_closed::law2_policy_decides_as_its_layer",
    "law3_path::law3_accepted_is_canonical_2_to_4",
    "law3_path::law3_accepted_is_canonical_5",
    "law3_path::law3_canonical_is_unchanged_1_to_4",
    "law3_path::law3_canonical_is_unchanged_5",
    "law3_path::law3_child_is_unchanged_4",
    "law3_path::law3_child_is_unchanged_5",
    "law3_path::law3_escaped_path_matches_alike",
    "law3_path::law3_escaped_prefix_matches_alike",
    "law3_path::law3_leading_slash_required_1_to_4",
    "law3_path::law3_leading_slash_required_5",
    "law3_path::law3_prefix_match",
    "law3_path::law3_sibling_is_unchanged_4",
    "law3_path::law3_sibling_is_unchanged_5",
    "law3_path::law3_suffix_keeps_canonical",
    "law4_traversal::law4_backslash",
    "law4_traversal::law4_dot",
    "law4_traversal::law4_dotdot",
    "law4_traversal::law4_dotdot_etc",
    "law4_traversal::law4_dotdot_etc_after_3",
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
    "law5_tool_wire::law5_joined_parses_back",
    "law5_tool_wire::law5_parse_is_grammar",
    "law5_tool_wire::law5_parsed_is_joined",
    "law5_tool_wire::law5_wire_name_is_joined_1",
    "law5_tool_wire::law5_wire_name_is_joined_2",
    "law5_tool_wire::law5_wire_name_is_joined_3_to_5",
    "law6_attenuation::law6_attenuates_as_written_0_0",
    "law6_attenuation::law6_attenuates_as_written_0_1",
    "law6_attenuation::law6_attenuates_as_written_1_1",
    "law6_attenuation::law6_encodes_as_written_0_0",
    "law6_attenuation::law6_encodes_as_written_0_1",
    "law6_attenuation::law6_encodes_as_written_1_0",
    "law6_attenuation::law6_encodes_as_written_1_1",
    "law6_attenuation::law6_encodes_as_written_a_route",
    "law6_attenuation::law6_revoked_0_0",
    "law6_attenuation::law6_revoked_0_1",
    "law6_attenuation::law6_revoked_1_1",
    "law6_attenuation::law6_stripped_0_0",
    "law6_attenuation::law6_stripped_0_1",
    "law6_attenuation::law6_stripped_1_1",
    "law6_attenuation::law6_subset_is_set_inclusion",
    "law6_attenuation::law6_tampered_0_0",
    "law6_attenuation::law6_tampered_0_1",
    "law6_attenuation::law6_tampered_1_1",
    "law6_attenuation::law6_verifies_0_0",
    "law6_attenuation::law6_verifies_0_1",
    "law6_attenuation::law6_verifies_1_1",
    "law6_attenuation::law6_verifies_a_route",
    "law6_attenuation::law6_widening_refused_0_0",
    "law6_attenuation::law6_widening_refused_0_1",
    "law6_attenuation::law6_widening_refused_1_0",
    "law6_attenuation::law6_widening_refused_1_1",
    "law6_attenuation::law6_written_decodes_0_0",
    "law6_attenuation::law6_written_decodes_0_1",
    "law6_attenuation::law6_written_decodes_1_0",
    "law6_attenuation::law6_written_decodes_1_1",
    "law6_attenuation::law6_written_decodes_a_route",
    "law7_witness::law7_allow_yields_a_hop",
    "law7_witness::law7_allow_yields_a_hop_obo_higher",
    "law7_witness::law7_allow_yields_a_hop_obo_lower",
    "law7_witness::law7_allow_yields_a_hop_obo_same",
    "law7_witness::law7_broken_rule_refuses_allow_approved",
    "law7_witness::law7_broken_rule_refuses_allow_unapproved",
    "law7_witness::law7_broken_rule_refuses_deny_approved",
    "law7_witness::law7_broken_rule_refuses_deny_unapproved",
    "law7_witness::law7_broken_rule_refuses_gate_approved",
    "law7_witness::law7_broken_rule_refuses_gate_unapproved",
    "law7_witness::law7_broken_rule_refuses_hide_approved",
    "law7_witness::law7_broken_rule_refuses_hide_unapproved",
    "law7_witness::law7_deny_refuses",
    "law7_witness::law7_deny_refuses_obo_higher",
    "law7_witness::law7_deny_refuses_obo_lower",
    "law7_witness::law7_deny_refuses_obo_same",
    "law7_witness::law7_every_verdict_is_reached_http",
    "law7_witness::law7_every_verdict_is_reached_tool",
    "law7_witness::law7_gate_refuses_wrong_approval",
    "law7_witness::law7_gate_refuses_wrong_approval_obo_higher",
    "law7_witness::law7_gate_refuses_wrong_approval_obo_lower",
    "law7_witness::law7_gate_refuses_wrong_approval_obo_same",
    "law7_witness::law7_gate_requires_approval",
    "law7_witness::law7_gate_requires_approval_obo_higher",
    "law7_witness::law7_gate_requires_approval_obo_lower",
    "law7_witness::law7_gate_requires_approval_obo_same",
    "law7_witness::law7_gate_takes_its_approval",
    "law7_witness::law7_gate_takes_its_approval_obo_higher",
    "law7_witness::law7_gate_takes_its_approval_obo_lower",
    "law7_witness::law7_gate_takes_its_approval_obo_same",
    "law7_witness::law7_hide_refuses",
    "law7_witness::law7_hide_refuses_obo_higher",
    "law7_witness::law7_hide_refuses_obo_lower",
    "law7_witness::law7_hide_refuses_obo_same",
    "law8_money::law8_currency_must_match_3_3",
    "law8_money::law8_currency_must_match_3_4",
    "law8_money::law8_currency_must_match_4_3",
    "law8_money::law8_currency_must_match_4_4",
    "law8_money::law8_formats_as_written_1_2",
    "law8_money::law8_formats_as_written_1_3",
    "law8_money::law8_formats_as_written_1_4",
    "law8_money::law8_formats_as_written_1_5",
    "law8_money::law8_formats_as_written_1_6",
    "law8_money::law8_formats_as_written_2_2",
    "law8_money::law8_formats_as_written_2_3",
    "law8_money::law8_formats_as_written_2_4",
    "law8_money::law8_formats_as_written_2_5",
    "law8_money::law8_formats_as_written_2_6",
    "law8_money::law8_formats_as_written_3_2",
    "law8_money::law8_formats_as_written_3_3",
    "law8_money::law8_formats_as_written_3_4",
    "law8_money::law8_formats_as_written_3_5",
    "law8_money::law8_formats_as_written_3_6",
    "law8_money::law8_written_parses_exactly_1_2",
    "law8_money::law8_written_parses_exactly_1_3",
    "law8_money::law8_written_parses_exactly_1_4",
    "law8_money::law8_written_parses_exactly_1_5",
    "law8_money::law8_written_parses_exactly_1_6",
    "law8_money::law8_written_parses_exactly_2_2",
    "law8_money::law8_written_parses_exactly_2_3",
    "law8_money::law8_written_parses_exactly_2_4",
    "law8_money::law8_written_parses_exactly_2_5",
    "law8_money::law8_written_parses_exactly_2_6",
    "law8_money::law8_written_parses_exactly_3_2",
    "law8_money::law8_written_parses_exactly_3_3",
    "law8_money::law8_written_parses_exactly_3_4",
    "law8_money::law8_written_parses_exactly_3_5",
    "law8_money::law8_written_parses_exactly_3_6",
];

/// The CBMC settings for one law's harnesses, by module prefix.
struct Law {
    prefix: &'static str,
    /// The `memcmp` unwind bound. Every other loop is bounded by the
    /// harness's `#[kani::unwind]` or by [`loops`]; `memcmp` gets its own
    /// bound because it compares whole strings and signed messages, which
    /// are far longer than any other loop runs. A bound that is too small
    /// fails the proof with an unwinding assertion, never passes it.
    memcmp: u32,
    /// The largest array CBMC tracks element by element, if not its default
    /// of 64. The heap is made of byte arrays, so with a larger limit CBMC
    /// sees the constants a heap object holds. It changes only how long a
    /// proof takes, never what it proves.
    arrays: Option<u32>,
    /// Whether to hold every `BTreeSet` to one node ([`loops`]).
    trees: bool,
}

const fn law(prefix: &'static str, memcmp: u32, arrays: Option<u32>, trees: bool) -> Law {
    Law {
        prefix,
        memcmp,
        arrays,
        trees,
    }
}

const LAWS: &[Law] = &[
    law("law1_", 8, Some(2048), true),
    law("law2_", 146, Some(2048), true),
    law("law3_", 8, None, false),
    law("law4_", 20, None, false),
    law("law5_", 12, None, false),
    law("law6_", 172, Some(1024), true),
    law("law7_", 146, Some(2048), true),
    law("law8_", 24, Some(1024), false),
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
            // Listing compiles every harness, so only for one not known here.
            if !REQUIRED.contains(name) && !law_harnesses(root)?.iter().any(|h| h == name) {
                return Err(format!("`{name}` is not a harness in {HARNESS_CRATE}"));
            }
            prove(root, &[name])
        }
        ["--kernel"] => {
            check_version(root)?;
            prove_kernel(root)
        }
        ["jobs", pages, harnesses] => {
            let pages = fs::read_to_string(pages).map_err(|e| format!("read {pages}: {e}"))?;
            let harnesses: Vec<String> =
                serde_json::from_str(harnesses).map_err(|e| format!("harness list: {e}"))?;
            check_jobs(&pages, &harnesses)
        }
        _ => Err(
            "expected: kani | kani setup | kani version | kani harnesses | kani --law N | kani --harness NAME | kani --kernel | kani jobs PAGES.json HARNESSES"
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
        .find(|h| !LAWS.iter().any(|law| h.starts_with(law.prefix)))
    {
        return Err(format!("`{stray}` has no entry in LAWS"));
    }
    let mut failed = Vec::new();
    for law in LAWS {
        let group: Vec<&str> = harnesses
            .iter()
            .copied()
            .filter(|h| h.starts_with(law.prefix))
            .collect();
        if let Err(e) = prove_law(root, &group, law) {
            failed.push(format!("{} ({e})", law.prefix.trim_end_matches('_')));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("kani: proofs failed for {}", failed.join(", ")))
    }
}

/// Proves one law's harnesses: each that has loop bounds of its own
/// ([`loops`]) by itself, since CBMC refuses a bound for a loop the harness
/// does not have, and the rest together. Tries them all before failing.
fn prove_law(root: &Path, harnesses: &[&str], law: &Law) -> Result<(), String> {
    let mut rest = Vec::new();
    let mut failed = Vec::new();
    for harness in harnesses {
        match loops::unwindset(root, harness, law)? {
            Some(unwindset) => {
                if let Err(e) = prove_group(root, &[harness], &unwindset, law.arrays) {
                    failed.push(format!("{harness}: {e}"));
                }
            }
            None => rest.push(*harness),
        }
    }
    if !rest.is_empty()
        && let Err(e) = prove_group(root, &rest, &format!("memcmp.0:{}", law.memcmp), law.arrays)
    {
        failed.push(e);
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; "))
    }
}

fn prove_group(
    root: &Path,
    harnesses: &[&str],
    unwindset: &str,
    arrays: Option<u32>,
) -> Result<(), String> {
    let arrays = arrays.map(|n| n.to_string());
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
    args.extend(["--cbmc-args", "--unwindset", unwindset]);
    if let Some(arrays) = &arrays {
        args.extend(["--max-field-sensitivity-array-size", arrays]);
    }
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
    let owner = match covers {
        Covers::Required => Owner::LawModule("spec/kani/src"),
        Covers::Optional => Owner::Source,
    };
    check_results(&json, names, covers, owner)
}

/// Every harness in `spec/kani`, checked to belong to a law in [`LAWS`], with every law 1 to 8 present.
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
            .is_some_and(|(module, _)| LAWS.iter().any(|law| module.starts_with(law.prefix)))
    }) {
        return Err(format!(
            "`{stray}` is not in a `lawN_` module with an entry in LAWS"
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
            .position(|h| h == "law5_tool_wire::law5_parsed_is_joined")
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

    #[test]
    fn known_failing_names_law_harnesses() {
        for (name, _) in KNOWN_FAILING {
            assert!(name.starts_with("law"), "{name}");
            assert!(!REQUIRED.contains(name), "{name} is required");
        }
    }
}
