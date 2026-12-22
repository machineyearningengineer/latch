//! Reading Kani's results: its terse output, harness by harness, and the
//! per-check results it exports with `--export-json`. Kani 0.68 reports
//! success in several cases that prove nothing; each check here refuses one.

/// Which file holds a harness's own checks.
#[derive(Clone, Copy)]
pub(super) enum Owner<'a> {
    /// A law harness `lawN_x::name` in `spec/kani`: its module's file under
    /// this directory. Kani reports a harness written through a macro
    /// (`ideal_crypto!`) as defined where the macro is, so the module, not
    /// the reported source, says which checks are the law's.
    LawModule(&'a str),
    /// The file Kani reports the harness in.
    Source,
}

/// Checks Kani's `--export-json` results. Kani reports success while every
/// assertion is unreachable, as long as no check fails, and its summary does
/// not say which checks are the law's own. So each harness listed in `names`
/// must have a result, and among the checks located in the harness's own
/// file ([`Owner`]):
///   - every `assert!` and `assert_eq!` (an `assertion` whose description
///     begins `assertion failed`) succeeded, and there is at least one;
///   - every cover was satisfied, with at least one under `Covers::Required`;
///   - every other check, such as the division and overflow checks Kani also
///     files as assertions, succeeded or was on a branch never taken
///     (unreachable), and none failed or was undetermined.
pub(super) fn check_results(
    json: &str,
    names: &[&str],
    covers: Covers,
    owner: Owner<'_>,
) -> Result<(), String> {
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
        let file = match owner {
            Owner::LawModule(dir) => {
                let (module, _) = name
                    .split_once("::")
                    .ok_or_else(|| format!("kani results: {name} is not in a law module"))?;
                format!("{dir}/{module}.rs")
            }
            Owner::Source => metadata
                .iter()
                .find(|m| str_at(m, &["pretty_name"]).as_deref() == Some(name.as_str()))
                .and_then(|m| str_at(m, &["source", "file"]))
                .ok_or_else(|| format!("kani results: no source file for {name}"))?,
        };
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
            let what = str_at(check, &["description"]).unwrap_or_default();
            let ok = if category == "cover" {
                cover_count += 1;
                status == "Satisfied"
            } else if category == "assertion" && what.starts_with("assertion failed") {
                assertions += 1;
                status == "Success"
            } else {
                status == "Success" || status == "Unreachable"
            };
            if !ok {
                let line = str_at(check, &["location", "line"]).unwrap_or_default();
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
pub(super) enum Covers {
    Required,
    Optional,
}

/// Checks Kani's output: `expected` harnesses checked, and in each harness's
/// block one `VERIFICATION:- SUCCESSFUL`, a `** 0 of N failed` summary with
/// N > 0 (a harness whose body never runs checks nothing and still passes),
/// and every cover property satisfied, with at least one when `covers` is
/// `Required`.
pub(super) fn check_output(output: &str, expected: usize, covers: Covers) -> Result<(), String> {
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

#[cfg(test)]
mod tests {
    use super::*;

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

    // Harness `law9::h`, written through a macro defined in `ideal.rs`, so
    // Kani reports `ideal.rs` as its source; its own checks are in `law9.rs`.
    const LAW: &str = "spec/kani/src/law9.rs";
    const LAW_DIR: Owner<'static> = Owner::LawModule("spec/kani/src");

    fn results(checks: &[String]) -> String {
        format!(
            r#"{{"harness_metadata":[{{"pretty_name":"law9::h","source":{{"file":"spec/kani/src/ideal.rs"}}}}],
            "verification_results":{{"results":[{{"harness_id":"law9::h","status":"Success","checks":[{}]}}]}}}}"#,
            checks.join(",")
        )
    }

    fn check(status: &str, category: &str, what: &str, file: &str) -> String {
        format!(
            r#"{{"status":"{status}","category":"{category}","description":"{what}","location":{{"file":"{file}","line":"1"}}}}"#
        )
    }

    fn law_assert(status: &str) -> String {
        check(status, "assertion", "assertion failed: a == b", LAW)
    }

    fn cover(status: &str) -> String {
        check(status, "cover", "reached", LAW)
    }

    const REMAINDER: &str = "attempt to calculate the remainder with a divisor of zero";
    const OVERFLOW: &str = "attempt to add with overflow";

    fn verdict(checks: &[String], covers: Covers, owner: Owner<'_>) -> Result<(), String> {
        check_results(&results(checks), &["law9::h"], covers, owner)
    }

    #[test]
    fn results_need_the_laws_own_assertions_reached() {
        let ideal = "spec/kani/src/ideal.rs";
        let good = [
            law_assert("Success"),
            cover("Satisfied"),
            // Generated checks elsewhere, or on a branch never taken.
            check(
                "Unreachable",
                "assertion",
                "assertion failed: n < 32",
                ideal,
            ),
            check("Unreachable", "assertion", REMAINDER, LAW),
            check("Unreachable", "arithmetic_overflow", OVERFLOW, LAW),
        ];
        assert!(verdict(&good, Covers::Required, LAW_DIR).is_ok());
        let two = ["law9::h", "law9::g"];
        assert!(check_results(&results(&good), &two, Covers::Required, LAW_DIR).is_err());
        // The macro's file holds none of the law's checks.
        assert!(verdict(&good, Covers::Required, Owner::Source).is_err());
        // A satisfied cover, then contradictory assumptions: the law's own
        // assertion is unreachable, and Kani still reports success.
        let hidden = [cover("Satisfied"), law_assert("Unreachable")];
        for covers in [Covers::Required, Covers::Optional] {
            assert!(verdict(&hidden, covers, LAW_DIR).is_err());
        }
        // A reached generated check does not stand in for the law.
        let generated_only = [
            cover("Satisfied"),
            check("Success", "assertion", REMAINDER, LAW),
        ];
        assert!(verdict(&generated_only, Covers::Required, LAW_DIR).is_err());
        let undetermined = [law_assert("Undetermined"), cover("Satisfied")];
        assert!(verdict(&undetermined, Covers::Optional, LAW_DIR).is_err());
        let generated_undetermined = [
            law_assert("Success"),
            cover("Satisfied"),
            check("Undetermined", "arithmetic_overflow", OVERFLOW, LAW),
        ];
        assert!(verdict(&generated_undetermined, Covers::Required, LAW_DIR).is_err());
        let unsatisfied = [law_assert("Success"), cover("Unreachable")];
        assert!(verdict(&unsatisfied, Covers::Optional, LAW_DIR).is_err());
        let no_cover = [law_assert("Success")];
        assert!(verdict(&no_cover, Covers::Required, LAW_DIR).is_err());
        assert!(verdict(&no_cover, Covers::Optional, LAW_DIR).is_ok());
    }
}
