//! Unwind bounds for single loops, for the harnesses that need them.
//!
//! `#[kani::unwind]` bounds every loop alike, and CBMC unrolls a loop whose
//! length it cannot see up to that bound, at every call. The path parser
//! nests such loops, so its harnesses fit a runner only with a bound per
//! loop. A bound that is too small fails the proof with an unwinding
//! assertion; it never passes one.
//!
//! CBMC names a loop by its mangled function, which differs per platform, so
//! the names are read from the compiled harness (`goto-instrument
//! --show-loops`) by function name and loop number. A loop that is not found
//! is an error.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use super::KANI_VERSION;
use crate::run_cmd;

/// One loop of a function, by number, and its bound.
struct LoopBound {
    function: &'static str,
    number: u32,
    bound: u32,
}

/// The bounds for the harnesses whose name starts with `harness`.
struct Entry {
    harness: &'static str,
    memcmp: u32,
    loops: &'static [LoopBound],
}

/// `CanonicalPath::parse`'s segment loop, and the search for each `/` in it:
/// `segments` counts the segments visited and `longest` the bytes of the
/// longest search, each plus one.
macro_rules! path_loops {
    ($longest:literal, $segments:literal) => {
        &[
            LoopBound {
                function: "core::slice::memchr::memchr",
                number: 0,
                bound: $longest,
            },
            LoopBound {
                function: "<std::str::pattern::CharSearcher<'_> as std::str::pattern::Searcher<'_>>::next_match",
                number: 0,
                bound: 2,
            },
            LoopBound {
                function: "latch_kernel::CanonicalPath::parse",
                number: 0,
                bound: $segments,
            },
        ]
    };
}

macro_rules! entry {
    ($harness:literal, $memcmp:literal, $loops:expr) => {
        Entry {
            harness: $harness,
            memcmp: $memcmp,
            loops: $loops,
        }
    };
}

/// The first entry that matches a harness applies.
const LOOP_BOUNDS: &[Entry] = &[
    entry!("law3_path::law3_accepted_", 4, path_loops!(6, 4)),
    entry!("law3_path::law3_canonical_", 4, path_loops!(6, 4)),
    entry!("law3_path::law3_leading_", 4, path_loops!(6, 4)),
    entry!("law3_path::law3_child_", 4, path_loops!(8, 5)),
    entry!("law3_path::law3_sibling_", 4, path_loops!(8, 5)),
    // Refused at the `.` or `..` segment.
    entry!("law4_traversal::law4_dot", 3, path_loops!(5, 3)),
    entry!("law4_traversal::law4_inner_dot", 3, path_loops!(5, 4)),
    // Refused before the segment loop, which is never entered.
    entry!("law4_traversal::", 3, path_loops!(1, 1)),
];

/// The memcmp bound and the `--unwindset` value for `harness`, or `None` if
/// it needs no bounds of its own. Compiles the harness crate to find them.
pub fn unwindset(root: &Path, harness: &str) -> Result<Option<String>, String> {
    let Some(entry) = LOOP_BOUNDS.iter().find(|e| harness.starts_with(e.harness)) else {
        return Ok(None);
    };
    run_cmd(
        root,
        "cargo",
        &[
            "kani",
            "-p",
            "latch-kani",
            "-Z",
            "stubbing",
            "--only-codegen",
        ],
    )?;
    let goto = linked_goto(root, harness)?;
    let tool = kani_home()?.join("bin/goto-instrument");
    let output = Command::new(&tool)
        .arg("--show-loops")
        .arg(&goto)
        .output()
        .map_err(|e| format!("cannot run {}: {e}", tool.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} --show-loops {} exited with {}",
            tool.display(),
            goto.display(),
            output.status
        ));
    }
    unwindset_for(entry, &String::from_utf8_lossy(&output.stdout)).map(Some)
}

fn unwindset_for(entry: &Entry, listing: &str) -> Result<String, String> {
    let loops = parse_loops(listing);
    let mut out = format!("memcmp.0:{}", entry.memcmp);
    for want in entry.loops {
        let suffix = format!(".{}", want.number);
        let ids: Vec<&str> = loops
            .iter()
            .filter(|(id, function)| *function == want.function && id.ends_with(&suffix))
            .map(|(id, _)| *id)
            .collect();
        let [id] = ids.as_slice() else {
            return Err(format!(
                "{} loops match `{}` number {}, expected one",
                ids.len(),
                want.function,
                want.number
            ));
        };
        out.push_str(&format!(",{id}:{}", want.bound));
    }
    Ok(out)
}

/// `(loop id, function)` for each loop in `--show-loops` output: a line
/// `Loop ID:`, then its source location, which ends in `function NAME`.
fn parse_loops(listing: &str) -> Vec<(&str, &str)> {
    let mut loops = Vec::new();
    let mut id = None;
    for line in listing.lines() {
        if let Some(rest) = line.strip_prefix("Loop ") {
            id = rest.trim_end().strip_suffix(':');
        } else if let Some((_, function)) = line.split_once(" function ")
            && let Some(id) = id.take()
        {
            loops.push((id, function.trim_end()));
        }
    }
    loops
}

fn kani_home() -> Result<PathBuf, String> {
    let base = match std::env::var_os("KANI_HOME") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?).join(".kani"),
    };
    Ok(base.join(format!("kani-{KANI_VERSION}")))
}

/// The linked program of `harness`, from the newest build that has it: a
/// build for one harness, which `cargo kani --harness` makes, lists no other.
fn linked_goto(root: &Path, harness: &str) -> Result<PathBuf, String> {
    let mut found = Vec::new();
    metadata_files(&root.join("target/kani"), &mut found)?;
    found.sort();
    for (_, file) in found.iter().rev() {
        let text = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let goto = goto_file(&text, harness).map_err(|e| format!("{}: {e}", file.display()))?;
        if let Some(goto) = goto {
            return Ok(goto);
        }
    }
    Err(format!("no build under target/kani has `{harness}`"))
}

fn metadata_files(dir: &Path, found: &mut Vec<(SystemTime, PathBuf)>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = entry.path();
        let meta = entry
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if meta.is_dir() {
            metadata_files(&path, found)?;
        } else if name.starts_with("latch_kani-") && name.ends_with(".kani-metadata.json") {
            let modified = meta
                .modified()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            found.push((modified, path));
        }
    }
    Ok(())
}

/// Kani names the unlinked file `X.symtab.out`; the linked one is `X.out`.
/// `None` if this build does not have the harness.
fn goto_file(metadata: &str, harness: &str) -> Result<Option<PathBuf>, String> {
    let json: serde_json::Value =
        serde_json::from_str(metadata).map_err(|e| format!("not JSON: {e}"))?;
    let harnesses = json
        .get("proof_harnesses")
        .and_then(serde_json::Value::as_array)
        .ok_or("no `proof_harnesses` list")?;
    let Some(found) = harnesses
        .iter()
        .find(|h| h.get("pretty_name").and_then(|n| n.as_str()) == Some(harness))
    else {
        return Ok(None);
    };
    found
        .get("goto_file")
        .and_then(serde_json::Value::as_str)
        .and_then(|f| f.strip_suffix(".symtab.out"))
        .map(|f| Some(PathBuf::from(format!("{f}.out"))))
        .ok_or_else(|| format!("no `.symtab.out` goto file for `{harness}`"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "\
Loop _RNvXs_12CharSearcher10next_match.0:
  file /x/core/src/str/pattern.rs line 435 column 9 function <std::str::pattern::CharSearcher<'_> as std::str::pattern::Searcher<'_>>::next_match

Loop memcmp.0:
  file <builtin-library-memcmp> line 25 function memcmp

Loop _RNvMs_5parse.0:
  file crates/latch-kernel/src/canonical.rs line 159 column 13 function latch_kernel::CanonicalPath::parse

Loop _RNvMs_5parse.1:
  file crates/latch-kernel/src/canonical.rs line 123 column 9 function latch_kernel::CanonicalPath::parse

Loop _RNv6memchr.0:
  file spec/kani/src/stubs.rs line 14 column 5 function core::slice::memchr::memchr
";

    fn entry(harness: &str) -> &'static Entry {
        LOOP_BOUNDS
            .iter()
            .find(|e| harness.starts_with(e.harness))
            .unwrap()
    }

    #[test]
    fn bounds_name_the_loops_the_listing_gives() {
        assert_eq!(
            unwindset_for(entry("law4_traversal::law4_dotdot"), LISTING).unwrap(),
            "memcmp.0:3,_RNv6memchr.0:5,_RNvXs_12CharSearcher10next_match.0:2,_RNvMs_5parse.0:3"
        );
    }

    #[test]
    fn a_missing_or_doubled_loop_is_an_error() {
        let entry = entry("law4_traversal::law4_dotdot");
        let missing = LISTING.replace("latch_kernel::CanonicalPath::parse", "other");
        assert!(unwindset_for(entry, &missing).is_err());
        let doubled = format!("{LISTING}{LISTING}");
        assert!(unwindset_for(entry, &doubled).is_err());
    }

    #[test]
    fn the_linked_file_comes_from_the_metadata() {
        let metadata = r#"{"proof_harnesses": [
            {"pretty_name": "law1_x::a", "goto_file": "/t/a.symtab.out"},
            {"pretty_name": "law1_x::b", "goto_file": "/t/b.symtab.out"}]}"#;
        assert_eq!(
            goto_file(metadata, "law1_x::b").unwrap(),
            Some(PathBuf::from("/t/b.out"))
        );
        assert_eq!(goto_file(metadata, "law1_x::c").unwrap(), None);
        assert!(goto_file("{}", "law1_x::a").is_err());
    }

    #[test]
    fn every_entry_is_for_a_required_harness() {
        for e in LOOP_BOUNDS {
            assert!(
                super::super::REQUIRED
                    .iter()
                    .any(|h| h.starts_with(e.harness)),
                "{}",
                e.harness
            );
        }
    }
}
