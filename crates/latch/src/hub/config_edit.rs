//! Edits to `hub.toml` in place. The file is an operator's, so everything a push does not change
//! stays as they wrote it: comments, order and layout.

use std::os::unix::fs::PermissionsExt;

use latch_kernel::brand::APP_NAME;
use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, TableLike, Value};

use crate::hub::config::{HubConfig, HubConfigError, HubRouteConfig};
use crate::hub::state::HubState;
use crate::oidc::store::write_atomic;

/// Adds or updates `changed` in `hub.toml` and then in memory, and returns the text it replaced.
/// The caller holds `config_change`. Errors go to the sender, so none of them quotes the file.
pub(super) fn save_routes(state: &HubState, changed: &[HubRouteConfig]) -> Result<String, String> {
    let path = &state.config_path;
    let earlier = std::fs::read_to_string(path)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let loaded = *state
        .config_digest
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *blake3::hash(earlier.as_bytes()).as_bytes() != loaded {
        return Err(format!(
            "{} has an edit that is not loaded. Run `{APP_NAME} hub reload` on the hub to see why, then push again",
            path.display()
        ));
    }
    let current = state.current_config();
    let text = with_routes(&earlier, &current.routes, changed)?;
    check_only_changed(&current, changed, &text)?;
    replace(state, &text)?;
    Ok(earlier)
}

/// Replaces `hub.toml`, on disk for good and then in memory. The caller holds `config_change`.
pub(super) fn replace(state: &HubState, text: &str) -> Result<(), String> {
    let cfg = parse(text)?;
    let path = &state.config_path;
    let mode = std::fs::metadata(path).map_or(0o644, |m| m.permissions().mode() & 0o777);
    write_atomic(path, text.as_bytes(), mode).map_err(|e| {
        format!(
            "failed replacing {}: {e}. If it is mounted into a container as a single file, mount its directory instead",
            path.display()
        )
    })?;
    *state
        .config
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = cfg;
    *state
        .config_digest
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        *blake3::hash(text.as_bytes()).as_bytes();
    Ok(())
}

fn parse(text: &str) -> Result<HubConfig, String> {
    HubConfig::parse_str(text).map_err(|e| match e {
        HubConfigError::Toml(_) => "hub.toml would no longer parse".to_owned(),
        e => e.to_string(),
    })
}

/// Refuses `text` unless it loads as `before` with `changed` in it, and nothing else different.
fn check_only_changed(
    before: &HubConfig,
    changed: &[HubRouteConfig],
    text: &str,
) -> Result<(), String> {
    let mut want = before.clone();
    for route in changed {
        match want.routes.iter_mut().find(|r| r.key == route.key) {
            Some(old) => *old = route.clone(),
            None => want.routes.push(route.clone()),
        }
    }
    let json = |cfg: &HubConfig| serde_json::to_value(cfg).map_err(|e| e.to_string());
    if json(&parse(text)?)? == json(&want)? {
        return Ok(());
    }
    Err("the edit would change more of hub.toml than the pushed routes, so it was not made. Edit the routes in hub.toml by hand".to_owned())
}

/// `text` with `changed` in it. `current` is what `text` holds now.
fn with_routes(
    text: &str,
    current: &[HubRouteConfig],
    changed: &[HubRouteConfig],
) -> Result<String, String> {
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|_| "hub.toml can't be edited".to_owned())?;
    let mut tail = doc.trailing().as_str().unwrap_or_default().to_owned();
    let mut tail_moved = false;
    let routes = doc
        .entry("routes")
        .or_insert_with(|| Item::ArrayOfTables(ArrayOfTables::new()));
    for route in changed {
        let prev = current.iter().find(|r| r.key == route.key);
        let fields = changed_fields(prev, route)?;
        match routes {
            Item::ArrayOfTables(tables) => {
                if prev.is_none() {
                    let mut table = Table::new();
                    set(Some(&mut table), route, fields)?;
                    // After every other table, so that it takes none of another route's, and
                    // after the comments at the end of the file.
                    table.set_position(usize::MAX);
                    if !tail.is_empty() && !tail.ends_with('\n') {
                        tail.push('\n');
                    }
                    if !tail_moved && !tail.is_empty() {
                        table.decor_mut().set_prefix(format!("{tail}\n"));
                        tail_moved = true;
                    }
                    tables.push(table);
                } else {
                    let table = tables.iter_mut().find(|t| is_route(&**t, &route.key));
                    set(table.map(|t| t as &mut dyn TableLike), route, fields)?;
                }
            }
            // `routes = [{ key = "a", … }]`
            Item::Value(Value::Array(list)) => {
                if prev.is_none() {
                    let mut table = InlineTable::new();
                    set(Some(&mut table), route, fields)?;
                    list.push(table);
                } else {
                    let table = list
                        .iter_mut()
                        .filter_map(Value::as_inline_table_mut)
                        .find(|t| is_route(&**t, &route.key));
                    set(table.map(|t| t as &mut dyn TableLike), route, fields)?;
                }
            }
            _ => return Err("routes in hub.toml is not a list".to_owned()),
        }
    }
    if tail_moved {
        doc.set_trailing("");
    }
    let mut out = doc.to_string();
    // toml_edit writes neither of these.
    if text.contains('\n') && text.matches('\n').count() == text.matches("\r\n").count() {
        out = out.replace('\n', "\r\n");
    }
    if text.starts_with('\u{feff}') {
        out.insert(0, '\u{feff}');
    }
    Ok(out)
}

fn is_route(table: &dyn TableLike, key: &str) -> bool {
    table.get("key").and_then(Item::as_str) == Some(key)
}

/// What a push can set on a route, without what is at its default.
fn fields(route: &HubRouteConfig) -> Result<[(&'static str, Option<Value>); 9], String> {
    let budget = route
        .budget_micros
        .map(i64::try_from)
        .transpose()
        .map_err(|_| format!("the budget of '{}' is too large for hub.toml", route.key))?;
    let blocked = &route.blocked_tools;
    let on = |flag: bool| flag.then(|| Value::from(true));
    Ok([
        ("key", Some(route.key.as_str().into())),
        ("kind", Some(route.kind.as_str().into())),
        ("url", Some(route.url.as_str().into())),
        ("auth_header", route.auth_header.as_deref().map(Value::from)),
        ("auth_prefix", route.auth_prefix.as_deref().map(Value::from)),
        ("budget_micros", budget.map(Value::from)),
        (
            "blocked_tools",
            (!blocked.is_empty()).then(|| blocked.iter().collect::<Array>().into()),
        ),
        ("allow_unpriced", on(route.allow_unpriced)),
        ("allow_loopback", on(route.allow_loopback)),
    ])
}

/// A push adds to a route or replaces what it has, and never takes a field away.
fn changed_fields(
    prev: Option<&HubRouteConfig>,
    route: &HubRouteConfig,
) -> Result<Vec<(&'static str, Value)>, String> {
    let before = prev.map(fields).transpose()?;
    let mut out = Vec::new();
    for (i, (name, value)) in fields(route)?.into_iter().enumerate() {
        let Some(value) = value else { continue };
        let had = before.as_ref().and_then(|b| b[i].1.as_ref());
        if had.map(ToString::to_string) != Some(value.to_string()) {
            out.push((name, value));
        }
    }
    Ok(out)
}

fn set(
    table: Option<&mut dyn TableLike>,
    route: &HubRouteConfig,
    fields: Vec<(&'static str, Value)>,
) -> Result<(), String> {
    let table = table.ok_or_else(|| format!("route '{}' is not in hub.toml", route.key))?;
    for (name, mut value) in fields {
        if let Some(Item::Value(old)) = table.get_mut(name) {
            // The space before it, and a comment after it.
            *value.decor_mut() = old.decor().clone();
            *old = value;
        } else {
            table.insert(name, Item::Value(value));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::hub::custody_sync::merge_hub_route_cfg;

    fn route(key: &str, rest: &str) -> HubRouteConfig {
        toml::from_str(&format!("key = '{key}'\n{rest}")).unwrap()
    }

    fn json(part: &impl serde::Serialize) -> serde_json::Value {
        serde_json::to_value(part).unwrap()
    }

    /// The text after a push of `pushed`, merged as the Hub does it. It must load with each pushed
    /// route as merged and the rest as it was.
    fn edit(text: &str, pushed: &[HubRouteConfig]) -> String {
        let before = HubConfig::parse_str(text).unwrap();
        let current = &before.routes;
        let merged = |p: &HubRouteConfig| match current.iter().find(|c| c.key == p.key) {
            Some(prev) => merge_hub_route_cfg(prev, p),
            None => p.clone(),
        };
        let changed = &pushed.iter().map(merged).collect::<Vec<_>>()[..];
        let out = with_routes(text, current, changed).unwrap();
        let loaded = HubConfig::parse_str(&out).unwrap();
        let after = &loaded.routes;
        let new = |r: &&HubRouteConfig| !current.iter().any(|c| c.key == r.key);
        assert_eq!(
            after.len(),
            current.len() + changed.iter().filter(new).count()
        );
        for want in changed {
            let got = after.iter().find(|r| r.key == want.key).unwrap();
            assert_eq!(json(got), json(want), "{out}");
        }
        for (old, got) in current.iter().zip(after) {
            assert_eq!(old.key, got.key);
            if !changed.iter().any(|c| c.key == old.key) {
                assert_eq!(json(old), json(got), "{out}");
            }
        }
        assert_eq!(json(&before.members), json(&loaded.members), "{out}");
        assert_eq!(json(&before.bots), json(&loaded.bots), "{out}");
        check_only_changed(&before, changed, &out).unwrap();
        out
    }

    #[test]
    fn a_changed_field_keeps_the_comment_after_it() {
        let text = "# ours\n[[routes]]\nurl = 'https://a.example' # the EU one\nkey = \"a\"\n# off for now\n# budget_micros = 5\n\n[[routes]]\nkey = \"b\"\nurl = \"https://b.example\"\n# end\n";
        let out = edit(text, &[route("a", "url = 'https://new.example'")]);
        assert_eq!(
            out,
            text.replace("'https://a.example'", "\"https://new.example\"")
        );
    }

    #[test]
    fn a_new_field_joins_its_route_and_a_new_route_goes_last() {
        let text = "[[routes]]\nkey = \"a\"\nurl = \"https://a.example\"\n[[routes.argument_rules]]\nname = \"env\"\nargument = \"env\"\nallow = [\"test\"]\n\n# The bots.\n[[bots]]\nsubject = \"ci\"\nowner = \"alice\"\n";
        let a = "url = 'https://a.example'\nbudget_micros = 7\nblocked_tools = ['x', 'y']\nallow_unpriced = true";
        let out = edit(
            text,
            &[
                route("a", a),
                route("b", "url = 'https://b.example'\nkind = 'mcp'"),
            ],
        );
        let want = text.replace(
            "url = \"https://a.example\"\n",
            "url = \"https://a.example\"\nbudget_micros = 7\nblocked_tools = [\"x\", \"y\"]\nallow_unpriced = true\n",
        ) + "\n[[routes]]\nkey = \"b\"\nkind = \"mcp\"\nurl = \"https://b.example\"\n";
        assert_eq!(out, want);
    }

    /// The last route's tables are not grouped by name: a rule comes after its GitHub App.
    const SPLIT: &str = r#"[[routes]]
key = "ci"
url = "https://ci.example.com"
[[routes.argument_rules]]
name = "deploy-env"
argument = "env"
allow = ["test"]
[routes.github_app]
app_id = "1"
installation_id = "2"
[[routes.argument_rules]]
name = "region"
argument = "region"
allow = ["eu"]
"#;

    #[test]
    fn a_new_route_goes_after_all_the_tables_of_the_last_one() {
        let new = [
            route("linear", "url = 'https://linear.example'"),
            route("notion", "url = 'https://notion.example'"),
        ];
        let out = edit(SPLIT, &new);
        assert!(out.starts_with(SPLIT), "{out}");
        let routes = HubConfig::parse_str(&out).unwrap().routes;
        let rules: Vec<_> = routes.iter().map(|r| r.argument_rules.len()).collect();
        assert_eq!(rules, [2, 0, 0], "{out}");
    }

    /// A push carries no rules, methods, variable names or GitHub App. The merge keeps the Hub's,
    /// and an edit that would leave the file with more than was asked for is refused.
    #[test]
    fn a_pushed_route_keeps_what_a_push_does_not_carry() {
        let text = SPLIT.replacen(
            "[[routes.argument_rules]]",
            "secret_env = \"CI\"\nallow_methods = [\"GET\"]\ngate_methods = [\"POST\"]\n[[routes.argument_rules]]",
            1,
        );
        let pushed = route("ci", "url = 'https://new.example'");
        let out = edit(&text, std::slice::from_ref(&pushed));
        assert_eq!(
            out,
            text.replace("https://ci.example.com", "https://new.example")
        );
        let before = HubConfig::parse_str(&text).unwrap();
        assert!(check_only_changed(&before, &[pushed], &out).is_err());
    }

    #[test]
    fn an_edit_that_changes_anything_else_is_refused() {
        let text = format!("[[members]]\nsubject = \"alice\"\n{SPLIT}");
        let before = HubConfig::parse_str(&text).unwrap();
        let new = [route("linear", "url = 'https://linear.example'")];
        let added = "[[routes]]\nkey = \"linear\"\nurl = \"https://linear.example\"\n";
        let good = format!("{text}{added}");
        check_only_changed(&before, &new, &good).unwrap();
        let at = text.rfind("[[routes.argument_rules]]").unwrap();
        let split = format!("{}{added}{}", &text[..at], &text[at..]);
        for bad in [split, good.replace("alice", "bob"), text] {
            let err = check_only_changed(&before, &new, &bad).unwrap_err();
            assert!(err.contains("change more"), "{err}");
        }
    }

    #[test]
    fn comments_at_the_end_stay_with_the_route_above_them() {
        let a = "[[routes]]\nkey = \"a\"\nurl = \"https://a.example\"\n";
        let new = [route("b", "url = 'https://b.example'")];
        for end in ["# off for now\n# budget_micros = 5\n", "# no newline"] {
            let text = format!("{a}{end}");
            let out = edit(&text, &new);
            assert!(out.starts_with(&text), "{out}");
            assert!(out.ends_with("url = \"https://b.example\"\n"), "{out}");
        }
    }

    #[test]
    fn windows_line_endings_stay() {
        let text = "\u{feff}# ours\r\n[[routes]]\r\nkey = \"a\"\r\nurl = \"https://a.example\"\r\n";
        let out = edit(text, &[route("b", "url = 'https://b.example'")]);
        assert!(out.starts_with(text), "{out:?}");
        assert_eq!(out.matches('\n').count(), out.matches("\r\n").count());
    }

    /// As when `hub.toml` is mounted into a container as a single file.
    #[test]
    fn a_file_that_cannot_be_replaced_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("hub.toml");
        std::fs::write(&config, "").unwrap();
        let key = dir.path().join("master.key");
        let state = HubState::init(dir.path().join("state"), config.clone(), Some(&key)).unwrap();
        // Nothing can be renamed over a directory, whoever runs this.
        std::fs::remove_file(&config).unwrap();
        std::fs::create_dir(&config).unwrap();
        let err = replace(&state, SPLIT).unwrap_err();
        assert!(err.contains("mount its directory instead"), "{err}");
        assert!(state.current_config().routes.is_empty());
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            assert!(!name.contains(".tmp"), "{name}");
        }
    }

    #[test]
    fn a_file_with_no_routes_gets_its_first() {
        for text in ["", "[hub]\nbind = \"127.0.0.1:0\" # local\n"] {
            let out = edit(text, &[route("a", "url = 'https://a.example'")]);
            assert!(out.starts_with(text), "{out}");
            assert!(out.contains("[[routes]]\nkey = \"a\"\n"), "{out}");
        }
    }

    #[test]
    fn routes_written_inline_stay_inline() {
        let new = [route("b", "url = 'https://b.example'")];
        let out = edit("routes = [] # none yet\n[hub]\n", &new);
        assert!(out.contains("# none yet\n[hub]\n"), "{out}");
        let text = "routes = [\n  # first\n  { key = \"a\", url = \"https://a.example\" },\n]\n";
        let both = [route("a", "url = 'https://new.example'"), new[0].clone()];
        let out = edit(text, &both);
        assert!(
            out.contains("  # first\n  { key = \"a\", url = \"https://new.example\" }"),
            "{out}"
        );
        assert!(!out.contains("[[routes]]"), "{out}");
    }

    #[test]
    fn a_budget_toml_cannot_hold_is_refused() {
        let mut big = route("a", "url = 'https://a.example'");
        big.budget_micros = Some(u64::MAX);
        let err = with_routes("", &[], &[big]).unwrap_err();
        assert!(err.contains("too large"), "{err}");
    }
}
