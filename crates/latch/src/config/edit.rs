//! Edits to `config.toml` in place. The file is a person's, so everything a command does not
//! change stays as they wrote it: comments, order, layout, and keys this version doesn't know.

use std::path::{Path, PathBuf};

use toml::{Table as Values, Value};
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, TableLike};

use super::{ConfigError, UserConfig};

/// `text` with what differs in `config` changed, and nothing else. `None` if it can't be edited
/// into exactly `config`.
pub(super) fn edited(text: &str, config: &UserConfig) -> Result<Option<String>, ConfigError> {
    let (Ok(before), Ok(mut doc)) = (toml::from_str::<UserConfig>(text), text.parse()) else {
        return Ok(None);
    };
    let doc: &mut DocumentMut = &mut doc;
    let after = Values::try_from(config)?;
    if apply(doc.as_table_mut(), &Values::try_from(&before)?, &after).is_none() {
        return Ok(None);
    }
    let edited = doc.to_string();
    let Ok(read_back) = toml::from_str::<UserConfig>(&edited) else {
        return Ok(None);
    };
    Ok((Values::try_from(&read_back)? == after).then_some(edited))
}

/// The file `path` leads to: a link, as in a dotfiles repository, stays one.
pub(super) fn linked_file(path: &Path) -> std::io::Result<PathBuf> {
    if !path.is_symlink() {
        return Ok(path.to_path_buf());
    }
    std::fs::canonicalize(path)
}

/// Changes `table` by what differs between `before` and `after`. `None` if its layout doesn't
/// allow it.
fn apply(table: &mut dyn TableLike, before: &Values, after: &Values) -> Option<()> {
    for key in before.keys().filter(|key| !after.contains_key(*key)) {
        table.remove(key);
    }
    for (key, value) in after {
        let old = before.get(key);
        if old == Some(value) {
            continue;
        }
        match (table.get_mut(key), old, value) {
            (Some(item), Some(Value::Table(old)), Value::Table(new)) => {
                apply(item.as_table_like_mut()?, old, new)?;
            }
            (Some(Item::Value(old)), _, value) => {
                // A comment at the end of its line stays too.
                let decor = old.decor().clone();
                *old = plain(value)?;
                *old.decor_mut() = decor;
            }
            _ => {
                table.insert(key, item(value)?);
            }
        }
    }
    Some(())
}

fn plain(value: &Value) -> Option<toml_edit::Value> {
    value.to_string().parse().ok()
}

/// `value` as a person would write it: tables under headers of their own.
fn item(value: &Value) -> Option<Item> {
    match value {
        Value::Table(values) => section(values).map(Item::Table),
        Value::Array(list) if !list.is_empty() && list.iter().all(Value::is_table) => {
            let sections = list.iter().map(|value| section(value.as_table()?));
            let sections = sections.collect::<Option<ArrayOfTables>>()?;
            Some(Item::ArrayOfTables(sections))
        }
        value => plain(value).map(Item::Value),
    }
}

fn section(values: &Values) -> Option<Table> {
    let mut table = Table::new();
    for (key, value) in values {
        table.insert(key, item(value)?);
    }
    table.set_implicit(!values.is_empty() && values.values().all(Value::is_table));
    Some(table)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const WRITTEN: &str = r#"# My routes. Keep in step with the laptop.
min_version = "0.1.0"

[routes.zeta]   # first on purpose
url = "https://zeta.example/v1"  # not v2
kind = "api-key"
from_a_newer_latch = true

# Work only.
[routes.alpha]
kind = "stdio"
command = "alpha"
args = [
    "serve", # needed
    "--quiet",
]

[defaults]
routes = ["alpha"] # one is enough

# [routes.old]
"#;

    fn saved(text: &str, change: impl FnOnce(&mut UserConfig)) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, text).unwrap();
        let mut config = UserConfig::load(&path).unwrap();
        change(&mut config);
        config.save(&path).unwrap();
        let want = Values::try_from(&config).unwrap();
        let read = UserConfig::load(&path).unwrap();
        assert_eq!(Values::try_from(&read).unwrap(), want);
        let text = std::fs::read_to_string(&path).unwrap();
        (dir, text)
    }

    #[test]
    fn a_save_changes_only_what_changed() {
        let (_dir, text) = saved(WRITTEN, |_| {});
        assert_eq!(text, WRITTEN, "nothing changed");

        let (_dir, text) = saved(WRITTEN, |config| {
            let mut beta = config.routes["zeta"].clone();
            beta.url = Some("https://beta.example".to_owned());
            config.routes.insert("beta".to_owned(), beta);
            let zeta = config.routes.get_mut("zeta").unwrap();
            zeta.url = Some("https://zeta.example/v3".to_owned());
            config.defaults.routes.push("beta".to_owned());
        });
        let at = text.find("[routes.beta]").unwrap();
        let end = at + text[at..].find("\n\n").unwrap();
        assert!(
            text[at..end].contains("url = \"https://beta.example\""),
            "{text}"
        );
        let rest = text.replacen(&text[at..end + 2], "", 1);
        let want = WRITTEN
            .replace("/v1\"  # not v2", "/v3\"  # not v2")
            .replace("[\"alpha\"]", "[\"alpha\", \"beta\"]");
        assert_eq!(rest, want);
    }

    #[test]
    fn a_removed_route_takes_only_itself() {
        let (_dir, text) = saved(WRITTEN, |config| {
            config.routes.remove("alpha");
        });
        let at = WRITTEN.find("\n# Work only.").unwrap();
        let end = WRITTEN.find("\n[defaults]").unwrap();
        assert_eq!(text, [&WRITTEN[..at], &WRITTEN[end..]].concat());
    }

    /// Other ways to write the same config still save as what was asked for.
    #[test]
    fn other_layouts_are_edited_too() {
        for text in [
            "routes = { zeta = { kind = \"http\", url = \"https://zeta.example\" } }\n",
            "routes.zeta.kind = \"http\"\nroutes.zeta.url = \"https://zeta.example\"\n",
            "[routes]\nzeta = { kind = \"http\", url = \"https://zeta.example\" } # mine\n",
            "",
        ] {
            let route = "[routes.beta]\nkind = \"http\"\nurl = \"https://beta.example\"\n\
                         [[routes.beta.argument_rules]]\nname = \"q\"\nargument = \"q\"\nallow = [\"a\"]\n";
            let beta: UserConfig = toml::from_str(route).unwrap();
            let (_dir, saved) = saved(text, |config| config.routes.extend(beta.routes));
            assert_eq!(text.contains("# mine"), saved.contains("# mine"), "{saved}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_config_stays_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let (file, link) = (dir.path().join("dotfile"), dir.path().join("config.toml"));
        std::fs::write(&file, WRITTEN).unwrap();
        std::os::unix::fs::symlink("dotfile", &link).unwrap();
        let mut config = UserConfig::load(&link).unwrap();
        config.defaults.routes.clear();
        config.save(&link).unwrap();
        assert!(link.is_symlink());
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(text, WRITTEN.replace("[\"alpha\"]", "[]"));

        // One that leads nowhere is an error, and is not replaced.
        std::fs::remove_file(&file).unwrap();
        assert!(config.save(&link).is_err());
        assert!(link.is_symlink());
    }

    /// The folder a link leads to may be open to others, who could plant a link there under the
    /// name a save writes first.
    #[cfg(unix)]
    #[test]
    fn a_link_planted_beside_the_config_is_not_followed() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        std::fs::write(at("dotfile"), WRITTEN).unwrap();
        std::fs::write(at("victim"), "mine").unwrap();
        symlink("dotfile", at("config.toml")).unwrap();
        for planted in ["dotfile.toml.tmp", "config.toml.tmp", "dotfile.tmp"] {
            symlink("victim", at(planted)).unwrap();
        }
        let mut config = UserConfig::load(&at("config.toml")).unwrap();
        config.defaults.routes.clear();
        config.save(&at("config.toml")).unwrap();
        assert_eq!(std::fs::read_to_string(at("victim")).unwrap(), "mine");
        let saved = std::fs::symlink_metadata(at("dotfile")).unwrap();
        assert!(saved.is_file());
        assert_eq!(saved.permissions().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(at("dotfile")).unwrap();
        assert_eq!(text, WRITTEN.replace("[\"alpha\"]", "[]"));
        // Only what was there before: no temporary file is left.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 6);
    }
}
