//! The services `latch add <service>` knows: files and the MCP Registry, both in the registry's
//! `server.json` form. Only `add::service` can read them, as this is private to it: it copies what
//! a route needs, so a catalogue can be replaced or deleted at any time.
//!
//! A catalogue is untrusted. What it says is checked here, and shown to a person before it is used.

mod registry;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use latch_kernel::brand::APP_NAME;
use latch_kernel::{RouteKey, ToolName};
use serde::Deserialize;
use serde::de::IgnoredAny;
use url::{Host, Url};

use crate::action_card::escape_controls;
use crate::config::StatePaths;

/// The services that come with latch.
const BUNDLED: [(&str, &str); 3] = [
    (
        "context-dev",
        include_str!("../../../services/context-dev.json"),
    ),
    ("exa", include_str!("../../../services/exa.json")),
    ("parallel", include_str!("../../../services/parallel.json")),
];

/// The user's own, `<name>.json` each, in latch's folder.
const FOLDER: &str = "services";

/// The largest entry that is read.
const MAX_BYTES: usize = 256 * 1024;
/// The longest address, list of scopes or list of tools. A longer one could push the rest of what
/// is shown out of sight.
const MAX_SHOWN: usize = 500;
/// The longest title or description, as in the registry's schema.
const MAX_TEXT: usize = 100;

/// Where an entry came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Source {
    Bundled,
    File(PathBuf),
    Registry(Url),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum SignIn {
    Oauth,
    None,
}

/// A service as it is added. All of it has passed the checks in [`read`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Service {
    pub(crate) title: String,
    pub(crate) description: Option<String>,
    pub(crate) url: Url,
    /// None if the entry doesn't say, as in the registry: the server is asked.
    pub(crate) sign_in: Option<SignIn>,
    /// None if the entry doesn't say. An empty list asks for none.
    pub(crate) scopes: Option<Vec<String>>,
    /// Tools that wait for a person.
    pub(crate) gate_tools: Vec<String>,
    /// Its publisher advises against it.
    pub(crate) deprecated: bool,
    pub(crate) source: Source,
}

impl Service {
    /// Whether its address is on this machine, which [`read`] allows only for a source that is too.
    pub(crate) fn on_this_machine(&self) -> bool {
        names_loopback(&self.url)
    }
}

/// The parts of a `server.json` that latch reads.
/// <https://github.com/modelcontextprotocol/registry/tree/main/docs/reference/server-json>
#[derive(Deserialize)]
struct ServerJson {
    name: String,
    title: Option<String>,
    description: Option<String>,
    #[serde(default)]
    remotes: Vec<Remote>,
    #[serde(default)]
    packages: Vec<IgnoredAny>,
    #[serde(default, rename = "_meta")]
    meta: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct Remote {
    #[serde(rename = "type")]
    transport: String,
    url: String,
    #[serde(default)]
    headers: Vec<Header>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Header {
    name: String,
    #[serde(default)]
    is_required: bool,
}

/// What `server.json` has no field for, under the key its `_meta` keeps for others.
const EXTENSION: &str = "io.github.machineyearningengineer.latch/service";

/// Any other field is refused: an entry that asks for more, such as to loosen a rule, must not
/// look as if it had been granted.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct Extension {
    sign_in: Option<SignIn>,
    scopes: Option<Vec<String>>,
    gate_tools: Vec<String>,
}

/// Whether `name` is one in the registry, such as `ai.exa/exa`. No route or file name has a slash.
pub(crate) fn in_registry(name: &str) -> bool {
    name.contains('/')
}

/// Finds the service `name`: in the registry if it is named as there, and otherwise in the user's
/// own folder, then among those that come with latch. Only the first uses the network. An entry
/// that is there and can't be used is an error, not a reason to look further.
pub(crate) async fn find(paths: &StatePaths, name: &str) -> Result<Option<Service>, String> {
    if in_registry(name) {
        return registry::fetch(name).await.map(Some);
    }
    // Also keeps the name from leaving the folder.
    if RouteKey::parse(name).is_err() {
        return Ok(None);
    }
    let file = paths.root.join(FOLDER).join(format!("{name}.json"));
    if let Some(text) = read_file(&file)? {
        let service = read(&text, Source::File(file.clone()));
        return service
            .map(Some)
            .map_err(|why| format!("{}: {why}", file.display()));
    }
    let bundled = BUNDLED.iter().find(|(bundled, _)| *bundled == name);
    bundled
        .map(|(_, text)| read(text, Source::Bundled))
        .transpose()
}

/// Whether `url` is the address of a service that comes with latch.
pub(crate) fn is_bundled(url: &str) -> bool {
    BUNDLED.iter().any(|(_, text)| {
        read(text, Source::Bundled).is_ok_and(|service| service.url.as_str() == url)
    })
}

/// The names [`find`] takes, without those in the registry.
pub(crate) fn names(paths: &StatePaths) -> Vec<String> {
    let own = std::fs::read_dir(paths.root.join(FOLDER));
    let own = own.into_iter().flatten().flatten().filter_map(|entry| {
        let file = PathBuf::from(entry.file_name());
        let json = file.extension().is_some_and(|ext| ext == "json");
        let name = file.file_stem()?.to_str()?;
        (json && RouteKey::parse(name).is_ok()).then(|| name.to_owned())
    });
    let mut names: Vec<_> = BUNDLED.iter().map(|(name, _)| (*name).to_owned()).collect();
    names.extend(own);
    names.sort();
    names.dedup();
    names
}

fn read_file(file: &Path) -> Result<Option<String>, String> {
    use std::io::Read as _;
    let failed = |e: std::io::Error| format!("{}: {e}", file.display());
    let opened = match std::fs::File::open(file) {
        Ok(opened) => opened,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(failed(e)),
    };
    let mut text = String::new();
    let limit = u64::try_from(MAX_BYTES).unwrap_or(u64::MAX);
    let mut limited = opened.take(limit.saturating_add(1));
    limited.read_to_string(&mut text).map_err(failed)?;
    if text.len() > MAX_BYTES {
        return Err(format!("{}: too large", file.display()));
    }
    Ok(Some(text))
}

/// Reads and checks a `server.json`.
fn read(text: &str, source: Source) -> Result<Service, String> {
    let server = serde_json::from_str(text).map_err(|e| unreadable(&e))?;
    check(server, source)
}

/// An error of serde can quote the entry.
fn unreadable(e: &serde_json::Error) -> String {
    format!("not a server.json: {}", escape_controls(&e.to_string()))
}

fn check(mut server: ServerJson, source: Source) -> Result<Service, String> {
    let Some(remote) = server
        .remotes
        .iter()
        .find(|remote| remote.transport == "streamable-http")
    else {
        return Err(if !server.remotes.is_empty() {
            "it has no streamable HTTP address, the only kind latch connects to".to_owned()
        } else if server.packages.is_empty() {
            "it has no address".to_owned()
        } else {
            "it starts a program on this machine, which latch does not take from a list".to_owned()
        });
    };
    let on_this_machine = match &source {
        Source::Bundled => false,
        Source::File(_) => true,
        Source::Registry(registry) => names_loopback(registry),
    };
    let url = address(&remote.url, on_this_machine).map_err(|why| format!("its address {why}"))?;
    if let Some(header) = remote.headers.iter().find(|header| header.is_required) {
        return Err(format!(
            "it needs the header {}, and an MCP server in latch signs in with OAuth or not at all",
            escape_controls(&header.name)
        ));
    }

    let extension = match server.meta.remove(EXTENSION) {
        Some(value) => Extension::deserialize(value).map_err(|e| unreadable(&e))?,
        None => Extension::default(),
    };
    let mut sign_in = extension.sign_in;
    if let Some(scopes) = &extension.scopes {
        check_scopes(scopes).map_err(|why| format!("it {why}"))?;
        // Only a sign-in has any.
        if *sign_in.get_or_insert(SignIn::Oauth) == SignIn::None {
            return Err("it has scopes, but no sign-in".to_owned());
        }
    }
    if !extension
        .gate_tools
        .iter()
        .all(|t| ToolName::parse(t).is_ok())
    {
        return Err("one of its tools has a name that is not valid".to_owned());
    }
    if !fits(&extension.gate_tools) {
        return Err("its list of tools is too long".to_owned());
    }
    let title = server.title.unwrap_or(server.name);
    Ok(Service {
        title: plain_text("title", title)?,
        description: server
            .description
            .map(|text| plain_text("description", text))
            .transpose()?,
        url,
        sign_in,
        scopes: extension.scopes,
        gate_tools: extension.gate_tools,
        deprecated: false,
        source,
    })
}

fn fits(list: &[String]) -> bool {
    list.iter().map(|one| one.len() + 1).sum::<usize>() <= MAX_SHOWN
}

/// Why `scopes` can't be shown to a person as they are asked for, if they can't.
pub(crate) fn check_scopes(scopes: &[String]) -> Result<(), &'static str> {
    // RFC 6749, section 3.3.
    let in_scope = |b: u8| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e);
    let valid = |s: &String| !s.is_empty() && s.bytes().all(in_scope);
    if !scopes.iter().all(valid) {
        return Err("has a scope that is not valid");
    }
    if !fits(scopes) {
        return Err("has more scopes than can be shown");
    }
    Ok(())
}

/// The address `raw`, if it can't be taken for another: it is written as it is used, and its host
/// in plain letters. HTTPS, unless it is on this machine and so is what names it.
pub(crate) fn address(raw: &str, on_this_machine: bool) -> Result<Url, &'static str> {
    if raw.contains(['{', '}']) {
        return Err("has parts to fill in, which latch does not support");
    }
    let Ok(url) = Url::parse(raw) else {
        return Err("can't be read");
    };
    let written = url.as_str() == raw || url.as_str().strip_suffix('/') == Some(raw);
    if !written || raw.len() > MAX_SHOWN {
        return Err("is not written the way it is used");
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err("has a user name, a password or a fragment");
    }
    if let Some(Host::Domain(host)) = url.host()
        && host.split('.').any(|label| label.starts_with("xn--"))
    {
        return Err("has letters in its host that can look like others");
    }
    if names_loopback(&url) {
        return if on_this_machine {
            Ok(url)
        } else {
            Err("is on this machine, and what names it is not")
        };
    }
    if url.scheme() != "https" {
        return Err("does not use HTTPS");
    }
    Ok(url)
}

/// As [`crate::config::RouteConfig::allows_loopback`] has it for the route.
fn names_loopback(url: &Url) -> bool {
    matches!(url.host_str(), Some("127.0.0.1" | "localhost"))
}

/// `text`, if all of it can be seen, with single spaces: more could push what comes after them to
/// where something else is shown. Agents read a route's description too.
fn plain_text(what: &str, text: String) -> Result<String, String> {
    let unseen = |c: char| {
        matches!(c, '\u{ad}' | '\u{34f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200d}' | '\u{2028}' | '\u{2029}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' | '\u{ffa0}' | '\u{e0000}'..='\u{e0fff}')
    };
    if text.contains(unseen) || escape_controls(&text) != text {
        return Err(format!("its {what} has characters that can't be seen"));
    }
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.is_empty() || text.chars().count() > MAX_TEXT {
        return Err(format!("its {what} is empty or too long"));
    }
    Ok(text)
}

/// The registry's address, for what is shown.
impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bundled => f.write_str(APP_NAME),
            Self::File(file) => write!(f, "{}", escape_controls(&file.display().to_string())),
            Self::Registry(url) => f.write_str(&url.origin().ascii_serialization()),
        }
    }
}

#[cfg(test)]
mod tests;
