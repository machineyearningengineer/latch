//! `latch mcp export`: the connected MCP servers as the `mcpServers` JSON that Claude Code, Cursor
//! and VS Code's Copilot read, for use without latch. A URL can hold a secret anywhere but in a few
//! known places, so any other is left out until the user names its route.

use std::collections::BTreeMap;
use std::process::ExitCode;

use latch_kernel::brand::APP_NAME;
use serde_json::{Value, json};
use url::Url;

use crate::add::service::is_bundled;
use crate::config::{RouteConfig, RouteKind, StatePaths, UserConfig};
use crate::process::ensure_not_inside_lease;

/// The paths that MCP servers are commonly at. Nobody is given one of these as a secret.
const KNOWN_PATHS: [&str; 5] = ["/", "/mcp", "/mcp/", "/api/mcp", "/v1/mcp"];

pub(super) fn command(paths: &StatePaths, args: &[String]) -> ExitCode {
    // It names every route, also those a lease does not reach.
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let mut named = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match (arg.as_str(), args.next()) {
            ("--include", Some(route)) => named.push(route.as_str()),
            ("--include", None) => {
                eprintln!("error: --include requires a route");
                return ExitCode::from(2);
            }
            (other, _) => {
                eprintln!("error: unexpected argument '{other}'");
                return ExitCode::from(2);
            }
        }
    }
    let exported = UserConfig::load(&paths.config_file)
        .map_err(|e| e.to_string())
        .and_then(|config| export(&config, &named));
    match exported {
        Ok((servers, left_out)) => {
            println!("{servers:#}");
            for why in left_out {
                eprintln!("left out {why}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// The servers, and why each of the others is not among them. `named` are those to include whatever
/// is in their URL.
fn export(config: &UserConfig, named: &[&str]) -> Result<(Value, Vec<String>), String> {
    let mut servers = BTreeMap::new();
    let mut left_out = Vec::new();
    if let Some(unknown) = named.iter().find(|r| !config.routes.contains_key(**r)) {
        return Err(format!("there is no route '{unknown}'"));
    }
    for (route, settings) in &config.routes {
        let url = if config.oidc_exchange.contains_key(route) {
            Err("it uses cloud credentials that latch gets")
        } else {
            url_of(settings)
        };
        let named = named.contains(&route.as_str());
        match url {
            // Claude Code takes an entry without a type for a program.
            Ok(url) if named || is_public(url) => {
                servers.insert(route, json!({"type": "http", "url": url}));
            }
            Ok(_) => left_out.push(format!(
                "{route}: its URL could hold a secret. To include it as it is: {APP_NAME} mcp export --include {route}"
            )),
            Err(why) if named => return Err(format!("'{route}' can't be included: {why}")),
            Err(why) => left_out.push(format!("{route}: {why}")),
        }
    }
    Ok((json!({ "mcpServers": servers }), left_out))
}

fn url_of(route: &RouteConfig) -> Result<&str, &'static str> {
    match route.parsed_kind() {
        Some(RouteKind::Http | RouteKind::Oauth2 | RouteKind::Mcp) => {}
        Some(RouteKind::ApiKey) => return Err("it uses a key that only latch has"),
        _ => return Err("it starts a program, and its arguments could hold a secret"),
    }
    route.url.as_deref().ok_or("it has no URL")
}

/// Whether `url` is one that anybody could write down.
fn is_public(url: &str) -> bool {
    let plain = |parsed: Url| {
        // As it is written, too: a part that is read away is still in what is exported.
        let written = parsed.as_str() == url || parsed.as_str().strip_suffix('/') == Some(url);
        written
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none()
            && KNOWN_PATHS.contains(&parsed.path())
    };
    is_bundled(url) || Url::parse(url).is_ok_and(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_is_public_is_exported_unless_it_is_named() {
        let mut text = String::new();
        let mut add = |name: &str, rest: &str| text += &format!("[routes.{name}]\n{rest}\n");
        add(
            "exa",
            "kind = \"oauth2\"\nurl = \"https://mcp.exa.ai/mcp?login\"\noauth = {client_id = \"hush\"}",
        );
        add(
            "docs",
            "kind = \"http\"\nurl = \"https://docs.example.com/mcp\"",
        );
        add(
            "openai",
            "kind = \"api-key\"\nurl = \"https://api.openai.com\"",
        );
        add(
            "local",
            "kind = \"stdio\"\ncommand = \"npx\"\nargs = [\"hush\"]",
        );
        let held = [
            "https://x.example/mcp?key=hush",
            "https://x.example/mcp?hush",
            "https://mcp.exa.ai/mcp?hush",
            "https://x.example/hush/mcp",
            "https://x.example/mcp/hushhushhushhushhush",
            "https://x.example/hush/../mcp",
            "https://x.example/mcp#hush",
            "https://hush@x.example/mcp",
            "https://:hush@x.example/mcp",
            "hush",
        ];
        for (at, url) in held.iter().enumerate() {
            add(
                &format!("held-{at}"),
                &format!("kind = \"http\"\nurl = \"{url}\""),
            );
        }
        let config: UserConfig = toml::from_str(&text).unwrap();
        let (servers, left_out) = export(&config, &[]).unwrap();
        let docs = json!({"type": "http", "url": "https://docs.example.com/mcp"});
        let exa = json!({"type": "http", "url": "https://mcp.exa.ai/mcp?login"});
        assert_eq!(servers, json!({"mcpServers": {"docs": docs, "exa": exa}}));
        assert_eq!(left_out.len(), held.len() + 2);
        let left_out = left_out.join("\n");
        assert!(!left_out.contains("hush"), "{left_out}");
        assert!(left_out.contains("mcp export --include held-3"));

        let (servers, _) = export(&config, &["held-3"]).unwrap();
        assert_eq!(servers["mcpServers"]["held-3"]["url"], held[3]);
        assert_eq!(servers["mcpServers"].as_object().unwrap().len(), 3);
        for (route, why) in [
            ("openai", "a key"),
            ("local", "a program"),
            ("no", "no route"),
        ] {
            let said = export(&config, &[route]).unwrap_err();
            assert!(said.contains(why) && !said.contains("hush"), "{said}");
        }
    }
}
