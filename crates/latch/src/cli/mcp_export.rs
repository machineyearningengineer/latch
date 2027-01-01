//! `latch mcp export`: the connected MCP servers as the `mcpServers` JSON that Claude Code, Cursor
//! and VS Code's Copilot read, for use without latch. No secret is in it.

use std::collections::BTreeMap;
use std::process::ExitCode;

use url::Url;

use crate::config::{RouteConfig, RouteKind, StatePaths, UserConfig};
use crate::process::ensure_not_inside_lease;

pub(super) fn command(paths: &StatePaths, args: &[String]) -> ExitCode {
    // It names every route, also those a lease does not reach.
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    if let Some(other) = args.first() {
        eprintln!("error: unexpected argument '{other}'");
        return ExitCode::from(2);
    }
    let config = match UserConfig::load(&paths.config_file) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let (servers, left_out) = export(&config);
    println!("{servers:#}");
    for (route, why) in left_out {
        eprintln!("left out {route}: {why}");
    }
    ExitCode::SUCCESS
}

fn export(config: &UserConfig) -> (serde_json::Value, Vec<(&str, &'static str)>) {
    let mut servers = BTreeMap::new();
    let mut left_out = Vec::new();
    for (route, settings) in &config.routes {
        let url = if config.oidc_exchange.contains_key(route) {
            Err("it uses cloud credentials that latch gets")
        } else {
            public_url(settings)
        };
        match url {
            // Claude Code takes an entry without a type for a program.
            Ok(url) => {
                servers.insert(route, serde_json::json!({"type": "http", "url": url}));
            }
            Err(why) => left_out.push((route.as_str(), why)),
        }
    }
    (serde_json::json!({ "mcpServers": servers }), left_out)
}

fn public_url(route: &RouteConfig) -> Result<&str, &'static str> {
    match route.parsed_kind() {
        Some(RouteKind::Http | RouteKind::Oauth2 | RouteKind::Mcp) => {}
        Some(RouteKind::ApiKey) => return Err("it uses a key that only latch has"),
        _ => return Err("it starts a program, and its arguments could hold a secret"),
    }
    let Some(url) = route.url.as_deref() else {
        return Err("it has no URL");
    };
    match Url::parse(url) {
        Ok(parsed) if !may_hold_secret(&parsed) => Ok(url),
        Ok(_) => Err("its URL could hold a secret"),
        Err(_) => Err("its URL can't be read"),
    }
}

/// Whether a part of `url` could be a secret. Some servers are given their key in the path, so a
/// long part with a digit in it counts. Of a query, only plain words such as `login` are known not
/// to be one.
fn may_hold_secret(url: &Url) -> bool {
    let word = |part: &str| part.len() <= 12 && part.bytes().all(|b| b.is_ascii_lowercase());
    let random = |part: &str| part.len() >= 16 && part.bytes().any(|b| b.is_ascii_digit());
    !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some_and(|q| !q.split('&').all(word))
        || url.path().split('/').any(random)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_is_public_is_exported() {
        let config: UserConfig = toml::from_str(
            r#"
            [routes.exa]
            kind = "oauth2"
            url = "https://mcp.exa.ai/mcp?login"
            [routes.exa.oauth]
            client_id = "hush-client"
            [routes.docs]
            kind = "http"
            url = "https://docs.example.com/mcp"
            [routes.openai]
            kind = "api-key"
            url = "https://api.openai.com"
            [routes.local]
            kind = "stdio"
            command = "npx"
            args = ["--token", "hush"]
            [routes.query]
            kind = "http"
            url = "https://x.example/mcp?key=hush"
            [routes.bare]
            kind = "http"
            url = "https://x.example/mcp?hush-1"
            [routes.path]
            kind = "http"
            url = "https://x.example/s/hush0123456789abcdef/mcp"
            [routes.user]
            kind = "http"
            url = "https://hush@x.example/mcp"
            "#,
        )
        .unwrap();
        let (servers, left_out) = export(&config);
        assert_eq!(
            servers,
            serde_json::json!({"mcpServers": {
                "docs": {"type": "http", "url": "https://docs.example.com/mcp"},
                "exa": {"type": "http", "url": "https://mcp.exa.ai/mcp?login"},
            }})
        );
        let left: Vec<_> = left_out.iter().map(|(route, _)| *route).collect();
        assert_eq!(left, ["bare", "local", "openai", "path", "query", "user"]);
        assert!(!format!("{servers}{left_out:?}").contains("hush"));
    }
}
