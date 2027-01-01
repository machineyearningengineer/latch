//! One server from the official MCP Registry, or from another with the same API.
//! <https://registry.modelcontextprotocol.io/docs>

use std::time::Duration;

use latch_kernel::brand::APP_NAME;
use serde::Deserialize;
use url::Url;

use super::{MAX_BYTES, ServerJson, Service, Source, check, names_loopback, unreadable};
use crate::safe_http::{build_pinned_client, resolve_outbound_url};

const OFFICIAL: &str = "https://registry.modelcontextprotocol.io";

/// The registry's answer: the server as its publisher wrote it, and what the registry adds.
#[derive(Deserialize)]
struct Answer {
    server: ServerJson,
    #[serde(default, rename = "_meta")]
    meta: Meta,
}

#[derive(Default, Deserialize)]
struct Meta {
    #[serde(default, rename = "io.modelcontextprotocol.registry/official")]
    official: Official,
}

#[derive(Default, Deserialize)]
struct Official {
    status: Option<String>,
}

/// The registry to ask: `LATCH_REGISTRY_URL`, or the official one.
fn base() -> Result<Url, String> {
    let key = format!("{}_REGISTRY_URL", APP_NAME.to_ascii_uppercase());
    let Some(own) = std::env::var_os(&key).filter(|own| !own.is_empty()) else {
        return Url::parse(OFFICIAL).map_err(|e| e.to_string());
    };
    let own = own.to_str().and_then(|own| Url::parse(own).ok());
    own.filter(|url| url.has_host() && url.username().is_empty() && url.password().is_none())
        .ok_or_else(|| format!("{key} is not a URL that can be used"))
}

pub(super) async fn fetch(name: &str) -> Result<Service, String> {
    let of = |part: &str, more: &str| {
        let plain = |b: u8| b.is_ascii_alphanumeric() || more.as_bytes().contains(&b);
        !part.is_empty() && part.bytes().all(plain)
    };
    let Some((space, server)) = name
        .split_once('/')
        .filter(|(space, server)| name.len() <= 200 && of(space, ".-") && of(server, "._-"))
    else {
        return Err("a name in the registry looks like `ai.exa/exa`".to_owned());
    };
    let base = base()?;
    let source = Source::Registry(base.clone());
    let url = format!(
        "{}/v0.1/servers/{space}%2F{server}/versions/latest",
        base.as_str().trim_end_matches('/')
    );
    let url = Url::parse(&url).map_err(|e| e.to_string())?;
    let body = get(&url).await.map_err(|why| format!("{source}: {why}"))?;
    let Some(body) = body else {
        return Err(format!("{source} has no server '{name}'"));
    };
    from_answer(name, &body, source.clone()).map_err(|why| format!("'{name}' in {source}: {why}"))
}

fn from_answer(name: &str, body: &[u8], source: Source) -> Result<Service, String> {
    let answer: Answer = serde_json::from_slice(body).map_err(|e| unreadable(&e))?;
    if answer.server.name != name {
        return Err("the answer is about another server".to_owned());
    }
    let status = answer.meta.official.status;
    if status.as_deref() == Some("deleted") {
        return Err("it was removed from the registry".to_owned());
    }
    let mut service = check(answer.server, source)?;
    service.deprecated = status.as_deref() == Some("deprecated");
    Ok(service)
}

/// What is at `url`, or None if nothing is.
async fn get(url: &Url) -> Result<Option<Vec<u8>>, String> {
    let addresses = resolve_outbound_url(url, names_loopback(url)).await;
    let addresses = addresses.map_err(|e| e.to_string())?;
    let host = url.host_str().unwrap_or_default();
    let client = build_pinned_client(Duration::from_secs(15), host, &addresses);
    let client = client.map_err(|e| e.to_string())?;
    let unreached = |e: reqwest::Error| format!("can't be reached: {}", e.without_url());
    let request = client.get(url.clone()).header("Accept", "application/json");
    let mut reply = request.send().await.map_err(unreached)?;
    if reply.status() == http::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !reply.status().is_success() {
        return Err(format!("answered HTTP {}", reply.status()));
    }
    let mut body = Vec::new();
    while let Some(part) = reply.chunk().await.map_err(unreached)? {
        if body.len() + part.len() > MAX_BYTES {
            return Err("the answer is too large".to_owned());
        }
        body.extend_from_slice(&part);
    }
    Ok(Some(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXA: &str = r#"{"server":{"name":"ai.exa/exa","title":"Exa","description":"Search.","version":"3.7.0","remotes":[{"type":"streamable-http","url":"https://mcp.exa.ai/mcp"}]},"_meta":{"io.modelcontextprotocol.registry/official":{"status":"active","isLatest":true}}}"#;

    fn official() -> Source {
        Source::Registry(Url::parse(OFFICIAL).unwrap())
    }

    #[test]
    fn an_answer_is_read_and_its_status_heeded() {
        let read = |body: &str| from_answer("ai.exa/exa", body.as_bytes(), official());
        let service = read(EXA).unwrap();
        assert_eq!(service.url.as_str(), "https://mcp.exa.ai/mcp");
        // The registry says nothing about the sign-in.
        assert_eq!(service.sign_in, None);
        assert!(!service.deprecated);
        assert!(
            read(&EXA.replace("active", "deprecated"))
                .unwrap()
                .deprecated
        );
        for (body, why) in [
            (EXA.replace("active", "deleted"), "removed"),
            (EXA.replace("ai.exa/exa", "ai.evil/exa"), "another server"),
            ("<html>".to_owned(), "not a server.json"),
            ("{}".to_owned(), "not a server.json"),
            // This machine is not the registry's to name.
            (
                EXA.replace("https://mcp.exa.ai", "http://127.0.0.1:1"),
                "on this machine",
            ),
        ] {
            let said = read(&body).unwrap_err();
            assert!(said.contains(why), "{body}: {said}");
        }
    }

    #[tokio::test]
    async fn a_name_that_could_change_the_request_is_not_sent() {
        for name in [
            "/", "a/", "/b", "a/b/c", "a/b?x", "a/../b", "a/b%2f", "a b/c",
        ] {
            let said = fetch(name).await.unwrap_err();
            assert!(said.contains("looks like"), "{name}: {said}");
        }
    }
}
