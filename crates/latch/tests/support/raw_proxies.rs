//! A laptop's proxy and a Hub, which hold a raw tool call to the same rules. For the tests that
//! have `paired.rs` and `raw_mcp.rs` too.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use http::{Method, Response};
use latch::pipe::http_proxy::ProxyBody;
use serde_json::{Value, json};

use super::paired::{Paired, answer, ask};
use super::raw_mcp::{Laptop, Server};

/// What an agent sends its requests to. Both hold a call to the same rules.
pub enum Proxy {
    Laptop(Box<Laptop>),
    Hub(Box<Paired>),
}

/// Both proxies, each in front of a server of its own at `path`, with `rules` on the route.
pub async fn both(path: &str, rules: Value) -> [(Server, Proxy); 2] {
    let (a, b) = (Server::start().await, Server::start().await);
    let laptop = Laptop::start(&a, path, rules.clone(), &[]).await;
    let mut route = json!({"key": "mcp", "kind": "http", "url": format!("http://{}{path}", b.addr),
        "allow_unpriced": true, "allow_loopback": true, "tool_rules_complete": true});
    for (key, value) in rules.as_object().unwrap() {
        route[key] = value.clone();
    }
    let hub = Paired::start(&toml_route(&route)).await;
    [
        (a, Proxy::Laptop(Box::new(laptop))),
        (b, Proxy::Hub(Box::new(hub))),
    ]
}

pub fn toml_route(route: &Value) -> String {
    let fields = route.as_object().unwrap().iter().map(|(key, value)| {
        let value = toml::Value::try_from(value).unwrap();
        format!("{key} = {value}\n")
    });
    format!("\n[[routes]]\n{}", fields.collect::<String>())
}

impl Proxy {
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&'static str, &str)],
        body: impl Into<Vec<u8>>,
    ) -> (u16, String) {
        let team = match self {
            Self::Laptop(laptop) => return laptop.send(method, path, headers, body).await,
            Self::Hub(team) => team,
        };
        let body = ProxyBody::full(body.into());
        let at = format!("/v1/up/mcp{path}");
        let mut request = team.signed(&team.lease, method.as_str(), &at, body);
        if !headers.iter().any(|(name, _)| *name == "content-type") {
            let json = "application/json".parse().unwrap();
            request.headers_mut().insert("content-type", json);
        }
        for (name, value) in headers.iter().filter(|(_, value)| !value.is_empty()) {
            request.headers_mut().append(*name, value.parse().unwrap());
        }
        let (status, text) = ask(&mut team.dial().await, request).await;
        (status.as_u16(), text)
    }

    /// What a `GET` of `path` is answered, not followed if it is a redirect.
    pub async fn get(&self, path: &str) -> Response<String> {
        let team = match self {
            Self::Laptop(laptop) => return laptop.get(path).await,
            Self::Hub(team) => team,
        };
        let at = format!("/v1/up/mcp{path}");
        let request = team.signed(&team.lease, "GET", &at, ProxyBody::full(""));
        answer(&mut team.dial().await, request).await
    }

    pub async fn post(&self, body: &str) -> (u16, String) {
        self.send(Method::POST, "/", &[], body).await
    }

    pub fn db(&self) -> PathBuf {
        match self {
            Self::Laptop(laptop) => laptop.state.paths.db_file.clone(),
            Self::Hub(team) => team.hub.state.db_path.clone(),
        }
    }
}

pub fn gates_opened(db: &Path) -> i64 {
    let db = rusqlite::Connection::open(db).unwrap();
    db.query_row("SELECT count(*) FROM gates", [], |row| row.get(0))
        .unwrap()
}
