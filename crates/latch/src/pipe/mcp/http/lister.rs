//! The tools an HTTP MCP server lists at one URL, for a call an agent sends there itself.

use std::time::Duration;

use http::header::CONTENT_TYPE;
use http::{HeaderName, HeaderValue, StatusCode};
use serde_json::{Value, json};
use url::Url;

use super::body::{BodyError, read_body};
use super::first_request_id;
use super::reply::build_mcp_headers;
use super::secrets::Secrets;
use crate::pipe::mcp::listing::ToolPages;
use crate::pipe::mcp::protocol::{
    DEFAULT_INIT_PROTOCOL_VERSION, McpToolDef, extract_jsonrpc_response, initialize_params,
};
use crate::pipe::mcp::{McpError, ReplyError, reply_error};
use crate::upstream::{AuthorizedHttpClient, McpControl};

/// Longest a whole listing may take.
const LISTING: Duration = Duration::from_secs(30);

struct Lister<'a> {
    client: &'a AuthorizedHttpClient,
    url: &'a Url,
    auth: Option<&'a (HeaderName, HeaderValue)>,
    session: Option<String>,
    version: String,
    next_id: u64,
    /// Whether the server answered that the credential is not one it takes.
    rejected: bool,
}

/// Lists every tool at `url`, in a session of its own. The caller has checked that requests may
/// go there. An error comes with whether the server rejected the credential.
pub(crate) async fn list_tools_at(
    client: &AuthorizedHttpClient,
    url: &Url,
    auth: Option<&(HeaderName, HeaderValue)>,
) -> Result<Vec<McpToolDef>, (McpError, bool)> {
    let secrets = Secrets::of(url, auth.map(|(_, value)| value));
    let mut lister = Lister {
        client,
        url,
        auth,
        session: None,
        version: DEFAULT_INIT_PROTOCOL_VERSION.to_owned(),
        next_id: first_request_id(),
        rejected: false,
    };
    let listing = tokio::time::timeout(LISTING, lister.all(&secrets)).await;
    listing
        .unwrap_or_else(|_| {
            let secs = LISTING.as_secs();
            Err(McpError::Transport(format!("no tool list within {secs}s")))
        })
        .map_err(|e| (secrets.scrub_error(e), lister.rejected))
}

impl Lister<'_> {
    async fn all(&mut self, secrets: &Secrets) -> Result<Vec<McpToolDef>, McpError> {
        let hello = initialize_params(DEFAULT_INIT_PROTOCOL_VERSION);
        let hello = self.ask(McpControl::Initialize, hello).await?;
        if let Some(version) = hello.get("protocolVersion").and_then(Value::as_str) {
            self.version = version.to_owned();
        }
        // Any answer will do, as for the MCP pipe.
        let _ = self.post(McpControl::Initialized, None, json!({})).await;
        let mut pages = ToolPages::default();
        while let Some(params) = pages.next()? {
            let mut page = self.ask(McpControl::ListTools, params).await?;
            secrets.scrub_value("tools/list", &mut page)?;
            pages.add(&page)?;
        }
        Ok(pages.into_tools())
    }

    async fn post(
        &self,
        message: McpControl,
        id: Option<u64>,
        params: Value,
    ) -> Result<reqwest::Response, McpError> {
        let mut headers = build_mcp_headers(None, self.session.as_deref(), &self.version)?;
        if let Some((name, value)) = self.auth {
            let mut value = value.clone();
            value.set_sensitive(true);
            headers.insert(name, value);
        }
        self.client
            .mcp_control(message, self.url.clone(), id, Some(params))
            .headers(headers)
            .send()
            .await
            .map_err(|e| McpError::Transport(format!("HTTP POST failed: {}", e.without_url())))
    }

    async fn ask(&mut self, message: McpControl, params: Value) -> Result<Value, McpError> {
        let id = self.next_id;
        self.next_id += 1;
        let mut resp = self.post(message, Some(id), params).await?;
        let status = resp.status();
        self.rejected = status == StatusCode::UNAUTHORIZED;
        let header = |name: &str| {
            let value = resp.headers().get(name).and_then(|v| v.to_str().ok());
            value.map(str::to_owned)
        };
        let session = header("mcp-session-id");
        let kind = header(CONTENT_TYPE.as_str()).unwrap_or_else(|| "application/json".to_owned());
        let streamed = kind.contains("text/event-stream");
        let body = read_body(&mut resp, streamed, id, LISTING, None)
            .await
            .map_err(|e| {
                McpError::Transport(match e {
                    BodyError::Silent => "the upstream went silent".to_owned(),
                    BodyError::TooLarge => "response too large".to_owned(),
                    BodyError::Read(e) => format!("response read failed: {e}"),
                })
            })?;
        if !status.is_success() {
            return Err(McpError::Upstream(format!("HTTP {status}: {body}")));
        }
        self.session = session.or(self.session.take());
        let msg = extract_jsonrpc_response(&kind, &body, id).map_err(McpError::Protocol)?;
        if msg.get("id").and_then(Value::as_u64) != Some(id) {
            let why = "the answer is for another request".to_owned();
            return Err(McpError::Protocol(why));
        }
        match reply_error(&msg) {
            ReplyError::None => Ok(msg.get("result").cloned().unwrap_or(Value::Null)),
            ReplyError::Error(why) => Err(McpError::Upstream(why.to_owned())),
            ReplyError::Malformed => Err(McpError::Protocol("malformed JSON-RPC error".to_owned())),
        }
    }
}
