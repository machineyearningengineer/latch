//! A raw `tools/call` sent through an HTTP proxy, judged by the rules `latch mcp` uses.
//!
//! The laptop's proxy and the Hub's both come here. The call is judged as the kernel's
//! `McpTool`, and it is sent or refused. It never waits for an approval: a person would have to
//! approve the request with all it carries, and it would have to stay the same until it is sent.
//! `latch mcp` asks.

mod message;

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use latch_kernel::{
    AuthorizeError, EvalContext, HttpMethod, Policy, RequestFrame, RequestTarget, RouteKey,
    ToolAnnotations, VerifiedLease, authorize_hop, brand::APP_NAME,
};
use url::Url;

use crate::custody::http::validate_outbound_url;
use crate::pipe::mcp::UngatedCalls;
use crate::pipe::mcp::http::list_tools_at;
use crate::pipe::mcp::protocol::McpToolDef;
use crate::pipe::renewing::Credential;
use crate::tool_rules::ToolRules;
use crate::upstream::AuthorizedHttpClient;
pub(crate) use message::{Care, Looks, ToolCall, looks, mcp_read};

/// Why a call was not sent, as its sender is told.
pub(crate) type Refused = (StatusCode, String);

/// How long a tool list stands, as in `latch mcp`.
const LIST_TTL: Duration = Duration::from_secs(60);

/// Most addresses of one route whose tools are listed within [`LIST_TTL`]. A caller's path and
/// query are part of the address, as they may name another server.
const MAX_LISTS: usize = 16;

type Tools = Result<Arc<Vec<McpToolDef>>, NotListed>;

#[derive(Clone)]
struct NotListed {
    why: Refused,
    /// The server no longer takes the login.
    rejected: bool,
}

impl From<Refused> for NotListed {
    fn from(why: Refused) -> Self {
        Self {
            why,
            rejected: false,
        }
    }
}

/// The tool lists a proxy has read.
#[derive(Default)]
pub(crate) struct ToolLists(Mutex<HashMap<[u8; 32], Listing>>);

/// The tools at one address, and when they were read. Held while they are read, so that calls
/// made at once share one reading.
struct Listing {
    route: [u8; 32],
    asked: Instant,
    read: Arc<tokio::sync::Mutex<Option<(Instant, Tools)>>>,
}

/// Where a call goes, with the credential it gets there.
pub(crate) struct Upstream<'a> {
    pub(crate) route: &'a str,
    pub(crate) client: &'a AuthorizedHttpClient,
    pub(crate) url: Url,
    pub(crate) auth: Option<Credential>,
    pub(crate) allow_loopback: bool,
}

impl Upstream<'_> {
    /// Refuses a call to a route whose requests are signed, which a tool list can't be read from.
    pub(crate) fn signed() -> Refused {
        let why =
            "the call was not sent: this route signs its requests, so its tools can't be listed";
        (StatusCode::FORBIDDEN, why.to_owned())
    }
}

impl ToolLists {
    /// The tools listed where the call goes, and whether its login was renewed for that: `renew`
    /// gives the same with a login in place of the rejected one.
    pub(crate) async fn read<'a, Renewing>(
        &self,
        from: Upstream<'a>,
        renew: impl FnOnce(Vec<u8>) -> Renewing,
    ) -> Result<(Arc<Vec<McpToolDef>>, bool), Refused>
    where
        Renewing: Future<Output = Result<Upstream<'a>, Refused>>,
    {
        let not_listed = match self.list(&from).await {
            Ok(tools) => return Ok((tools, false)),
            Err(e) => e,
        };
        let login = from.auth.and_then(|auth| auth.login);
        let Some(login) = login.filter(|_| not_listed.rejected) else {
            return Err(not_listed.why);
        };
        let tools = self.list(&renew(login).await?).await;
        tools.map(|tools| (tools, true)).map_err(|e| e.why)
    }

    async fn list(&self, from: &Upstream<'_>) -> Tools {
        let asked = Instant::now();
        let (name, value) = (from.auth.as_ref()).map_or(("", &b""[..]), |auth| {
            (auth.header.0.as_str(), auth.header.1.as_bytes())
        });
        let hash = |parts: &[&[u8]]| {
            let mut all = blake3::Hasher::new();
            for part in parts {
                all.update(&(part.len() as u64).to_le_bytes());
                all.update(part);
            }
            *all.finalize().as_bytes()
        };
        let route = hash(&[from.route.as_bytes(), name.as_bytes(), value]);
        let key = hash(&[&route, from.url.as_str().as_bytes()]);
        let read = {
            let mut lists = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            lists.retain(|_, l| l.asked.elapsed() < LIST_TTL || Arc::strong_count(&l.read) > 1);
            let others = lists.values().filter(|l| l.route == route).count();
            if others >= MAX_LISTS && !lists.contains_key(&key) {
                let why = "the call was not sent: this route was called at too many addresses within a minute";
                return Err((StatusCode::TOO_MANY_REQUESTS, why.to_owned()).into());
            }
            let listing = lists.entry(key).or_insert_with(|| Listing {
                route,
                asked,
                read: Arc::default(),
            });
            Arc::clone(&listing.read)
        };
        let mut read = read.lock().await;
        // A failure is for those who waited for it only.
        if let Some((at, tools)) = &*read
            && (*at > asked || (tools.is_ok() && at.elapsed() < LIST_TTL))
        {
            return tools.clone();
        }
        let tools = from.tools().await;
        *read = Some((Instant::now(), tools.clone()));
        tools
    }
}

impl Upstream<'_> {
    async fn tools(&self) -> Tools {
        validate_outbound_url(&self.url, self.allow_loopback)
            .await
            .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
        let auth = self.auth.as_ref().map(|auth| &auth.header);
        let tools = list_tools_at(self.client, &self.url, auth).await;
        tools.map(Arc::new).map_err(|(e, rejected)| {
            let why = format!("the call was not sent: the tools there can't be listed: {e}");
            NotListed {
                why: (StatusCode::BAD_GATEWAY, why),
                rejected,
            }
        })
    }
}

/// Who sends a request, and to which route.
pub(crate) struct Caller<'a> {
    pub(crate) lease: &'a VerifiedLease,
    pub(crate) policy: &'a Policy,
    pub(crate) obo: Option<&'a Policy>,
    pub(crate) route: &'a RouteKey,
    /// Whether the Hub's own proxy asks, where `latch mcp` is no way around a refusal.
    pub(crate) on_hub: bool,
}

/// The parts of a request a call is read from.
pub(crate) struct Carrier<'a> {
    pub(crate) method: HttpMethod,
    pub(crate) query: Option<&'a str>,
    pub(crate) headers: &'a HeaderMap,
    pub(crate) body: &'a Bytes,
}

/// What a tool says of itself at best.
const HARMLESS: ToolAnnotations = ToolAnnotations {
    read_only_hint: Some(true),
    destructive_hint: Some(false),
};

impl Caller<'_> {
    /// Reads the call in a request, if it is one, and refuses it if nothing that its server says
    /// of the tool could let it through.
    pub(crate) fn read(
        &self,
        from: &Carrier<'_>,
        rules: Option<&ToolRules>,
        care: Care,
    ) -> Result<Option<ToolCall>, Refused> {
        let Some(call) = message::read(from.query, from.headers, from.body, care)? else {
            return Ok(None);
        };
        let own = rules.map(|rules| {
            let tool = call.tool.as_str();
            let ungated = rules.ungated(tool, &call.arguments);
            rules.compile_policy(self.route, ungated.then_some(tool))
        });
        if !call.certain {
            // What the sender may not call stays back all the same, and so does every call while
            // the route lacks a variable it needs.
            self.check(&call, rules, own, HARMLESS)?;
            return Ok(None);
        }
        if from.method != HttpMethod::Post {
            let why = "the request was not sent: a tools/call must be a POST";
            return Err((StatusCode::METHOD_NOT_ALLOWED, why.to_owned()));
        }
        self.check(&call, rules, own, HARMLESS)?;
        Ok(Some(call))
    }

    /// Judges a call by what its server says of the tool, in the list `tools`. The caller has
    /// authorized the request that carries it.
    pub(crate) fn judge(
        &self,
        call: &ToolCall,
        rules: &ToolRules,
        ungated: &UngatedCalls,
        tools: &[McpToolDef],
    ) -> Result<(), Refused> {
        let (route, tool) = (self.route, call.tool.as_str());
        let mut listed = tools.iter().filter(|t| t.name == tool);
        let (Some(def), None) = (listed.next(), listed.next()) else {
            let route = route.as_str();
            let why = format!("tool '{tool}' is not listed exactly once by route '{route}'");
            return Err((StatusCode::FORBIDDEN, why));
        };
        let own = ungated.policy(rules, route, route.as_str(), tool, &call.arguments);
        self.check(call, Some(rules), Some(own), def.kernel_annotations())
    }

    fn check(
        &self,
        call: &ToolCall,
        rules: Option<&ToolRules>,
        own: Option<Policy>,
        annotations: ToolAnnotations,
    ) -> Result<(), Refused> {
        let arguments = serde_json::to_vec(&call.arguments).unwrap_or_default();
        let target = RequestTarget::McpTool {
            route: self.route.clone(),
            tool: call.tool.clone(),
            annotations,
        };
        let frame = RequestFrame::new(target, &arguments);
        let policy = own.map_or_else(|| self.policy.clone(), |own| self.policy.intersect(&own));
        let needs = self.lease.needs().iter();
        let needs = needs.chain(rules.into_iter().flat_map(|rules| &rules.require_env));
        let set = |name: &&String| std::env::var_os(name).is_some();
        let ctx = EvalContext {
            satisfied_needs: needs.filter(set).cloned().collect::<BTreeSet<_>>(),
        };
        match authorize_hop(self.lease, &policy, self.obo, &frame, &ctx, None) {
            Ok(_) => Ok(()),
            Err(AuthorizeError::GateRequired { .. }) => {
                let tool = call.tool.as_str();
                let gated = rules.is_some_and(|r| r.gate_tools.iter().any(|t| t == tool));
                Err(self.needs_approval(if gated {
                    "take the tool out of gate_tools, or add the operation to ungated_operations,"
                } else {
                    "set allow_destructive = true"
                }))
            }
            Err(e) => Err((StatusCode::FORBIDDEN, e.to_string())),
        }
    }

    /// Says what to do about a call that needs an approval: on a Hub, `change` its config.
    pub(crate) fn needs_approval(&self, change: &str) -> Refused {
        let why = if self.on_hub {
            let route = self.route.as_str();
            format!(
                "this tool needs an approval, which a raw call can't wait for. To allow it, {change} for route '{route}' in hub.toml"
            )
        } else {
            format!("this tool needs an approval: call it with `{APP_NAME} mcp`")
        };
        (StatusCode::FORBIDDEN, why)
    }
}
