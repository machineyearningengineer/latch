//! Events of the servers behind this one (SEP-3415, PLAN L3): each under `<route>__<event>`,
//! beside latch's own older `events/list` and `events/poll`, which name no event.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};

use super::admission::{Carried, Out, Ticket};
use super::backend::SessionLink;
use super::{Serve, is_repo_blocked_tool, modern};
use crate::config::UserConfig;
use crate::daemon::ipc::{DataRequest, DataResponse, IpcError};
use crate::pipe::mcp::events::{EventNote, Refused, policy_name};
use crate::pipe::mcp::session::SessionGrant;
use crate::pipe::mcp::stdio::SUBSCRIPTION_KEY;
use crate::store::home;

/// Events waiting for this client's stdout, one stream's.
const MAX_WAITING: usize = 256;

pub(super) fn is_stream(method: &str) -> bool {
    method == "events/stream"
}

pub(super) fn refused(id: &Value, error: Refused) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": error })
}

fn answered(id: &Value, reply: Result<Value, Refused>) -> Value {
    match reply {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(error) => refused(id, error),
    }
}

/// Marks a stream's queued events as not to be written, unless it ended by itself.
struct Closing {
    live: Arc<AtomicBool>,
    armed: bool,
}

impl Drop for Closing {
    fn drop(&mut self) {
        if self.armed {
            self.live.store(false, Ordering::SeqCst);
        }
    }
}

/// Answers `events/stream`: its events as notifications under the request's id, then the reply
/// that ends it. Dropped, as when the client cancels, it writes nothing more. Once `end` is set,
/// it ends as if its server had closed it.
pub(super) async fn answer_stream(
    serve: Arc<Serve>,
    id: Value,
    params: Value,
    negotiated: Result<Option<modern::Modern>, Value>,
    out: mpsc::Sender<Out>,
    ticket: Ticket,
    mut end: watch::Receiver<bool>,
) {
    let mut closing = Closing {
        live: Arc::new(AtomicBool::new(true)),
        armed: true,
    };
    let reply = match negotiated {
        Err(reply) => reply,
        Ok(era) => {
            let ended = tokio::select! {
                ended = serve.stream_events(&id, &params, &out, &closing.live) => ended,
                _ = end.wait_for(|end| *end) => Ok(()),
            };
            let result = json!({"resultType": "complete", "_meta": {SUBSCRIPTION_KEY: id}});
            let reply = answered(&id, ended.map(|()| result));
            if era.is_some() {
                modern::decorate(reply)
            } else {
                reply
            }
        }
    };
    let _ = out.send((reply, Some(Carried::Reply(ticket)))).await;
    closing.armed = false;
}

impl Serve {
    /// The route and event `name` stands for, if this client may name them.
    fn event_named(&self, params: &Value) -> Result<(String, String), Refused> {
        let name = params["name"].as_str().unwrap_or_default();
        // A route key has no `__`, so the first ends it.
        let (route, event) = name.split_once("__").ok_or_else(Refused::no_events)?;
        if self.may_name(route, event) {
            Ok((route.to_owned(), event.to_owned()))
        } else {
            Err(Refused::no_events())
        }
    }

    fn may_name(&self, route: &str, event: &str) -> bool {
        let Some(tool) = policy_name(event) else {
            return false;
        };
        let allowed = self.allowed_set.as_ref();
        allowed.is_none_or(|allowed| allowed.contains(route))
            && !is_repo_blocked_tool(
                &self.repo_blocked,
                &format!("{route}__{tool}"),
                tool.as_str(),
            )
    }

    /// Every event this client may hear. A route that cannot say in time is left out.
    pub(super) async fn list_events(&self, id: &Value) -> Value {
        let config = UserConfig::load(&self.paths.config_file).unwrap_or_default();
        let here = config.routes.iter();
        let here = here.filter(|(_, cfg)| cfg.kind == "stdio" && cfg.is_keep_alive());
        // Home says itself which of its routes have events.
        let mut routes = home::names(&self.paths.root).unwrap_or_default();
        routes.extend(here.map(|(route, _)| route.clone()));
        routes.retain(|r| self.allowed_set.as_ref().is_none_or(|a| a.contains(r)));
        let listing: Vec<_> = routes.iter().map(|r| self.route_events(r)).collect();
        let listed = futures_util::future::join_all(listing).await;
        let mut events = Vec::new();
        for (route, offered) in routes.iter().zip(listed) {
            for mut event in offered {
                let Some(name) = event["name"].as_str() else {
                    continue;
                };
                if self.may_name(route, name) {
                    event["name"] = format!("{route}__{name}").into();
                    events.push(event);
                }
            }
        }
        answered(id, Ok(json!({ "events": events })))
    }

    async fn route_events(&self, route: &str) -> Vec<Value> {
        let side = self.side(route);
        let session = match (side.link, side.router) {
            (SessionLink::Daemon(session), _) => session,
            (link, Some(router)) => {
                let session = link.grant().map(SessionGrant::lease_id);
                return router.list_events(route, session).await;
            }
            _ => return Vec::new(),
        };
        let request = DataRequest::ListEvents {
            route: route.to_owned(),
        };
        match session.request(request).await {
            Ok(DataResponse::Events { mut result }) => match result["events"].take() {
                Value::Array(events) => events,
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    pub(super) async fn poll_events(&self, id: &Value, params: &Value) -> Value {
        answered(id, self.poll(params).await)
    }

    async fn poll(&self, params: &Value) -> Result<Value, Refused> {
        let (route, event) = self.event_named(params)?;
        let side = self.side(&route);
        let mut result = match (side.link, side.router) {
            (SessionLink::Local { grant, .. }, Some(router)) => {
                router.poll_events(&route, &event, params, grant).await?
            }
            (SessionLink::Daemon(session), _) => {
                let request = DataRequest::PollEvents {
                    route: route.clone(),
                    event,
                    params: params.clone(),
                };
                from_daemon(session.request(request).await)?
            }
            _ => return Err(Refused::no_events()),
        };
        for event in result["events"].as_array_mut().into_iter().flatten() {
            rename(event, &route);
        }
        Ok(result)
    }

    async fn stream_events(
        &self,
        id: &Value,
        params: &Value,
        out: &mpsc::Sender<Out>,
        live: &Arc<AtomicBool>,
    ) -> Result<(), Refused> {
        let (route, event) = self.event_named(params)?;
        let (notes, mut heard) = mpsc::channel::<EventNote>(MAX_WAITING);
        let writing = async {
            while let Some(EventNote { kind, mut params }) = heard.recv().await {
                if kind == "event" {
                    rename(&mut params, &route);
                }
                params["_meta"] = json!({ SUBSCRIPTION_KEY: id });
                let method = format!("notifications/events/{kind}");
                let note = json!({"jsonrpc": "2.0", "method": method, "params": params});
                let carried = Some(Carried::Event(Arc::clone(live)));
                if out.send((note, carried)).await.is_err() {
                    break;
                }
            }
        };
        let streaming = async {
            let side = self.side(&route);
            match (side.link, side.router) {
                (SessionLink::Local { grant, .. }, Some(router)) => {
                    let streaming = router.stream_events(&route, &event, params, grant, notes, ());
                    streaming.await
                }
                (SessionLink::Daemon(session), _) => {
                    let request = DataRequest::StreamEvents {
                        route: route.clone(),
                        event: event.clone(),
                        params: params.clone(),
                    };
                    match session.stream(request, notes).await {
                        // The daemon restarted, or the stream fell behind: it is over, and the
                        // client opens it again from its last cursor.
                        Err(e) if e.after_send() => Ok(()),
                        other => from_daemon(other).map(|_| ()),
                    }
                }
                _ => Err(Refused::no_events()),
            }
        };
        tokio::join!(streaming, writing).0
    }
}

fn rename(event: &mut Value, route: &str) {
    if let Some(name) = event["name"].as_str() {
        event["name"] = format!("{route}__{name}").into();
    }
}

fn from_daemon(reply: Result<DataResponse, IpcError>) -> Result<Value, Refused> {
    match reply {
        Ok(DataResponse::Events { result }) => Ok(result),
        Ok(DataResponse::EventsRefused { error }) => Err(error),
        Ok(DataResponse::Error { message, .. }) => Err(Refused::failed(&message)),
        Ok(_) => Err(Refused::failed("unexpected daemon response")),
        Err(e) => Err(Refused::failed(&e.to_string())),
    }
}
