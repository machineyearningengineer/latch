//! One request to an HTTP MCP server and its answer, off the thread of the script that asked.
//!
//! All calls of a script share one thread, and one that waits for the store stops it. Revoking a
//! route must still close the connection of its running call, so that runs on the runtime's own
//! threads and watches the route there.

use std::future::Future;
use std::time::Duration;

use http::StatusCode;
use http::header::CONTENT_TYPE;
use tokio::task::JoinHandle;

use super::body::{self, BodyError};
use super::secrets::Secrets;
use crate::pipe::mcp::{McpError, REVOKED, dispatch_recheck, progress, unless_revoked};

/// A request ready to be sent.
pub(super) struct Exchange {
    pub request: reqwest::RequestBuilder,
    pub id: u64,
    pub silence: Duration,
    /// Sent in an upstream session, which a 404 then says has ended.
    pub in_session: bool,
    /// For a `tools/call`, what its progress is scrubbed of. It may act before its reply is
    /// lost, so past the connect a failure is reported as `OutcomeUnknown` and nothing sends it
    /// again.
    pub call: Option<Secrets>,
}

/// An answer, read whole.
pub(super) struct Answer {
    pub status: StatusCode,
    pub session: Option<String>,
    pub content_type: String,
    pub body: String,
}

impl Exchange {
    pub(super) async fn run(self) -> Result<Answer, McpError> {
        let acts = self.call.is_some();
        // Marked before it got here, a call is checked once more where it starts out.
        let recheck = if acts { dispatch_recheck() } else { None };
        let exchange = async move {
            if let Some(recheck) = recheck {
                recheck()?;
            }
            self.send().await
        };
        match apart(exchange).await {
            Some(answer) => answer,
            None if acts => Err(McpError::OutcomeUnknown(
                "the route was revoked while the call ran".to_owned(),
            )),
            None => Err(McpError::RouteRevoked),
        }
    }

    /// Errors never name the URL: it may hold credentials.
    async fn send(self) -> Result<Answer, McpError> {
        let (silence, acts) = (self.silence, self.call.is_some());
        let lost = |what: String| {
            if acts {
                McpError::OutcomeUnknown(what)
            } else {
                McpError::Transport(what)
            }
        };
        let silent = || {
            lost(format!(
                "the upstream went silent for {}s",
                silence.as_secs()
            ))
        };
        let mut resp = tokio::time::timeout(silence, self.request.send())
            .await
            .map_err(|_| silent())?
            .map_err(|e| {
                let connect = e.is_connect();
                let what = format!("HTTP POST failed: {}", e.without_url());
                if connect {
                    McpError::Transport(what)
                } else {
                    lost(what)
                }
            })?;
        let status = resp.status();
        if !acts && status == StatusCode::UNAUTHORIZED {
            return Err(McpError::Unauthorized);
        }
        if !acts && status == StatusCode::NOT_FOUND && self.in_session {
            return Err(McpError::SessionExpired);
        }
        let header = |name| resp.headers().get(name).and_then(|v| v.to_str().ok());
        let session = header("mcp-session-id").map(str::to_owned);
        let content_type = header(CONTENT_TYPE.as_str())
            .unwrap_or("application/json")
            .to_owned();
        let streamed = content_type.contains("text/event-stream");
        let body = body::read_body(&mut resp, streamed, self.id, silence, self.call.as_ref())
            .await
            .map_err(|e| match e {
                BodyError::Silent => silent(),
                BodyError::TooLarge => lost("response too large".to_owned()),
                BodyError::Read(e) => lost(format!("response read failed: {e}")),
            })?;
        Ok(Answer {
            status,
            session,
            content_type,
            body,
        })
    }
}

/// Runs `work` on the runtime's own threads, which reports its progress as its caller would.
/// `None` once the caller's route is revoked, which drops `work` there, whatever the caller's
/// thread is doing. Dropped, this stops `work`.
pub(super) async fn apart<T: Send + 'static>(
    work: impl Future<Output = T> + Send + 'static,
) -> Option<T> {
    let route = REVOKED.try_with(Clone::clone).ok();
    let work = progress::scope(progress::current(), work);
    let mut task = Apart(tokio::spawn(async move {
        match route {
            Some(route) => unless_revoked(route, work).await,
            None => Some(work.await),
        }
    }));
    match (&mut task.0).await {
        Ok(done) => done,
        Err(e) => match e.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            // The runtime is going away.
            Err(_) => None,
        },
    }
}

/// A task that does not outlive its caller.
struct Apart<T>(JoinHandle<T>);

impl<T> Drop for Apart<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::pipe::mcp::eval::once_stopped;
    use crate::pipe::mcp::http::pin_tests::{result_of, serve};
    use crate::pipe::mcp::http::{note_route_revoked, watch_route};

    /// Work that says when it has begun and when it was stopped.
    async fn endless(says: tokio::sync::mpsc::UnboundedSender<&'static str>) {
        struct Stopped(tokio::sync::mpsc::UnboundedSender<&'static str>);
        impl Drop for Stopped {
            fn drop(&mut self) {
                let _ = self.0.send("stopped");
            }
        }
        let _stopped = Stopped(says.clone());
        let _ = says.send("begun");
        std::future::pending::<()>().await;
    }

    #[tokio::test]
    async fn work_ends_with_its_caller() {
        let (says, mut said) = tokio::sync::mpsc::unbounded_channel();
        let caller = tokio::spawn(apart(endless(says)));
        assert_eq!(said.recv().await, Some("begun"));
        caller.abort();
        let stopped = tokio::time::timeout(Duration::from_secs(5), said.recv()).await;
        assert_eq!(stopped, Ok(Some("stopped")));
    }

    /// Nothing starts on a route revoked since its call was let through.
    #[tokio::test]
    async fn work_never_starts_once_its_route_is_revoked() {
        let route = watch_route("revoked-before-it-started");
        note_route_revoked("revoked-before-it-started");
        let (says, mut said) = tokio::sync::mpsc::unbounded_channel();
        let work = async move { says.send("begun") };
        assert!(REVOKED.scope(route, apart(work)).await.is_none());
        assert_eq!(said.recv().await, None);
    }

    /// The agent hears of progress read on another thread than its request's.
    #[tokio::test]
    async fn work_reports_to_its_callers_request() {
        let (says, mut said) = tokio::sync::mpsc::unbounded_channel();
        let reporter = progress::Reporter::new(move |note, _| says.send(note).unwrap());
        let note = serde_json::json!({"params": {"progress": 1, "message": "half"}});
        let work = async move { progress::upstream(&note, progress::source()) };
        let done = progress::scope(Some(reporter), apart(work)).await;
        assert!(done.is_some());
        assert_eq!(said.try_recv().unwrap()["message"], "half");
    }

    /// A script may stop between the mark and the moment its call would start out.
    #[tokio::test]
    async fn a_call_whose_script_stopped_is_not_sent() {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let port = serve(move |asked| {
            count.fetch_add(1, Ordering::SeqCst);
            (result_of(asked), None)
        });
        let url = url::Url::parse(&format!("http://127.0.0.1:{port}/mcp")).unwrap();
        let call = || Exchange {
            request: reqwest::Client::new().post(url.clone()).body("{}"),
            id: 1,
            silence: Duration::from_secs(5),
            in_session: false,
            call: Some(Secrets::of(&url, None)),
        };
        let refused = once_stopped(call().run()).await.err().unwrap();
        assert!(refused.to_string().contains("not sent"), "{refused}");
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        assert!(call().run().await.is_ok());
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }
}
