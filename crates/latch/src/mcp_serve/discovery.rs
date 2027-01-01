//! What one client was last shown, and when that is fetched again.
use super::*;
use crate::pipe::mcp::session::SessionGrant;

#[derive(Default)]
pub(super) struct Published {
    pub(super) catalog: Option<Arc<Catalog>>,
    /// `None` once a call shows the catalog is out of date, or while a route is missing from it.
    pub(super) loaded_at: Option<Instant>,
    /// Kept for tools that go away, so one that returns changed is still noticed.
    seen: Arc<Seen>,
    /// Set while a reply that shows definitions is being written. Gives `seen` once it is.
    arriving: Option<Arriving>,
}

type Arriving = tokio::sync::watch::Receiver<Option<Arc<Seen>>>;

/// The catalog, and the definitions the client had received, as a request arrives. A call is
/// refused when the two differ, so it never runs against a definition the client has not read.
#[derive(Clone)]
pub(super) struct Shown {
    pub(super) catalog: Arc<Catalog>,
    pub(super) seen: Arc<Seen>,
    arriving: Option<Arriving>,
}

impl Published {
    /// Nothing fetched yet, for a client that has read `seen` from the last build.
    pub(super) fn resumed(seen: Seen) -> Self {
        Self {
            seen: Arc::new(seen),
            ..Self::default()
        }
    }

    pub(super) fn seen(&self) -> Seen {
        Seen::clone(&self.seen)
    }
}

impl Shown {
    pub(super) fn empty() -> Self {
        Self {
            catalog: Arc::default(),
            seen: Arc::default(),
            arriving: None,
        }
    }

    /// Waits for definitions that were on their way as the request arrived. The client may have
    /// read them already, or only a part.
    pub(super) async fn arrived(&mut self) {
        if let Some(mut arriving) = self.arriving.take()
            && let Ok(seen) = arriving.wait_for(Option::is_some).await
            && let Some(seen) = seen.as_ref()
        {
            self.seen = Arc::clone(seen);
        }
    }
}

impl Serve {
    pub(super) fn state(&self) -> std::sync::MutexGuard<'_, Published> {
        self.published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn published(&self) -> Option<Shown> {
        let state = self.state();
        Some(Shown {
            catalog: state.catalog.clone()?,
            seen: Arc::clone(&state.seen),
            arriving: state.arriving.clone(),
        })
    }

    /// Records what a reply showed, once all of it is written.
    pub(super) fn deliver(self: &Arc<Self>, shown: Seen) -> admission::Delivery {
        let serve = Arc::clone(self);
        Box::new(move || {
            let (arrived, arriving) = tokio::sync::watch::channel(None);
            serve.state().arriving = Some(arriving);
            Box::new(move || {
                let mut state = serve.state();
                Arc::make_mut(&mut state.seen).extend(shown);
                state.arriving = None;
                let _ = arrived.send(Some(Arc::clone(&state.seen)));
            })
        })
    }

    async fn fetch(&self) -> Result<Found, String> {
        fetch_all_visible_tools(
            &self.paths,
            self.local_router.as_ref(),
            &self.link,
            self.allowed_set.as_ref(),
            &self.repo_blocked,
        )
        .await
    }

    /// Fetches and publishes the catalog. Returns whether what it lists changed. On failure the
    /// last one stays: a call checked against it is checked again where it runs.
    pub(super) async fn renew(
        &self,
        layout: catalog::Layout,
        warned_old_daemon: &mut bool,
    ) -> Result<bool, String> {
        let (tools, unavailable) = self.fetch().await.inspect_err(|_| {
            self.state().loaded_at = None;
        })?;
        let unavailable = unavailable.unwrap_or_else(|| {
            if !std::mem::replace(warned_old_daemon, true) {
                eprintln!(
                    "latch: the running daemon is older than this client and does not pass on read-only or destructive hints. Run latch up --restart when idle."
                );
            }
            Vec::new()
        });
        let old = self.published().map(|shown| shown.catalog);
        let fresh = Catalog::renew(old.as_deref(), tools, unavailable, layout, &self.surface);
        report(old.as_deref(), &fresh);
        let relisted = old.is_some_and(|old| old.listed != fresh.listed);
        let mut state = self.state();
        state.loaded_at = fresh.unavailable.is_empty().then(Instant::now);
        state.catalog = Some(Arc::new(fresh));
        Ok(relisted)
    }

    /// Looks for routes that were still starting, and tells the client when one changes what
    /// is listed. It only looks: the client's next `tools/list` or search renews the catalog.
    pub(super) async fn announce_late_routes(self: Arc<Self>, out: mpsc::Sender<Out>) {
        loop {
            self.waiting.notified().await;
            for _ in 0..LATE_CHECKS {
                tokio::time::sleep(LATE_CHECK_EVERY).await;
                if self
                    .published()
                    .is_none_or(|s| s.catalog.unavailable.is_empty())
                {
                    break;
                }
                let Ok((tools, Some(missing))) = self.fetch().await else {
                    continue;
                };
                let Some(Shown { catalog: old, .. }) = self.published() else {
                    break;
                };
                let now = Catalog::renew(Some(&old), tools, missing, old.compact, &self.surface);
                if now.listed != old.listed {
                    if out.send((list_changed(), None)).await.is_err() {
                        return;
                    }
                    break;
                }
            }
        }
    }
}

pub(super) fn list_changed() -> Value {
    json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"})
}

/// A route that was still starting is looked for this often, for a minute, so the client
/// hears when it arrives.
const LATE_CHECK_EVERY: Duration = Duration::from_secs(5);
const LATE_CHECKS: u8 = 12;

/// How long a search trusts the last discovery. The router keeps its own cache as long.
const CATALOG_AGE: Duration = Duration::from_secs(60);

pub(super) fn stale(loaded_at: Option<Instant>) -> bool {
    loaded_at.is_none_or(|at| at.elapsed() > CATALOG_AGE)
}

/// Tells the operator what this session leaves out, once per change.
fn report(old: Option<&Catalog>, fresh: &Catalog) {
    if old.is_none_or(|old| old.hidden != fresh.hidden) {
        for (tool, why) in &fresh.hidden {
            eprintln!("latch: {tool} is hidden: {why}");
        }
    }
    if old.is_none_or(|old| old.unavailable != fresh.unavailable) {
        for route in &fresh.unavailable {
            eprintln!("latch: {route} did not list its tools");
        }
    }
}

type Found = (
    Vec<crate::pipe::mcp::NamespacedTool>,
    // Routes that did not answer. `None` from a daemon too old to say.
    Option<Vec<String>>,
);

async fn fetch_all_visible_tools(
    paths: &StatePaths,
    local_router: Option<&Arc<McpRouter>>,
    link: &SessionLink,
    allowed_set: Option<&BTreeSet<String>>,
    repo_blocked: &BTreeSet<String>,
) -> Result<Found, String> {
    let (mut tools, unavailable) = if let Some(router) = local_router {
        router.ensure_home().map_err(|e| e.to_string())?;
        let (tools, unavailable) = router
            .discover(
                "",
                None,
                allowed_set,
                link.grant().map(SessionGrant::lease_id),
            )
            .await;
        (tools, Some(unavailable))
    } else {
        // Use existing single-route IPC even with an older daemon. An empty scope
        // performs no discovery at all.
        let routes = match allowed_set {
            Some(allowed) => allowed.iter().cloned().map(Some).collect::<Vec<_>>(),
            None => vec![None],
        };
        let replies = futures_util::future::try_join_all(routes.into_iter().map(|route| async {
            let request = DataRequest::SearchTools {
                query: String::new(),
                route,
            };
            match link.data(paths, request).await {
                Ok(DataResponse::Tools { tools, unavailable }) => Ok((tools, unavailable)),
                Ok(DataResponse::Error { message, .. }) => Err(message),
                Ok(_) => Err("unexpected daemon response".to_owned()),
                Err(e) => Err(e.to_string()),
            }
        }))
        .await?;
        let mut tools = Vec::new();
        let mut unavailable = Some(Vec::new());
        for (found, missing) in replies {
            tools.extend(found);
            unavailable = unavailable.zip(missing).map(|(mut all, more)| {
                all.extend(more);
                all
            });
        }
        (tools, unavailable)
    };
    if let Some(allow) = allowed_set {
        tools.retain(|t| allow.contains(&t.route));
    }
    if !repo_blocked.is_empty() {
        tools.retain(|t| !is_repo_blocked_tool(repo_blocked, &t.wire_name, &t.tool));
    }
    Ok((tools, unavailable))
}
