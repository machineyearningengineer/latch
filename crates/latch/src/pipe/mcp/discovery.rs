//! Lists tools across routes at once, so one slow server does not hold up the rest.
use super::*;
use futures_util::StreamExt;

/// How long discovery waits for a route it has no trouble with yet. Its server keeps starting
/// in the background, and a later search picks it up.
const ROUTE_WAIT: Duration = Duration::from_secs(10);
/// A route that failed or ran out of time is tried again this often, and then only briefly
/// waited for, so it cannot slow every search.
const RETRY_AFTER: Duration = Duration::from_secs(30);
const RETRY_WAIT: Duration = Duration::from_secs(1);
const PARALLEL_ROUTES: usize = 8;

/// When each troubled route was last tried. A listing that succeeds removes its route.
#[derive(Default)]
pub(super) struct SlowRoutes(std::sync::Mutex<HashMap<CatalogKey, Instant>>);

impl SlowRoutes {
    fn with<T>(&self, run: impl FnOnce(&mut HashMap<CatalogKey, Instant>) -> T) -> T {
        run(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
    fn mark(&self, route: &CatalogKey) {
        self.with(|slow| slow.insert(route.clone(), Instant::now()));
    }
    /// How long to wait for a route now. `None` passes it over.
    fn wait(&self, route: &CatalogKey, healthy: Duration) -> Option<Duration> {
        self.with(|slow| match slow.get_mut(route) {
            None => Some(healthy),
            Some(tried) if tried.elapsed() < RETRY_AFTER => None,
            Some(tried) => {
                *tried = Instant::now();
                Some(RETRY_WAIT.min(healthy))
            }
        })
    }
    /// Forgets a session that has ended.
    fn end_session(&self, session: [u8; 16]) {
        self.with(|slow| slow.retain(|(_, owner), _| *owner != Some(session)));
    }
    pub(super) fn clear(&self) {
        self.with(HashMap::clear);
    }
}

impl McpRouter {
    /// Searches tools across routes using a query string.
    pub async fn search_tools(
        self: &Arc<Self>,
        query: &str,
        route_filter: Option<&str>,
    ) -> Result<Vec<NamespacedTool>, McpError> {
        Ok(self.discover(query, route_filter, None, None).await.0)
    }

    /// Matching tools in route order, and the routes that could not list theirs. A route's own
    /// server for `session` lists it where it has one.
    pub(crate) async fn discover(
        self: &Arc<Self>,
        query: &str,
        route_filter: Option<&str>,
        allowed: Option<&BTreeSet<String>>,
        session: Option<[u8; 16]>,
    ) -> (Vec<NamespacedTool>, Vec<String>) {
        self.discover_within(ROUTE_WAIT, query, route_filter, allowed, session)
            .await
    }

    async fn discover_within(
        self: &Arc<Self>,
        wait: Duration,
        query: &str,
        route_filter: Option<&str>,
        allowed: Option<&BTreeSet<String>>,
        session: Option<[u8; 16]>,
    ) -> (Vec<NamespacedTool>, Vec<String>) {
        let mut routes: Vec<CatalogKey> = {
            let routes = &self.config.read().await.routes;
            let key = |r: &str| {
                let own = routes.get(r).and_then(|cfg| cfg.listed_for(session));
                (r.to_owned(), own)
            };
            match route_filter {
                Some(r) => vec![key(r)],
                None => routes.keys().map(|r| key(r)).collect(),
            }
        };
        routes.retain(|(r, _)| allowed.is_none_or(|a| a.contains(r)));
        if let Some(own) = self.own_routes().await {
            routes.retain(|(r, _)| own.contains(r));
        }
        // One deadline for all of them, however many are slow.
        let deadline = Instant::now() + wait;
        let mut listings: Vec<_> = futures_util::stream::iter(routes.into_iter().enumerate())
            .map(|(at, route)| async move {
                let left = deadline.saturating_duration_since(Instant::now());
                let tools = self.list_within(&route, left).await;
                (at, route.0, tools)
            })
            .buffer_unordered(PARALLEL_ROUTES)
            .collect()
            .await;
        listings.sort_unstable_by_key(|(at, ..)| *at);
        let needle = query.to_ascii_lowercase();
        let mut matches = Vec::new();
        let mut unavailable = Vec::new();
        for (_, route, tools) in listings {
            let Some(tools) = tools else {
                unavailable.push(route);
                continue;
            };
            matches.extend(tools.into_iter().filter(|tool| {
                needle.is_empty()
                    || tool.wire_name.to_ascii_lowercase().contains(&needle)
                    || tool
                        .description
                        .as_deref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(&needle))
            }));
        }
        (matches, unavailable)
    }

    /// Forgets what was listed for a session that has ended.
    pub(super) async fn forget_listings(&self, session: [u8; 16]) {
        let mut catalog = self.catalog.lock().await;
        catalog.retain(|(_, owner), _| *owner != Some(session));
        self.slow_routes.end_session(session);
    }

    async fn list_within(
        self: &Arc<Self>,
        route: &CatalogKey,
        wait: Duration,
    ) -> Option<Vec<NamespacedTool>> {
        let wait = self.slow_routes.wait(route, wait)?;
        let (router, name) = (Arc::clone(self), route.clone());
        let mut listing = tokio::spawn(async move {
            let tools = router.list_tools_for(&name.0, name.1).await;
            if tools.is_ok() {
                router.slow_routes.with(|slow| slow.remove(&name));
            } else {
                router.slow_routes.mark(&name);
            }
            tools
        });
        if let Ok(done) = tokio::time::timeout(wait, &mut listing).await {
            return done.ok()?.ok();
        }
        self.slow_routes.mark(route);
        // It may have finished, and cleared its mark, just before it was marked again.
        if listing.is_finished() {
            let tools = listing.await.ok()?.ok()?;
            self.slow_routes.with(|slow| slow.remove(route));
            return Some(tools);
        }
        None
    }
}

#[cfg(test)]
#[path = "session_listing_tests.rs"]
mod session_listing_tests;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn router(dir: &std::path::Path, routes: &[(String, &str)]) -> Arc<McpRouter> {
        let paths = StatePaths::from_root(dir.to_owned(), None);
        paths.ensure_dirs().unwrap();
        let fixture = include_str!("../../../tests/fixtures/mcp.py");
        let mut config = String::new();
        for (route, delay) in routes {
            let script = dir.join(format!("{route}.py"));
            std::fs::write(
                &script,
                format!("import time\ntime.sleep({delay})\n{fixture}"),
            )
            .unwrap();
            config += &format!(
                "[routes.{route}]\nkind=\"stdio\"\ncommand=\"python3\"\nargs=[\"{}\",\"{route}\",\"{}\"]\nlifecycle=\"keep-alive\"\n",
                script.display(),
                dir.join("trace").display()
            );
        }
        std::fs::write(&paths.config_file, config).unwrap();
        McpRouter::new(paths, MasterKey::generate().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn many_slow_routes_share_one_wait() {
        let tmp = tempfile::tempdir().unwrap();
        let mut routes: Vec<_> = (0..9).map(|i| (format!("r{i}"), "30")).collect();
        routes.push(("s".into(), "0"));
        let router = router(tmp.path(), &routes);
        let wait = Duration::from_secs(2);
        let started = Instant::now();
        let (_, unavailable) = router.discover_within(wait, "", None, None, None).await;
        // Nine waits in turn would take 18 s; a busy machine may add seconds to the one.
        assert!(started.elapsed() < wait * 4, "{:?}", started.elapsed());
        assert!(unavailable.starts_with(&["r0".to_owned(), "r1".to_owned()]));
        assert!(unavailable.len() >= 9);
        let _ = tokio::time::timeout(Duration::from_millis(100), router.shutdown()).await;
    }

    #[tokio::test]
    async fn a_slow_route_is_passed_over_then_found_once_it_starts() {
        let tmp = tempfile::tempdir().unwrap();
        let routes = [("quick", "0"), ("slow", "1"), ("broken", "1); exit(1")];
        let router = router(tmp.path(), &routes.map(|(r, d)| (r.to_owned(), d)));
        assert!(
            router
                .list_within(&("slow".to_owned(), None), Duration::from_millis(100))
                .await
                .is_none()
        );
        // Passed over while it starts, without hiding the route that works.
        let (tools, unavailable) = router.discover("", None, None, None).await;
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].route, "quick");
        assert_eq!(unavailable, ["broken", "slow"]);
        // A route that fails is not started again for every search.
        assert!(
            router
                .slow_routes
                .wait(&("broken".to_owned(), None), ROUTE_WAIT)
                .is_none()
        );
        router
            .slow_routes
            .with(|slow| slow.remove(&("broken".to_owned(), None)));
        // The abandoned start carries on and clears the mark itself.
        for _ in 0..100 {
            if router.slow_routes.with(|slow| slow.is_empty()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(router.discover("", None, None, None).await.0.len(), 2);
        router.shutdown().await;
    }
}
