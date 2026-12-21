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
pub(super) struct SlowRoutes(std::sync::Mutex<HashMap<String, Instant>>);

impl SlowRoutes {
    fn with<T>(&self, run: impl FnOnce(&mut HashMap<String, Instant>) -> T) -> T {
        run(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
    fn mark(&self, route: &str) {
        self.with(|slow| slow.insert(route.to_owned(), Instant::now()));
    }
    /// How long to wait for a route now. `None` passes it over.
    fn wait(&self, route: &str, healthy: Duration) -> Option<Duration> {
        self.with(|slow| match slow.get_mut(route) {
            None => Some(healthy),
            Some(tried) if tried.elapsed() < RETRY_AFTER => None,
            Some(tried) => {
                *tried = Instant::now();
                Some(RETRY_WAIT)
            }
        })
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
        Ok(self.discover(query, route_filter, None).await.0)
    }

    /// Matching tools in route order, and the routes that could not list theirs.
    pub(crate) async fn discover(
        self: &Arc<Self>,
        query: &str,
        route_filter: Option<&str>,
        allowed: Option<&BTreeSet<String>>,
    ) -> (Vec<NamespacedTool>, Vec<String>) {
        let mut routes: Vec<String> = match route_filter {
            Some(r) => vec![r.to_owned()],
            None => self.config.read().await.routes.keys().cloned().collect(),
        };
        routes.retain(|r| allowed.is_none_or(|a| a.contains(r)));
        let listings: Vec<_> = futures_util::stream::iter(routes)
            .map(|route| async move {
                let tools = self.list_within(&route, ROUTE_WAIT).await;
                (route, tools)
            })
            .buffered(PARALLEL_ROUTES)
            .collect()
            .await;
        let needle = query.to_ascii_lowercase();
        let mut matches = Vec::new();
        let mut unavailable = Vec::new();
        for (route, tools) in listings {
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

    async fn list_within(
        self: &Arc<Self>,
        route: &str,
        wait: Duration,
    ) -> Option<Vec<NamespacedTool>> {
        let wait = self.slow_routes.wait(route, wait)?;
        let (router, name) = (Arc::clone(self), route.to_owned());
        let listing = tokio::spawn(async move {
            let tools = router.list_tools(&name).await;
            if tools.is_ok() {
                router.slow_routes.with(|slow| slow.remove(&name));
            } else {
                router.slow_routes.mark(&name);
            }
            tools
        });
        match tokio::time::timeout(wait, listing).await {
            Ok(done) => done.ok()?.ok(),
            Err(_) => {
                self.slow_routes.mark(route);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[tokio::test]
    async fn a_slow_route_is_passed_over_then_found_once_it_starts() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_root(tmp.path().to_owned(), None);
        paths.ensure_dirs().unwrap();
        let fixture = include_str!("../../../tests/fixtures/mcp.py");
        let mut config = String::new();
        for (route, delay) in [("quick", "0"), ("slow", "1"), ("broken", "1); exit(1")] {
            let script = tmp.path().join(format!("{route}.py"));
            std::fs::write(
                &script,
                format!("import time\ntime.sleep({delay})\n{fixture}"),
            )
            .unwrap();
            config += &format!(
                "[routes.{route}]\nkind=\"stdio\"\ncommand=\"python3\"\nargs=[\"{}\",\"{route}\",\"{}\"]\nlifecycle=\"keep-alive\"\n",
                script.display(),
                tmp.path().join("trace").display()
            );
        }
        std::fs::write(&paths.config_file, config).unwrap();
        let router = McpRouter::new(paths, MasterKey::generate().unwrap()).unwrap();
        assert!(
            router
                .list_within("slow", Duration::from_millis(100))
                .await
                .is_none()
        );
        // Passed over while it starts, without hiding the route that works.
        let (tools, unavailable) = router.discover("", None, None).await;
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].route, "quick");
        assert_eq!(unavailable, ["broken", "slow"]);
        // A route that fails is not started again for every search.
        assert!(router.slow_routes.wait("broken", ROUTE_WAIT).is_none());
        router.slow_routes.with(|slow| slow.remove("broken"));
        // The abandoned start carries on and clears the mark itself.
        for _ in 0..100 {
            if router.slow_routes.with(|slow| slow.is_empty()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(router.discover("", None, None).await.0.len(), 2);
        router.shutdown().await;
    }
}
