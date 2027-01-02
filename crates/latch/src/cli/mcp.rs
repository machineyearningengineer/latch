//! MCP CLI subcommands (`latch mcp list | call | serve`) and quiet table formatting.

use std::collections::HashSet;
use std::process::ExitCode;
use std::time::Duration;

use latch_kernel::brand;
use serde_json::Value;

use crate::action_card::ActionCard;
use crate::config::StatePaths;
use crate::custody::crypto::load_or_create_master_key;
use crate::custody::oauth::now_unix_ms;
use crate::custody::{AUTH_REQUIRED_EXIT_CODE, CustodyError};
use crate::daemon::ipc::{DataRequest, DataResponse, is_daemon_alive, send_data};
use crate::gate::{GATE_WAIT, format_gate_id};
use crate::home::link::{Reached, reach};

use crate::pipe::mcp::protocol::McpCallResult;
use crate::pipe::mcp::{McpError, McpRouter, NamespacedTool, RouteSummary};
use crate::store::Store;
use crate::store::m2::GateRow;
use crate::store::valid_agent;

/// Handles `latch mcp <list | call | serve>`.
pub async fn cmd_mcp(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!(
            "usage: {} mcp <list [server] [--schema] [--json] [--refresh] | call <server>.<tool> [--args '<json>'] [--json] | export [--include <route>]... | nanocode --servers <a,b> [--profile <name>] [--agent <name>] | serve [--servers <a,b>] [--profile <name>] [--agent <name>] [--compact] [--read-only] [--toolsets <a,b>]>",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    // Leads to home's daemon, if home is another machine.
    let reached = match sub {
        "serve" => reach(paths.clone(), None).await,
        "list" | "call" => {
            let named = args.get(1).filter(|arg| !arg.starts_with('-'));
            let route = named.and_then(|arg| arg.split("__").next()?.split('.').next());
            reach(paths.clone(), route).await
        }
        _ => Ok(Reached::here(paths.clone())),
    };
    let reached = match reached {
        Ok(reached) => reached,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    match sub {
        "list" => cmd_mcp_list(&reached, &args[1..]).await,
        "call" => cmd_mcp_call(&reached, &args[1..]).await,
        "export" => super::mcp_export::command(&paths, &args[1..]),
        "serve" | "nanocode" => {
            let mut compact = false;
            let mut read_only = false;
            let mut toolsets = None;
            let mut servers: Option<Vec<String>> = None;
            let mut profile: Option<String> = None;
            let mut agent: Option<String> = None;
            let rest = &args[1..];
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--compact" => compact = true,
                    "--read-only" if sub == "serve" => read_only = true,
                    query if sub == "serve" && query.starts_with('?') => {
                        for (key, value) in url::form_urlencoded::parse(&query.as_bytes()[1..]) {
                            match key.as_ref() {
                                "read_only" if value == "true" => read_only = true,
                                "read_only" if value == "false" => {}
                                "toolsets" if toolsets.is_none() => {
                                    toolsets = Some(value.into_owned())
                                }
                                _ => {
                                    eprintln!("error: expected ?read_only=true&toolsets=a,b");
                                    return ExitCode::from(2);
                                }
                            }
                        }
                    }
                    "--toolsets" if sub == "serve" && toolsets.is_none() => {
                        i += 1;
                        let Some(value) = rest.get(i) else {
                            return ExitCode::from(2);
                        };
                        toolsets = Some(value.clone());
                    }
                    "--servers" => {
                        i += 1;
                        let Some(raw) = rest.get(i) else {
                            eprintln!("error: --servers requires a comma-separated route list");
                            return ExitCode::from(2);
                        };
                        let list: Vec<String> = raw
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect();
                        servers = Some(list);
                    }
                    "--profile" => {
                        i += 1;
                        let Some(p) = rest.get(i) else {
                            eprintln!("error: --profile requires a profile name");
                            return ExitCode::from(2);
                        };
                        profile = Some(p.clone());
                    }
                    "--agent" => {
                        i += 1;
                        let Some(name) = rest.get(i).filter(|name| valid_agent(name)) else {
                            eprintln!(
                                "error: --agent requires a name of letters, digits, '.', '_' or '-', at most 64"
                            );
                            return ExitCode::from(2);
                        };
                        agent = Some(name.clone());
                    }
                    other => {
                        eprintln!("error: unexpected argument '{other}'");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            if sub == "nanocode" {
                let Some(routes) = servers.filter(|v| {
                    !v.is_empty() && v.iter().all(|r| latch_kernel::RouteKey::parse(r).is_ok())
                }) else {
                    eprintln!("error: nanocode requires --servers with valid route names");
                    return ExitCode::from(2);
                };
                let mut arguments = vec![
                    "mcp".to_owned(),
                    "serve".to_owned(),
                    "--compact".to_owned(),
                    "--servers".to_owned(),
                    routes.join(","),
                ];
                if let Some(name) = profile {
                    arguments.extend(["--profile".to_owned(), name]);
                }
                if let Some(name) = agent {
                    arguments.extend(["--agent".to_owned(), name]);
                }
                let config = serde_json::json!({"mcpServers":{"latch":{"type":"stdio","command":brand::APP_NAME,"args":arguments}}});
                println!("{config}");
                return ExitCode::SUCCESS;
            }
            if let Some(raw) = toolsets {
                let list: Vec<_> = raw.split(',').map(str::trim).map(str::to_owned).collect();
                if list
                    .iter()
                    .any(|r| latch_kernel::RouteKey::parse(r).is_err())
                {
                    eprintln!("error: invalid toolset");
                    return ExitCode::from(2);
                }
                if let Some(routes) = &mut servers {
                    routes.retain(|r| list.contains(r));
                } else {
                    servers = Some(list);
                }
            }
            for why in reached.notes() {
                eprintln!("latch: {why}");
            }
            let own = reached.here.clone().map(|here| (here, reached.own.clone()));
            let paths = reached.paths.clone();
            let served =
                crate::mcp_serve::serve(paths, own, compact, servers, profile, read_only, agent);
            let served = served.await;
            match served {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("error: unknown mcp subcommand '{other}'");
            ExitCode::from(2)
        }
    }
}

async fn cmd_mcp_list(reached: &Reached, args: &[String]) -> ExitCode {
    let mut server: Option<&str> = None;
    let mut show_schema = false;
    let mut as_json = false;
    let mut refresh = false;

    for arg in args {
        match arg.as_str() {
            "--schema" => show_schema = true,
            "--json" => as_json = true,
            "--refresh" => refresh = true,
            other if !other.starts_with('-') && server.is_none() => server = Some(other),
            other => {
                eprintln!("error: unexpected argument '{other}'");
                return ExitCode::from(2);
            }
        }
    }

    if let Some(route) = server {
        let paths = match used_at(reached, route) {
            Ok(paths) => paths,
            Err(failed) => return failed,
        };
        // Drop the cached `on-demand` tool list so this listing relaunches the server.
        if refresh && latch_kernel::RouteKey::parse(route).is_ok() {
            let _ =
                std::fs::remove_file(paths.stdio_tool_cache_dir().join(format!("{route}.json")));
        }
        match fetch_tools_via_daemon_or_local(paths, route, refresh).await {
            Ok(tools) => {
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&tools).unwrap_or_else(|_| "[]".to_owned())
                    );
                } else {
                    print_tool_table(&tools, show_schema);
                }
                ExitCode::SUCCESS
            }
            Err((code, msg)) => {
                eprintln!("error: {msg}");
                ExitCode::from(code)
            }
        }
    } else {
        match fetch_all_routes(reached).await {
            Ok(routes) => {
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&routes).unwrap_or_else(|_| "[]".to_owned())
                    );
                } else {
                    print_route_table(&routes);
                }
                for why in reached.notes() {
                    eprintln!("latch: {why}");
                }
                ExitCode::from(u8::from(reached.down.is_some()))
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                ExitCode::from(1)
            }
        }
    }
}

async fn cmd_mcp_call(reached: &Reached, args: &[String]) -> ExitCode {
    let Some(target) = args.first() else {
        eprintln!(
            "usage: {} mcp call <server>.<tool> [--args '<json>'] [--json]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };

    let wire = latch_kernel::ToolId::parse_wire(target);
    let (route, tool) = if let Ok(id) = &wire {
        (id.route().as_str(), id.tool().as_str())
    } else if let Some((r, t)) = target.split_once('.') {
        (r, t)
    } else {
        eprintln!("error: expected '<server>.<tool>' or '<server>__<tool>', got '{target}'");
        return ExitCode::from(2);
    };

    let mut raw_args: Option<&str> = None;
    let mut as_json = false;
    let mut idx = 1;
    while idx < args.len() {
        match args[idx].as_str() {
            "--args" => {
                idx += 1;
                if let Some(v) = args.get(idx) {
                    raw_args = Some(v.as_str());
                } else {
                    eprintln!("error: --args requires a JSON object value");
                    return ExitCode::from(2);
                }
            }
            "--json" => as_json = true,
            other => {
                eprintln!("error: unexpected argument '{other}'");
                return ExitCode::from(2);
            }
        }
        idx += 1;
    }

    let arguments: Value = match raw_args {
        Some(raw) => match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: invalid JSON for --args: {e}");
                return ExitCode::from(2);
            }
        },
        None => serde_json::json!({}),
    };

    let paths = match used_at(reached, route) {
        Ok(paths) => paths,
        Err(failed) => return failed,
    };
    match call_tool_via_daemon_or_local(paths, route, tool, arguments).await {
        Ok(res) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                print_call_result(&res);
            }
            if res.is_error {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err((code, msg)) => {
            eprintln!("error: {msg}");
            ExitCode::from(code)
        }
    }
}

/// Where `route` is used. Says so if the one here is not.
fn used_at<'a>(reached: &'a Reached, route: &str) -> Result<&'a StatePaths, ExitCode> {
    if reached.own.taken.contains(route) {
        eprintln!("latch: {}", crate::store::home::taken(route));
    }
    reached.at(route).map_err(|why| {
        eprintln!("error: {why}");
        ExitCode::from(1)
    })
}

/// Home's routes, and this machine's own.
async fn fetch_all_routes(reached: &Reached) -> Result<Vec<RouteSummary>, String> {
    let mut routes = match reached.down {
        Some(_) => Vec::new(),
        None => fetch_routes_via_daemon_or_local(&reached.paths).await?,
    };
    if let Some(here) = &reached.here
        && !reached.own.routes.is_empty()
    {
        let mut own = fetch_routes_via_daemon_or_local(here).await?;
        own.retain(|r| reached.own.routes.contains(&r.route));
        own.iter_mut().for_each(|r| r.own = true);
        routes.append(&mut own);
    }
    Ok(routes)
}

pub async fn fetch_routes_via_daemon_or_local(
    paths: &StatePaths,
) -> Result<Vec<RouteSummary>, String> {
    if is_daemon_alive(&paths.data_sock).await {
        return match send_data(&paths.data_sock, &DataRequest::ListRoutes)
            .await
            .map_err(|e| e.to_string())?
        {
            DataResponse::Routes { routes } => Ok(routes),
            DataResponse::Error { message, .. } => Err(message),
            _ => Err("unexpected daemon response".to_owned()),
        };
    }
    let key = load_or_create_master_key(&paths.root, paths.master_key_override.as_deref())
        .map_err(|e| e.to_string())?;
    let router = McpRouter::new(paths.clone(), key).map_err(|e| e.to_string())?;
    let res = router.list_routes().await.map_err(|e| e.to_string());
    router.shutdown().await;
    res
}

pub(crate) async fn fetch_tools_via_daemon_or_local(
    paths: &StatePaths,
    route: &str,
    refresh: bool,
) -> Result<Vec<NamespacedTool>, (u8, String)> {
    if is_daemon_alive(&paths.data_sock).await {
        return match send_data(
            &paths.data_sock,
            &DataRequest::ListTools {
                refresh,
                route: route.to_owned(),
            },
        )
        .await
        .map_err(|e| (1u8, e.to_string()))?
        {
            DataResponse::Tools { tools, .. } => Ok(tools),
            DataResponse::Error { code, message } => {
                let exit = if code == "auth_required" {
                    AUTH_REQUIRED_EXIT_CODE
                } else {
                    1
                };
                Err((exit, message))
            }
            _ => Err((1, "unexpected daemon response".to_owned())),
        };
    }

    let key = load_or_create_master_key(&paths.root, paths.master_key_override.as_deref())
        .map_err(|e| (1u8, e.to_string()))?;
    let router = McpRouter::new(paths.clone(), key).map_err(|e| (1u8, e.to_string()))?;
    one_shot(&router, router.list_tools(route)).await
}

async fn call_tool_via_daemon_or_local(
    paths: &StatePaths,
    route: &str,
    tool: &str,
    arguments: Value,
) -> Result<McpCallResult, (u8, String)> {
    let acp_session = std::env::var("ACP_SESSION_TAG").ok();
    if is_daemon_alive(&paths.data_sock).await {
        let request = DataRequest::CallTool {
            listed_as: None,
            selection: None,
            acp_session,
            route: route.to_owned(),
            tool: tool.to_owned(),
            arguments,
        };
        let call = send_data(&paths.data_sock, &request);
        let reply = tokio::select! {
            reply = call => reply,
            () = announce_new_gate(paths, route) => unreachable!("announce_new_gate never returns"),
        };
        let reply = match reply {
            // The daemon may have run the call: report that as the result, never as a failure.
            Err(e) if e.after_send() => {
                return Ok(McpCallResult::outcome_unknown(&e.to_string()));
            }
            other => other,
        };
        let mut reply = reply.map_err(|e| (1u8, e.to_string()))?;
        if !crate::store::home::leads_away(&paths.data_sock) {
            reply = crate::daemon::remote::for_own(reply);
        }
        return match reply {
            DataResponse::CallResult { result } => Ok(result),
            DataResponse::Error { code, message } => {
                let exit = if code == "auth_required" {
                    AUTH_REQUIRED_EXIT_CODE
                } else {
                    1
                };
                Err((exit, message))
            }
            _ => Err((1, "unexpected daemon response".to_owned())),
        };
    }

    let key = load_or_create_master_key(&paths.root, paths.master_key_override.as_deref())
        .map_err(|e| (1u8, e.to_string()))?;
    let router = McpRouter::new(paths.clone(), key).map_err(|e| (1u8, e.to_string()))?;
    let call = router.call_with_context(route, tool, arguments, acp_session.as_deref(), None);
    one_shot(&router, call).await
}

/// A terminal hangup can end latch while its server keeps running on macOS.
/// Drop the outstanding request before shutdown so it releases its process slot.
async fn one_shot<T>(
    router: &McpRouter,
    request: impl Future<Output = Result<T, McpError>>,
) -> Result<T, (u8, String)> {
    let hangup = tokio::signal::unix::SignalKind::hangup();
    let mut signal = crate::process::unless_ignored(hangup).map_err(|e| (1, e.to_string()))?;
    let result = tokio::select! {
        reply = request => Some(reply),
        () = crate::process::received(&mut signal) => None,
    };
    router.shutdown().await;
    match result {
        Some(reply) => reply.map_err(mcp_err_to_exit),
        None => {
            latch_disclaim::die_of(hangup.as_raw_value());
            Err((1, "terminal closed".to_owned()))
        }
    }
}

/// Tells the operator, once, how to approve a gate this call opens on `route`.
/// A gated call otherwise waits in silence until `GATE_WAIT` runs out. Never returns.
async fn announce_new_gate(paths: &StatePaths, route: &str) {
    let pending = |store: &Store| -> Vec<GateRow> {
        store
            .list_pending_gates(now_unix_ms(), 200)
            .unwrap_or_default()
            .into_iter()
            .filter(|g| g.route == route)
            .collect()
    };
    let Ok(store) = Store::open(&paths.db_file) else {
        return std::future::pending().await;
    };
    let before: HashSet<[u8; 16]> = pending(&store).iter().map(|g| g.id).collect();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        tick.tick().await;
        if let Some(gate) = pending(&store)
            .into_iter()
            .find(|g| !before.contains(&g.id))
        {
            let card = ActionCard::decode_storage(&gate.display_summary);
            let id = format_gate_id(gate.id);
            eprintln!(
                "waiting for approval ({}s): {}\n  approve: {} gate {id}\n  deny:    {} gate {id} --deny",
                GATE_WAIT.as_secs(),
                card.headline,
                brand::APP_NAME,
                brand::APP_NAME,
            );
            return std::future::pending().await;
        }
    }
}

fn mcp_err_to_exit(err: McpError) -> (u8, String) {
    let code = match &err {
        McpError::Unauthorized | McpError::Custody(CustodyError::AuthRequired { .. }) => {
            AUTH_REQUIRED_EXIT_CODE
        }
        _ => 1,
    };
    (code, err.to_string())
}

pub fn print_route_table(routes: &[RouteSummary]) {
    if routes.is_empty() {
        println!(
            "no routes configured (run `{} import mcporter`)",
            brand::APP_NAME
        );
        return;
    }
    for r in routes {
        let note = if r.own {
            "  on this machine"
        } else if !r.has_token {
            "  auth required"
        } else if r.blocked_tools > 0 {
            "  filtered"
        } else {
            ""
        };
        println!("{:<22} {:<8} {:<10}{note}", r.route, r.kind, r.lifecycle);
    }
}

fn print_tool_table(tools: &[NamespacedTool], show_schema: bool) {
    for t in tools {
        let desc = t
            .description
            .as_deref()
            .and_then(|d| d.lines().next())
            .unwrap_or_default();
        if desc.is_empty() {
            println!("{}", t.tool);
        } else {
            println!("{:<36} {desc}", t.tool);
        }
        if show_schema && let Ok(pretty) = serde_json::to_string_pretty(&t.input_schema) {
            println!("{pretty}");
        }
    }
}

fn print_call_result(res: &McpCallResult) {
    if let Some(items) = res.content.as_array() {
        for item in items {
            if let Some(text) = item.get("text").and_then(Value::as_str) {
                println!("{text}");
            } else {
                println!("{}", serde_json::to_string_pretty(item).unwrap_or_default());
            }
        }
    } else if !res.content.is_null() {
        println!(
            "{}",
            serde_json::to_string_pretty(&res.content).unwrap_or_default()
        );
    }
}
