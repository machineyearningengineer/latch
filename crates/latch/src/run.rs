//! Scoped child execution (`latch run`) with ephemeral HTTP pipe fallback and `OSC 7577` resume.

use std::collections::BTreeSet;
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::process::ExitStatusExt as _;
use std::path::PathBuf;
use std::process::{ExitCode, ExitStatus};
use std::time::Duration;

use latch_kernel::{
    CanonicalPath, CurrencyCode, HttpMethod, MethodMatcher, Policy, PolicyLayer, PolicyRule,
    RouteKey, RouteMatcher, RuleMatcher, ToolId, ToolName, Verdict, brand, ensure_currency_matches,
};
use tokio::sync::watch;

use crate::config::{StatePaths, UserConfig};
use crate::custody::crypto::load_or_create_master_key;
use crate::daemon::ipc::{CtlRequest, CtlResponse, is_daemon_alive, send_ctl};
use crate::pipe::http_proxy::{HttpProxyState, MintLeaseRequest, bind_http_proxy};
use crate::pipe::tunnel::load_sealed_hub_session;
use crate::presets::PresetRegistry;
use crate::process::{Ended, scoped_run_command, wait_through_signals};
use crate::store::Store;
use crate::trust::{RepoManifest, compose_narrowing_scopes, verify_repo_if_present};

const DEFAULT_RUN_TTL_MS: u64 = 4 * 60 * 60 * 1000; // 4 hours

/// Longest `latch run` waits for the daemon to say that the lease ended.
const REVOKE_WAIT: Duration = Duration::from_secs(5);

/// Parsed options for `latch run`.
#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    pub hub: Option<String>,
    pub profile: Option<String>,
    pub grant_file: Option<PathBuf>,
    pub holder_key_file: Option<PathBuf>,
    pub shred_grant: bool,
    pub routes: Vec<String>,
    pub budget_micros: Option<u64>,
    pub budget_currency: Option<CurrencyCode>,
    pub needs: Vec<String>,
    pub gate_paths: Vec<String>,
    pub allow_unpriced: bool,
    pub command: Vec<String>,
}

/// Executes `opts.command` inside a scoped, zero-secret lease environment.
pub async fn execute_run(paths: &StatePaths, opts: RunOptions) -> Result<ExitCode, String> {
    crate::process::ensure_not_inside_lease().map_err(|e| e.to_string())?;
    if opts.command.is_empty() {
        return Err(format!(
            "usage: {} run [--profile <name>] [--hub <alias>] [--budget <amount>] [--route <r>] [--need <ENV>] [--gate '<METHOD> <path>'] [--allow-unpriced] -- <cmd> [args...]",
            brand::APP_NAME
        ));
    }

    paths.ensure_dirs().map_err(|e| e.to_string())?;
    // An ephemeral proxy has no daemon to identify the runner to an
    // operator command. Leave a process-bound marker while this run is live.
    let _runner =
        crate::process::RunnerLock::acquire(&paths.lock_dir).map_err(|e| e.to_string())?;
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;

    // 1. Verify repo latch.toml (if present) via TOFU `repo_trust` — fails closed if untrusted.
    let trusted_repo = {
        let store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
        verify_repo_if_present(&store, &cwd).map_err(|e| e.to_string())?
    };

    let user_cfg = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    let presets = PresetRegistry::load(
        Some(&paths.root.join("presets")),
        trusted_repo
            .as_ref()
            .map(|r| {
                PathBuf::from(&r.canonical_repo_path)
                    .join(brand::CONFIG_DIR)
                    .join("presets")
            })
            .as_deref(),
    );

    // 2. Monotonically compose `[scopes]` ∩ `--profile` ∩ trusted repo manifest ∩ CLI flags.
    let mut scope_layers: Vec<&RepoManifest> = user_cfg.matching_scopes(&cwd);
    if let Some(profile_name) = opts.profile.as_deref() {
        let profile = user_cfg.require_profile(profile_name)?;
        if profile.has_tool_surface() {
            return Err(format!(
                "profile '{profile_name}' limits MCP tools, which only `{} mcp serve` can enforce",
                brand::APP_NAME
            ));
        }
        scope_layers.push(profile);
    }
    if let Some(repo) = &trusted_repo {
        scope_layers.push(&repo.manifest);
    }
    let composed = compose_narrowing_scopes(&scope_layers, opts.hub.as_deref())?;

    let (target_hub, ephemeral_grant_session, hub_routes): (
        String,
        Option<crate::pipe::tunnel::PairedHubSession>,
        Vec<String>,
    ) = if let Some(grant_path) = opts.grant_file.as_deref() {
        let grant = crate::grant_bundle::load_grant_from_file(grant_path, opts.shred_grant)?;
        let sess =
            grant.into_paired_session("grant".to_owned(), opts.holder_key_file.as_deref())?;
        let routes = sess.routes.clone();
        ("grant".to_owned(), Some(sess), routes)
    } else {
        let target_hub = composed.hub.clone().unwrap_or_else(|| "local".to_owned());
        let hub_routes: Vec<String> = if target_hub != "local" {
            let mk = load_or_create_master_key(&paths.root, paths.master_key_override.as_deref())
                .map_err(|e| e.to_string())?;
            let sess = load_sealed_hub_session(&paths.root, &mk, &target_hub)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| {
                    format!(
                        "hub '{target_hub}' is not paired (run `{} up <code>@<host> --alias {target_hub}`)",
                        brand::APP_NAME
                    )
                })?;
            sess.routes
        } else {
            Vec::new()
        };
        (target_hub, None, hub_routes)
    };

    let mut effective_routes: Vec<String> = if !opts.routes.is_empty() {
        opts.routes.clone()
    } else if let Some(scoped_routes) = &composed.routes {
        scoped_routes.clone()
    } else if target_hub != "local" {
        hub_routes
    } else if !user_cfg.defaults.routes.is_empty() {
        user_cfg
            .defaults
            .routes
            .iter()
            .filter(|r| user_cfg.routes.contains_key(*r))
            .cloned()
            .collect()
    } else {
        user_cfg.routes.keys().cloned().collect()
    };

    if let Some(scoped_routes) = &composed.routes {
        effective_routes.retain(|r| scoped_routes.contains(r));
    }
    if effective_routes.is_empty() && (!opts.routes.is_empty() || composed.routes.is_some()) {
        return Err(
            "no allowed routes after intersecting scopes, profile, repo manifest, and --route flags"
                .to_owned(),
        );
    }

    let mut route_keys = Vec::new();
    for r in &effective_routes {
        let rk = RouteKey::parse(r).map_err(|e| format!("invalid route '{r}': {e}"))?;
        route_keys.push(rk);
    }

    let pricing_currency =
        CurrencyCode::parse(&presets.pricing.currency).unwrap_or_else(|_| CurrencyCode::usd());
    ensure_currency_matches(opts.budget_currency.as_ref(), &pricing_currency)
        .map_err(|e| e.to_string())?;
    ensure_currency_matches(composed.currency.as_ref(), &pricing_currency)
        .map_err(|e| e.to_string())?;

    let repo_budget = trusted_repo
        .as_ref()
        .and_then(|r| r.manifest.effective_budget_micros());
    let effective_budget = match (opts.budget_micros, composed.budget_micros) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let mut needs: BTreeSet<String> = opts.needs.iter().cloned().collect();
    needs.extend(composed.require_env);
    let mut gate_specs = opts.gate_paths.clone();
    gate_specs.extend(composed.gate_paths);
    let repo_blocked_tools: Vec<String> = composed.blocked_tools.into_iter().collect();
    let allow_unpriced = opts.allow_unpriced;

    let policy = build_http_policy(
        &route_keys,
        &gate_specs,
        &repo_blocked_tools,
        &needs,
        effective_budget,
        allow_unpriced,
    )?;

    // 3. Mint lease on running daemon (ctl.sock) OR spin up an ephemeral in-process HTTP pipe.
    let (lease_id, token, http_addr, ephemeral_guard) = if ephemeral_grant_session.is_none()
        && is_daemon_alive(&paths.data_sock).await
        && std::env::var_os(brand::LEASE_ENV).is_none()
    {
        match send_ctl(
            &paths.ctl_sock,
            &CtlRequest::MintLease {
                routes: effective_routes.clone(),
                hub_alias: Some(target_hub.clone()),
                budget_micros: effective_budget,
                ttl_ms: DEFAULT_RUN_TTL_MS,
                needs: needs.iter().cloned().collect(),
                gate_paths: gate_specs.clone(),
                blocked_tools: repo_blocked_tools.clone(),
                allow_unpriced,
                repo_scope: trusted_repo.as_ref().map(|r| r.canonical_repo_path.clone()),
                repo_budget_micros: repo_budget,
            },
        )
        .await
        {
            Ok(CtlResponse::LeaseMinted {
                lease_id,
                token,
                http_addr,
            }) => (lease_id, token, http_addr, None),
            _ => {
                start_ephemeral_proxy(
                    paths,
                    route_keys,
                    target_hub.clone(),
                    None,
                    policy,
                    effective_budget,
                    needs,
                    trusted_repo
                        .as_ref()
                        .map(|r| r.canonical_repo_path.as_bytes().to_vec()),
                    repo_budget,
                )
                .await?
            }
        }
    } else {
        start_ephemeral_proxy(
            paths,
            route_keys,
            target_hub.clone(),
            ephemeral_grant_session,
            policy,
            effective_budget,
            needs,
            trusted_repo
                .as_ref()
                .map(|r| r.canonical_repo_path.as_bytes().to_vec()),
            repo_budget,
        )
        .await?
    };

    // 4. Emit token-MAC'd OSC 7577 resume sequence (never includes raw secrets; token stripped from child).
    if let Some(osc_tok) = std::env::var_os(brand::OSC7577_TOKEN_ENV) {
        let osc_str = osc_tok.to_string_lossy();
        let pid = std::process::id();
        let seq = format_osc7577_resume(&osc_str, &lease_id, pid);
        let _ = write!(std::io::stderr(), "{seq}");
    }

    // 5. Build zero-secret child env: ONLY capability proxy base URLs + harmless placeholder key.
    let mut extra_env: Vec<(String, String)> = Vec::new();
    let app_upper = brand::APP_NAME.to_ascii_uppercase();
    extra_env.push((
        format!("{app_upper}_HTTP_URL"),
        format!("http://{http_addr}"),
    ));

    for route in &effective_routes {
        let proxy_base = format!("http://{http_addr}/l/{token}/up/{target_hub}/{route}");
        let route_env_prefix = route.to_ascii_uppercase().replace('-', "_");
        extra_env.push((format!("{route_env_prefix}_BASE_URL"), proxy_base.clone()));
        if let Some(preset) = presets.provider(route) {
            if !preset.base_url_env.is_empty() {
                extra_env.push((preset.base_url_env.clone(), proxy_base));
            }
            if !preset.api_key_env.is_empty() {
                extra_env.push((
                    preset.api_key_env.clone(),
                    format!("{}-lease-scoped", brand::APP_NAME),
                ));
            }
        }
    }

    let mut cmd =
        scoped_run_command(&opts.command[0], &token, extra_env).map_err(|e| e.to_string())?;
    cmd.args(&opts.command[1..]);

    let ended = match tokio::process::Command::from(cmd).spawn() {
        Ok(mut child) => wait_through_signals(&mut child).await,
        Err(e) => Err(e),
    };

    // 6. Auto-revoke lease / shut down ephemeral proxy once the wait is over, or if the command
    // never started. A daemon that is stuck has the request by then, and cannot keep latch here.
    let revoke = async {
        if let Some((shutdown_tx, handle)) = ephemeral_guard {
            let _ = shutdown_tx.send(true);
            let _ = handle.await;
        } else {
            let _ = send_ctl(&paths.ctl_sock, &CtlRequest::Revoke { target: lease_id }).await;
        }
    };
    let _ = tokio::time::timeout(REVOKE_WAIT, revoke).await;

    let status = match ended.map_err(|e| format!("failed running '{}': {e}", opts.command[0]))? {
        Ended::Command(status) => status,
        Ended::Signal(kind) => {
            latch_disclaim::die_of(kind.as_raw_value());
            ExitStatus::from_raw(kind.as_raw_value())
        }
    };
    // A command that another signal ended reports 128 plus its number, as from a shell.
    let code = status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(1);
    Ok(ExitCode::from(code))
}

/// Builds an HTTP policy from allowed routes, optional `gate_paths`, and `blocked_tools`.
pub fn build_http_policy(
    routes: &[RouteKey],
    gate_paths: &[String],
    blocked_tools: &[String],
    needs: &BTreeSet<String>,
    budget_micros: Option<u64>,
    allow_unpriced: bool,
) -> Result<Policy, String> {
    let root_path = CanonicalPath::parse("/").map_err(|e| e.to_string())?;
    let mut rules = Vec::new();

    for r in routes {
        rules.push(PolicyRule {
            matcher: RuleMatcher::Http {
                route: RouteMatcher::Exact(r.clone()),
                methods: MethodMatcher::Any,
                path_prefix: root_path.clone(),
            },
            verdict: Verdict::Allow,
        });
    }

    for spec in gate_paths {
        let (m_raw, p_raw) = spec
            .split_once(' ')
            .ok_or_else(|| format!("gate spec must be '<METHOD> <path>', got '{spec}'"))?;
        let method = HttpMethod::parse(m_raw).map_err(|e| e.to_string())?;
        // Policy reads `/b/%61dmin` as `/b/admin`. Gates name paths in plain
        // characters, so what is gated is what is written.
        if p_raw.contains('%') {
            return Err(format!("gate path must not contain '%', got '{spec}'"));
        }
        let path_prefix = CanonicalPath::parse(p_raw.trim()).map_err(|e| e.to_string())?;
        rules.push(PolicyRule {
            matcher: RuleMatcher::Http {
                route: RouteMatcher::Any,
                methods: MethodMatcher::OneOf(BTreeSet::from([method])),
                path_prefix,
            },
            verdict: Verdict::Gate,
        });
    }

    let mut blocked_set = BTreeSet::new();
    for entry in blocked_tools {
        // A tool name may contain `__`, so an entry can read both as a wire name
        // and as a bare tool. Block both readings.
        if let Ok(tid) = ToolId::parse_wire(entry) {
            blocked_set.insert(tid);
        }
        if let Ok(tool_name) = ToolName::parse(entry) {
            for r in routes {
                blocked_set.insert(ToolId::new(r.clone(), tool_name.clone()));
            }
        }
    }

    Ok(Policy::from_layer(PolicyLayer {
        rules,
        blocked_tools: blocked_set,
        needs: needs.clone(),
        max_budget_micros: budget_micros,
        allow_unpriced,
        argument_rules: BTreeSet::new(),
    }))
}

/// Formats a token-MAC'd OSC 7577 resume sequence bound to lease ID and PID (zero secrets).
#[must_use]
pub fn format_osc7577_resume(osc_token: &str, lease_id: &str, pid: u32) -> String {
    let payload = format!("cmd={} resume {lease_id};pid={pid}", brand::APP_NAME);
    let mac = blake3::keyed_hash(
        blake3::hash(osc_token.as_bytes()).as_bytes(),
        payload.as_bytes(),
    );
    format!("\x1b]7577;{payload};mac={}\x07", mac.to_hex())
}

type EphemeralGuard = Option<(watch::Sender<bool>, tokio::task::JoinHandle<()>)>;

#[allow(clippy::too_many_arguments)]
async fn start_ephemeral_proxy(
    paths: &StatePaths,
    route_keys: Vec<RouteKey>,
    hub_alias: String,
    ephemeral_hub_session: Option<crate::pipe::tunnel::PairedHubSession>,
    policy: Policy,
    budget_micros: Option<u64>,
    needs: BTreeSet<String>,
    repo_scope_id: Option<Vec<u8>>,
    repo_budget_micros: Option<u64>,
) -> Result<(String, String, String, EphemeralGuard), String> {
    let master_key = if ephemeral_hub_session.is_some() {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| format!("rng failed: {e}"))?;
        crate::custody::crypto::MasterKey::from_bytes(raw)
    } else {
        load_or_create_master_key(&paths.root, paths.master_key_override.as_deref())
            .map_err(|e| e.to_string())?
    };
    let state = HttpProxyState::new(paths.clone(), master_key)?;
    let minted = state.mint_lease(MintLeaseRequest {
        routes: route_keys,
        hub_alias: Some(hub_alias),
        ephemeral_hub_session,
        policy,
        budget_micros,
        ttl_ms: DEFAULT_RUN_TTL_MS,
        needs,
        repo_scope_id,
        repo_budget_micros,
        gate_wait_timeout: None,
    })?;
    let (tx, rx) = watch::channel(false);
    state.follow_store_revocations(rx.clone());
    let (addr, handle) = bind_http_proxy(SocketAddr::from(([127, 0, 0, 1], 0)), state, rx).await?;
    let lease_str = uuid::Uuid::from_bytes(minted.lease_id).to_string();
    Ok((
        lease_str,
        minted.token,
        addr.to_string(),
        Some((tx, handle)),
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_gate_path_with_escapes_is_refused() {
        // Policy compares escapes as written: this gate would miss `/b/admin`.
        let gate = |p: &str| {
            let routes = [RouteKey::parse("s3").unwrap()];
            build_http_policy(
                &routes,
                &[format!("DELETE {p}")],
                &[],
                &BTreeSet::new(),
                None,
                true,
            )
        };
        assert!(gate("/b/admin").is_ok());
        assert!(gate("/b/%61dmin").is_err());
    }

    #[test]
    fn a_blocked_tool_that_reads_two_ways_is_blocked_both_ways() {
        let routes = [RouteKey::parse("reports").unwrap()];
        let blocked = ["a___b".to_owned()];
        let policy =
            build_http_policy(&routes, &[], &blocked, &BTreeSet::new(), None, true).unwrap();
        for (route, tool) in [("reports", "a___b"), ("a_", "b")] {
            let target = latch_kernel::RequestTarget::McpTool {
                route: RouteKey::parse(route).unwrap(),
                tool: ToolName::parse(tool).unwrap(),
                annotations: latch_kernel::ToolAnnotations::default(),
            };
            let got = policy.evaluate(&target, &latch_kernel::EvalContext::default());
            assert_eq!(got.verdict, Verdict::Hide, "{route} {tool}");
        }
    }
}
