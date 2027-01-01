use super::*;
use crate::action_card::{ActionCard, stderr_supports_color};
use crate::daemon::ipc::CtlResponse;
use crate::gate::{LocalUserPresence, format_gate_id, parse_gate_id};

/// Handles `latch gate [gate-id] [--deny] [--yes] [--remember] [-v] [--json]`.
///
/// With no gate ID, lists pending approvals cleanly in Swiss 2-column alignment
/// (quiet monochrome `no pending gates` when empty). With a gate ID, opens the
/// `latch`-native ActionCard approval flow.
pub async fn cmd_gate(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "--enroll" | "--unenroll"))
    {
        if args.len() != 1 {
            eprintln!("usage: latch gate --enroll | --unenroll");
            return ExitCode::from(2);
        }
        return match StatePaths::resolve() {
            Ok(p) => crate::store::presence::configure(&p.db_file, args[0] == "--enroll"),
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if args.iter().any(|a| !a.starts_with('-')) {
        return cmd_approve(args).await;
    }

    let as_json = args.iter().any(|a| a == "--json");
    let verbose = args.iter().any(|a| a == "-v" || a == "--verbose");
    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let store = match Store::open(&paths.db_file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let gates = match store.list_pending_gates(now_unix_ms(), 50) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let browser = match browser_gates::pending(&store) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    if as_json {
        let rows: Vec<serde_json::Value> = gates
            .iter()
            .map(|g| {
                let card = ActionCard::decode_storage(&g.display_summary);
                serde_json::json!({
                    "id": format_gate_id(g.id),
                    "route": g.route,
                    "card": card,
                    "expires_at_ms": g.expires_at_ms,
                })
            })
            .chain(browser.iter().map(browser_gates::json))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".to_owned())
        );
        return ExitCode::SUCCESS;
    }

    if gates.is_empty() && browser.is_empty() {
        println!("no pending gates");
        return ExitCode::SUCCESS;
    }

    let color = stderr_supports_color();
    for g in gates {
        let card = ActionCard::decode_storage(&g.display_summary);
        println!(
            "{:<36}  {:<18}  {}",
            format_gate_id(g.id),
            g.route,
            card.headline
        );
        if verbose {
            print!("{}", card.render_details(&g.request_digest, color));
        }
    }
    for g in browser {
        let card = browser_gates::card(&g);
        println!("{:<36}  {:<18}  {}", g.request_id, "browser", card.headline);
        if verbose {
            println!("{}", card.raw_detail.unwrap_or_default());
        }
    }
    ExitCode::SUCCESS
}

/// Handles `latch approve <gate-id> [--deny] [--yes] [-v]`.
pub async fn cmd_approve(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let Some(raw_id) = args.iter().find(|a| !a.starts_with('-')) else {
        eprintln!(
            "usage: {} approve <gate-id> [--deny] [--yes] [--remember] [-v]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    let mut deny = args.iter().any(|a| a == "--deny");
    let skip_prompt = args.iter().any(|a| a == "--yes");
    let verbose = args.iter().any(|a| a == "-v" || a == "--verbose");

    let gate_id = match parse_gate_id(raw_id) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    // Fetch structured ActionCard and verify operator presence before approving.
    let store = match Store::open(&paths.db_file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let remember = args.iter().any(|a| a == "--remember");
    let Some(gate) = store.get_gate_by_id(gate_id).ok().flatten() else {
        match browser_gates::find(&store, gate_id) {
            Ok(None) => {}
            Ok(Some(gate)) => {
                let how = browser_gates::Answer {
                    deny,
                    remember,
                    skip_prompt,
                    verbose,
                };
                return browser_gates::answer(&paths, &gate, how).await;
            }
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        }
        eprintln!("error: gate '{raw_id}' not found");
        return ExitCode::from(1);
    };
    if remember {
        eprintln!("error: only a browser request can be remembered");
        return ExitCode::from(2);
    }
    let card = ActionCard::decode_storage(&gate.display_summary);
    if verbose {
        eprint!(
            "{}",
            card.render_details(&gate.request_digest, stderr_supports_color())
        );
    }

    // The daemon checks who approves. Without it, a write to the store cannot tell the operator
    // from the gated agent, so an approval needs the interactive prompt.
    let daemon = is_daemon_alive(&paths.data_sock).await;
    if !deny && (!skip_prompt || !daemon) {
        let presence = LocalUserPresence;
        match presence.verify_action_card(&card, Some(&gate.request_digest)) {
            Ok(()) => {}
            Err(crate::gate::GateError::Declined) => {
                deny = true;
            }
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if !deny && let Err(e) = crate::store::presence::sign(&paths.db_file, &gate) {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    if daemon {
        return match send_ctl(
            &paths.ctl_sock,
            &CtlRequest::DecideGate {
                gate_id: raw_id.clone(),
                approve: !deny,
            },
        )
        .await
        {
            Ok(CtlResponse::Ok { message }) => {
                println!("{message}");
                ExitCode::SUCCESS
            }
            Ok(CtlResponse::Error { message, .. }) => {
                eprintln!("error: {message}");
                ExitCode::from(1)
            }
            Ok(_) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        };
    }

    let owner = match store.ensure_local_owner(now_unix_ms()) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    match store.decide_gate(gate_id, !deny, owner, now_unix_ms()) {
        Ok(true) => {
            println!("{} gate {raw_id}", if deny { "denied" } else { "approved" });
            ExitCode::SUCCESS
        }
        Ok(false) => {
            eprintln!("error: gate '{raw_id}' is not pending or has expired");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
