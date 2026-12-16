//! Host-local attribution by signed lease ID, with explicit operator reconciliation.
use super::hub::resolve_hub_state_dir;
use crate::{
    budget::OperationLock,
    config::StatePaths,
    custody::oauth::now_unix_ms,
    process::ensure_not_inside_lease,
    store::{Store, m2::BudgetScopeKind},
};
use latch_kernel::{
    CurrencyCode, ensure_currency_matches, format_money_micros, parse_money_micros,
};
use std::{collections::BTreeMap, process::ExitCode};
use uuid::Uuid;

#[derive(serde::Serialize)]
struct Row {
    agent: String,
    parent: Option<String>,
    principal: String,
    depth: usize,
    cap_micros: Option<i64>,
    direct_micros: u64,
    subtree_micros: u64,
    held_micros: u64,
}

pub(super) async fn command(args: &[String], hub: bool) -> ExitCode {
    match run(args, hub).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

async fn run(args: &[String], hub: bool) -> Result<(), Box<dyn std::error::Error>> {
    ensure_not_inside_lease()?;
    let mut pending = false;
    let mut json = false;
    let mut settlement = None;
    let mut tree = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(arg) = it.next() {
        match arg {
            "--state-dir" if hub => {
                it.next().ok_or("missing state directory")?;
            }
            "--by" if it.next() == Some("agent") => {}
            "--tree" => tree = true,
            "--pending" => pending = true,
            "--json" => json = true,
            "--settle" if settlement.is_none() => {
                let id = Uuid::parse_str(it.next().ok_or("missing operation ID")?)?;
                let amount = parse_money_micros(it.next().ok_or("missing confirmed amount")?)?;
                ensure_currency_matches(amount.currency.as_ref(), &CurrencyCode::usd())?;
                settlement = Some((id, amount.micros));
            }
            _ => return Err(format!("unexpected spend argument '{arg}'").into()),
        }
    }
    let db = if hub {
        resolve_hub_state_dir(args).join("state.db")
    } else {
        StatePaths::resolve()?.db_file
    };
    if !db.is_file() {
        return Err("no spending database at this location".into());
    }
    if settlement.is_some() {
        use crate::daemon::ipc::{CtlRequest, CtlResponse, send_ctl};
        let paths = StatePaths::resolve()?;
        if crate::daemon::running_daemon_pid(&paths.root).is_some() {
            match send_ctl(&paths.ctl_sock, &CtlRequest::CheckOperator).await? {
                CtlResponse::Ok { .. } => {}
                CtlResponse::Error { message, .. } => return Err(message.into()),
                _ => return Err("cannot verify operator with daemon".into()),
            }
        }
        crate::process::RunnerLock::ensure_operator(&paths.lock_dir)?;
    }
    let mut store = Store::open(&db)?;
    let now = now_unix_ms();
    if let Some((id, cost)) = settlement {
        if pending || tree || json {
            return Err("use --settle separately".into());
        }
        let _lock = OperationLock::acquire(&db, id).map_err(|e| {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                "cannot reconcile an active operation".to_owned()
            } else {
                format!("cannot lock operation: {e}")
            }
        })?;
        if !store.resolve_budget(id, Some((cost, false, now)))? {
            return Err("unknown or already settled operation".into());
        }
        println!("settled {id}  {}", format_money_micros(cost, "USD"));
        return Ok(());
    }
    if pending {
        let holds = store.pending_holds()?;
        if json {
            println!("{}", serde_json::to_string(&holds)?);
        } else {
            for h in holds {
                println!(
                    "{}  agent={}  held={}  created_ms={}",
                    h.operation,
                    h.agent,
                    format_money_micros(h.amount_micros, "USD"),
                    h.created_ms
                );
            }
        }
        return Ok(());
    }
    let rows = report(&store, now)?;
    if json {
        println!("{}", serde_json::to_string(&rows)?);
    } else {
        for row in rows {
            let indent = if tree {
                "  ".repeat(row.depth)
            } else {
                String::new()
            };
            let cap = row
                .cap_micros
                .map(|n| format_money_micros(n.unsigned_abs(), "USD"))
                .unwrap_or_else(|| "none".into());
            println!(
                "{indent}{}  principal={}  direct={}  subtree={}  held={}  lease_cap={cap}",
                row.agent,
                row.principal,
                format_money_micros(row.direct_micros, "USD"),
                format_money_micros(row.subtree_micros, "USD"),
                format_money_micros(row.held_micros, "USD")
            );
        }
    }
    Ok(())
}

fn report(store: &Store, now: i64) -> Result<Vec<Row>, crate::store::StoreError> {
    let _snapshot = store.read_snapshot()?;
    let ids = store.spending_ids(now)?;
    let mut children = BTreeMap::new();
    let mut nodes = BTreeMap::new();
    for &id in &ids {
        let Some(l) = store.get_lease(id)? else {
            continue;
        };
        let parent = l
            .parent_id
            .or_else(|| (id != l.root_lease_id).then_some(l.root_lease_id))
            .filter(|id| ids.contains(id));
        children.entry(parent).or_insert_with(Vec::new).push(id);
        let principal = store.get_principal_by_id(l.principal_id)?.map_or_else(
            || Uuid::from_bytes(l.principal_id).to_string(),
            |p| p.subject.escape_default().to_string(),
        );
        let kind = if id != l.root_lease_id {
            BudgetScopeKind::Descendant
        } else {
            BudgetScopeKind::Worktree
        };
        let (subtree_micros, held_micros) = store.budget_totals(kind, &id, now)?;
        let (direct_micros, _) = store.budget_totals(BudgetScopeKind::Agent, &id, now)?;
        nodes.insert(
            id,
            Row {
                agent: Uuid::from_bytes(id).to_string(),
                parent: parent.map(|p| Uuid::from_bytes(p).to_string()),
                principal,
                depth: 0,
                cap_micros: l.budget_micros,
                direct_micros,
                subtree_micros,
                held_micros,
            },
        );
    }
    let mut stack: Vec<_> = children
        .remove(&None)
        .unwrap_or_default()
        .into_iter()
        .rev()
        .map(|id| (id, 0))
        .collect();
    let mut result = Vec::new();
    while let Some((id, depth)) = stack.pop() {
        if let Some(mut row) = nodes.remove(&id) {
            row.depth = depth;
            result.push(row);
            if let Some(kids) = children.remove(&Some(id)) {
                stack.extend(kids.into_iter().rev().map(|kid| (kid, depth + 1)));
            }
        }
    }
    Ok(result)
}
