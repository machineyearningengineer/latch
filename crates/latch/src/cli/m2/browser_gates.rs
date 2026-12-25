//! `latch gate` for browser requests: a relay host's operations that wait on a person, and the
//! steps only a person can do. The daemon records the answer and its provider channel sends it.

use super::*;
use crate::action_card::ActionCard;
use crate::browser_card;
use crate::daemon::ipc::CtlResponse;
use crate::gate::{GateError, LocalUserPresence};
use crate::store::{BrowserGate, StoreError};

/// Every browser request waiting on a person.
pub(super) fn pending(store: &Store) -> Result<Vec<BrowserGate>, StoreError> {
    store.ensure_browser_tables()?;
    store.list_pending_browser_gates(now_unix_ms())
}

/// The waiting browser request `id`.
pub(super) fn find(store: &Store, id: [u8; 16]) -> Result<Option<BrowserGate>, StoreError> {
    store.ensure_browser_tables()?;
    let id = uuid::Uuid::from_bytes(id).simple().to_string();
    store.pending_browser_gate(&id, now_unix_ms())
}

/// The card with the payment's amount, which the inbox shows by itself.
pub(super) fn card(gate: &BrowserGate) -> ActionCard {
    let mut card = browser_card::card(gate);
    card.fields
        .extend(browser_card::amount(gate).map(|v| ("Amount".to_owned(), v)));
    card
}

pub(super) fn json(gate: &BrowserGate) -> serde_json::Value {
    serde_json::json!({
        "id": gate.request_id,
        "route": "browser",
        "kind": gate.kind,
        "remember": gate.kind == "ask" && gate.grants_standing,
        "card": card(gate),
        "expires_at_ms": gate.expires_at_ms,
    })
}

/// How the person answered on the command line.
pub(super) struct Answer {
    pub(super) deny: bool,
    pub(super) remember: bool,
    pub(super) skip_prompt: bool,
    pub(super) verbose: bool,
}

pub(super) async fn answer(paths: &StatePaths, gate: &BrowserGate, how: Answer) -> ExitCode {
    match try_answer(paths, gate, how).await {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn try_answer(
    paths: &StatePaths,
    gate: &BrowserGate,
    how: Answer,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut approve = !how.deny;
    if how.verbose {
        eprintln!("{}", card(gate).raw_detail.unwrap_or_default());
    }
    if approve && gate.kind != "ask" {
        return Err(
            "only you can do this step. Do it in the browser, or dismiss it with --deny".into(),
        );
    }
    if approve && how.remember && !gate.grants_standing {
        return Err("this request cannot be remembered".into());
    }
    if !is_daemon_alive(&paths.data_sock).await {
        return Err(format!(
            "the daemon is not running. Start it with: {} up",
            brand::APP_NAME
        )
        .into());
    }
    if approve && !how.skip_prompt {
        let mut card = card(gate);
        if how.remember {
            let lasts = "for 30 days, this agent may do this here";
            card.fields.push(("Remember".to_owned(), lasts.to_owned()));
        }
        match LocalUserPresence.verify_action_card(&card, None) {
            Ok(()) => {}
            Err(GateError::Declined) => approve = false,
            Err(e) => return Err(e.into()),
        }
    }
    let remember = approve && how.remember;
    if approve {
        let id = uuid::Uuid::parse_str(&gate.request_id)?;
        let challenge = browser_card::challenge(gate, remember, &[], 0);
        crate::presence::sign_browser(&paths.db_file, id, &challenge)?;
    }
    let request = CtlRequest::AnswerBrowser {
        request_id: gate.request_id.clone(),
        approve,
        remember,
    };
    match send_ctl(&paths.ctl_sock, &request).await? {
        CtlResponse::Ok { message } => Ok(message),
        CtlResponse::Error { message, .. } => Err(message.into()),
        _ => Err("unexpected reply from the daemon".into()),
    }
}
