//! The durable record of a move of home (`latch home move`), one on each of its two machines.
//!
//! A machine takes part in one move at a time. The record names everything that moves, under the
//! transfer IDs of `custody_moves.rs`, and what this machine had for it when the move began. Each
//! change is made in the transaction that checks the record, so a step that comes late, twice or
//! from another move changes nothing.
//!
//! The new home's record decides how the move ends: [`Phase::Taken`] or [`Phase::Back`], once.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension as _, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::custody_moves::{Decision, Destination, Fence, Receiving, held, insert_fence, token};
use super::queries as q;
use super::queries_custody::{MOVES_DDL, PUT_HOME_MOVE, SELECT_HOME_MOVE};
use super::{Store, StoreError, get_account};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Machine {
    /// Its [`Store::machine_id`].
    pub(crate) id: String,
    /// What a person calls it.
    pub(crate) name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Phase {
    /// Nothing was sent yet.
    Begun,
    Moving,
    /// The new home has all of it, and it works there: from here the move only goes on.
    Taken,
    /// It failed: what arrived goes back.
    Back,
    /// Over, one way or the other.
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum What {
    /// A route without a credential.
    Settings,
    Key,
    Login,
}

/// One route of the move.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Item {
    pub(crate) what: What,
    /// Its login's way there, and its way back if the move fails.
    pub(crate) transfer: Uuid,
    pub(crate) back: Uuid,
    /// This machine offered its login. It does so once: what is stored here later is another one.
    #[serde(default)]
    pub(crate) offered: bool,
    /// Names the sealed credential this machine had when the move began.
    #[serde(default)]
    pub(crate) had: Option<String>,
    /// Names the sealed API key that arrived here.
    #[serde(default)]
    pub(crate) arrived: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Record {
    pub(crate) id: Uuid,
    pub(crate) from: Machine,
    pub(crate) to: Machine,
    /// How the machine with this record reaches the other one, if the move was started on it.
    #[serde(default)]
    pub(crate) ssh: Option<String>,
    pub(crate) phase: Phase,
    pub(crate) routes: BTreeMap<String, Item>,
    /// Names each setting this machine had when the move began, if it is the new home.
    #[serde(default)]
    pub(crate) settings: BTreeMap<String, BTreeMap<String, String>>,
}

impl Record {
    /// Makes the names safe to print, as another machine wrote this. False if a route's is no name.
    pub(crate) fn clean(&mut self) -> bool {
        let name = crate::action_card::escape_controls;
        self.from.name = name(&self.from.name);
        self.to.name = name(&self.to.name);
        self.ssh = self.ssh.as_deref().map(name);
        self.routes
            .keys()
            .all(|route| latch_kernel::RouteKey::parse(route).is_ok())
    }

    pub(crate) fn under_way(&self) -> bool {
        self.phase != Phase::Ended
    }

    /// Why no other move can begin on the machine `me`.
    pub(crate) fn busy(&self, me: &str) -> String {
        let name = crate::action_card::escape_controls;
        format!(
            "another move of home, from {} to {}, is not finished. Finish it first with {}",
            name(&self.from.name),
            name(&self.to.name),
            name(&self.command(me))
        )
    }

    /// The command that goes on with it, on the machine `me`.
    pub(crate) fn command(&self, me: &str) -> String {
        let app = latch_kernel::brand::APP_NAME;
        match &self.ssh {
            Some(_) if self.to.id == me => format!("`{app} home move here`"),
            Some(ssh) => format!("`{app} home move {ssh}`"),
            None if self.to.id == me => {
                format!("the `{app} home move` started on {}", self.from.name)
            }
            None => format!("the `{app} home move` started on {}", self.to.name),
        }
    }
}

/// Names one sealed credential. Sealing is randomized, so no two have the same name.
pub(crate) fn name_of(sealed: &[u8]) -> String {
    blake3::hash(sealed).to_hex().to_string()
}

/// What an account has.
pub(crate) struct Credential {
    pub(crate) account_id: [u8; 16],
    pub(crate) sealed: Option<Vec<u8>>,
    /// Only if nothing is stored: a fence beside a login is from before it.
    pub(crate) held: Option<Fence>,
}

impl Receiving<'_> {
    pub(crate) fn home_move(&self) -> Result<Option<Record>, StoreError> {
        read(&self.tx)
    }

    pub(crate) fn put_home_move(&self, record: &Record) -> Result<(), StoreError> {
        let text = serde_json::to_string(record).map_err(|_| StoreError::HomeMove)?;
        self.tx.execute(PUT_HOME_MOVE, [text])?;
        Ok(())
    }

    /// What is stored or held for `route`.
    pub(crate) fn credential(
        &self,
        owner_id: [u8; 16],
        route: &str,
    ) -> Result<Option<Credential>, StoreError> {
        let Some(account) = get_account(&self.tx, owner_id, route)? else {
            return Ok(None);
        };
        let sealed = token(&self.tx, account.id)?;
        let held = match sealed {
            Some(_) => None,
            None => held(&self.tx, account.id)?,
        };
        Ok(Some(Credential {
            account_id: account.id,
            sealed,
            held,
        }))
    }

    /// Deletes the credential `named`, and no other one. False if it is not there.
    pub(crate) fn delete_named(
        &self,
        owner_id: [u8; 16],
        route: &str,
        named: &str,
    ) -> Result<bool, StoreError> {
        let Some(now) = self.credential(owner_id, route)? else {
            return Ok(false);
        };
        if now.sealed.is_none_or(|sealed| name_of(&sealed) != named) {
            return Ok(false);
        }
        self.tx
            .execute(q::DELETE_ACCOUNT_SECRET, [now.account_id.as_slice()])?;
        Ok(true)
    }
}

fn read(conn: &rusqlite::Connection) -> Result<Option<Record>, StoreError> {
    let text: Option<String> = conn
        .query_row(SELECT_HOME_MOVE, [], |row| row.get(0))
        .optional()?;
    // One that can't be read may be under way.
    text.map(|text| serde_json::from_str(&text).map_err(|_| StoreError::HomeMove))
        .transpose()
}

impl Store {
    /// The last move of home this machine took part in.
    pub(crate) fn home_move(&self) -> Result<Option<Record>, StoreError> {
        self.conn.execute_batch(MOVES_DDL)?;
        read(&self.conn)
    }

    /// The move of home that `fence` belongs to, if one that is under way.
    pub(crate) fn home_move_of(&self, fence: &Fence) -> Result<Option<Record>, StoreError> {
        let of = |record: &Record| {
            let mut ids = record.routes.values().flat_map(|i| [i.transfer, i.back]);
            record.under_way() && ids.any(|id| id == fence.transfer_id)
        };
        Ok(self.home_move()?.filter(of))
    }

    /// Fences each login for the move of home under way, as [`Self::fence`] does for others. One
    /// offered before is offered again only while it is still held.
    pub(crate) fn fence_for_home(
        &mut self,
        accounts: &[([u8; 16], String)],
        destination: &Destination,
        now_ms: i64,
    ) -> Result<Vec<Fence>, StoreError> {
        let receiving = self.receive()?;
        let mut record = receiving.home_move()?.ok_or(StoreError::HomeMove)?;
        let back = destination.id == record.from.id;
        let sends = if back { Phase::Back } else { Phase::Moving };
        if record.phase != sends {
            return Err(StoreError::HomeMove);
        }
        let mut fences = Vec::new();
        for (account_id, route) in accounts {
            let Some(item) = record.routes.get_mut(route) else {
                continue;
            };
            let transfer_id = if back { item.back } else { item.transfer };
            let stored = token(&receiving.tx, *account_id)?;
            match (held(&receiving.tx, *account_id)?, stored) {
                (Some(old), None) if old.transfer_id == transfer_id => fences.push(old),
                (_, Some(ciphertext)) if !item.offered => {
                    let new = Fence {
                        account_id: *account_id,
                        transfer_id,
                        destination: destination.clone(),
                        ciphertext,
                        created_at_ms: now_ms,
                        fresh: true,
                    };
                    receiving.hold(&new)?;
                    item.offered = true;
                    fences.push(new);
                }
                _ => {}
            }
        }
        receiving.put_home_move(&record)?;
        receiving.commit()?;
        Ok(fences)
    }
}

impl Receiving<'_> {
    /// Takes the stored login out of use, as `new` holds it from here.
    fn hold(&self, new: &Fence) -> Result<(), StoreError> {
        let account = params![new.account_id.as_slice()];
        self.tx
            .execute(super::queries_custody::DELETE_FENCE, account)?;
        insert_fence(&self.tx, new)?;
        self.tx.execute(q::DELETE_ACCOUNT_SECRET, account)?;
        Ok(())
    }

    /// Ends the fence of `route`'s login by what the other machine decided.
    pub(crate) fn settle(
        &self,
        owner_id: [u8; 16],
        route: &str,
        transfer_id: Uuid,
        decision: Decision,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let Some(account) = get_account(&self.tx, owner_id, route)? else {
            return Ok(());
        };
        super::custody_moves::settle(&self.tx, account.id, transfer_id, decision, now_ms)?;
        Ok(())
    }
}
