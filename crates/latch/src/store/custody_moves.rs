//! Durable records of OAuth tokens moving between machines (`custody/moving.rs`).
//!
//! The source fences a token before it offers it: the token leaves `account_secrets`, where
//! every refresh reads it, for `custody_fences`. The destination decides each transfer ID once,
//! in the transaction that stores the token. `spec/p2/p2.qnt` models both.
//!
//! The tables are kept out of `schema::SCHEMA_DDL`, so adding them needs no version bump. An
//! older build finds no token for a fenced account and asks for a login; it never refreshes one.

use std::collections::HashMap;

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::queries as q;
use super::queries_custody::{
    DELETE_FENCE, INSERT_DECISION, INSERT_FENCE, INSERT_MACHINE, LIST_FENCES, MOVES_DDL,
    REPLACE_ACCOUNT_SECRET, SELECT_DECISION, SELECT_FENCE, SELECT_MACHINE,
};
use super::{AccountRow, Store, StoreError, UpsertAccount};

/// What a destination decided about one transfer, for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Decision {
    /// It stored the token, whatever it has done with it since, or a newer credential in its place.
    Took,
    /// It did not, and never will.
    Refused,
}

/// Where a token goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// The Hub's public key, or the other laptop's [`Store::machine_id`].
    pub id: String,
    /// The Hub's local alias. None for a laptop.
    pub hub_alias: Option<String>,
}

/// A token this machine holds and may not use: it was offered to another machine, whose answer
/// is not known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fence {
    pub account_id: [u8; 16],
    pub transfer_id: Uuid,
    pub destination: Destination,
    pub ciphertext: Vec<u8>,
    pub created_at_ms: i64,
    /// Made by this call to [`Store::fence`], so no machine was offered the token yet.
    pub fresh: bool,
}

/// A token offered to this machine, sealed for its account here.
#[derive(Debug)]
pub struct Offered {
    pub transfer_id: Uuid,
    pub account_id: [u8; 16],
    pub ciphertext: Vec<u8>,
}

/// What an account had.
#[derive(Debug)]
pub(crate) struct Aside {
    pub(crate) account_id: [u8; 16],
    ciphertext: Option<Vec<u8>>,
    held: Option<Fence>,
}

impl Aside {
    /// Whether all it had was a token held for a move. One beside a newer login is of no use.
    pub(crate) fn was_held(&self) -> bool {
        self.held.is_some() && self.ciphertext.is_none()
    }
}

fn fence(row: &rusqlite::Row<'_>) -> rusqlite::Result<Fence> {
    Ok(Fence {
        account_id: row.get(0)?,
        transfer_id: Uuid::from_bytes(row.get(1)?),
        destination: Destination {
            id: row.get(2)?,
            hub_alias: row.get(3)?,
        },
        ciphertext: row.get(4)?,
        created_at_ms: row.get(5)?,
        fresh: false,
    })
}

fn decided(tx: &Transaction<'_>, id: Uuid) -> rusqlite::Result<Option<Decision>> {
    let took = |row: &rusqlite::Row<'_>| row.get::<_, bool>(0);
    let took = tx
        .query_row(SELECT_DECISION, [id.as_bytes()], took)
        .optional()?;
    Ok(took.map(|took| {
        if took {
            Decision::Took
        } else {
            Decision::Refused
        }
    }))
}

/// The stored token's ciphertext.
pub(super) fn token(
    tx: &Transaction<'_>,
    account_id: [u8; 16],
) -> rusqlite::Result<Option<Vec<u8>>> {
    tx.query_row(q::SELECT_ACCOUNT_SECRET, [account_id.as_slice()], |r| {
        r.get(1)
    })
    .optional()
}

/// The account's fence.
pub(super) fn held(tx: &Transaction<'_>, account_id: [u8; 16]) -> rusqlite::Result<Option<Fence>> {
    tx.query_row(SELECT_FENCE, [account_id.as_slice()], fence)
        .optional()
}

pub(super) fn insert_fence(tx: &Transaction<'_>, new: &Fence) -> rusqlite::Result<usize> {
    tx.execute(
        INSERT_FENCE,
        params![
            new.account_id.as_slice(),
            new.transfer_id.as_bytes(),
            new.destination.id,
            new.destination.hub_alias,
            new.ciphertext,
            new.created_at_ms
        ],
    )
}

/// [`Store::settle_fence`], within a transaction.
pub(super) fn settle(
    tx: &Transaction<'_>,
    account_id: [u8; 16],
    transfer_id: Uuid,
    decision: Decision,
    now_ms: i64,
) -> Result<bool, StoreError> {
    let held = held(tx, account_id)?.filter(|f| f.transfer_id == transfer_id);
    let Some(held) = held else { return Ok(false) };
    tx.execute(DELETE_FENCE, [account_id.as_slice()])?;
    // A login since then has its own token, which stays.
    if decision == Decision::Refused && token(tx, account_id)?.is_none() {
        tx.execute(
            q::INSERT_ACCOUNT_SECRET,
            params![account_id.as_slice(), held.ciphertext, now_ms],
        )?;
    }
    Ok(true)
}

impl Store {
    fn moves(&mut self) -> Result<Transaction<'_>, StoreError> {
        self.conn.execute_batch(MOVES_DDL)?;
        // A fence or a decision another machine acts on must survive a power cut.
        self.conn.pragma_update(None, "synchronous", "FULL")?;
        Ok(self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?)
    }

    /// Fences every account's token for one destination, each under a new transfer ID, or none
    /// of them. An account already fenced, and not logged in again since, keeps its fence and
    /// its ID, whatever the destination. The caller holds the accounts' refresh locks.
    pub(crate) fn fence(
        &mut self,
        accounts: &[[u8; 16]],
        destination: &Destination,
        now_ms: i64,
    ) -> Result<Vec<Fence>, StoreError> {
        let tx = self.moves()?;
        let mut fences = Vec::with_capacity(accounts.len());
        for account_id in accounts {
            if let Some(ciphertext) = token(&tx, *account_id)? {
                let new = Fence {
                    account_id: *account_id,
                    transfer_id: Uuid::now_v7(),
                    destination: destination.clone(),
                    ciphertext,
                    created_at_ms: now_ms,
                    fresh: true,
                };
                // A fence beside a stored token is from before a new login.
                tx.execute(DELETE_FENCE, [account_id.as_slice()])?;
                insert_fence(&tx, &new)?;
                tx.execute(q::DELETE_ACCOUNT_SECRET, [account_id.as_slice()])?;
                fences.push(new);
            } else if let Some(old) = held(&tx, *account_id)? {
                fences.push(old);
            }
        }
        tx.commit()?;
        Ok(fences)
    }

    pub(crate) fn fence_of(&self, account_id: [u8; 16]) -> Result<Option<Fence>, StoreError> {
        self.conn.execute_batch(MOVES_DDL)?;
        Ok(self
            .conn
            .query_row(SELECT_FENCE, [account_id.as_slice()], fence)
            .optional()?)
    }

    /// Every fence of `owner_id`'s accounts, with its route. Not one a new login has replaced.
    pub fn fences(&self, owner_id: [u8; 16]) -> Result<Vec<(String, Fence)>, StoreError> {
        self.conn.execute_batch(MOVES_DDL)?;
        let mut stmt = self.conn.prepare(LIST_FENCES)?;
        let rows = stmt.query_map([owner_id.as_slice()], |r| Ok((r.get(6)?, fence(r)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Ends the account's fence for this transfer: the token is gone if the other machine took
    /// it, and usable here again if not. False if the account is not fenced for it.
    pub(crate) fn settle_fence(
        &mut self,
        account_id: [u8; 16],
        transfer_id: Uuid,
        decision: Decision,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let tx = self.moves()?;
        let ended = settle(&tx, account_id, transfer_id, decision, now_ms)?;
        tx.commit()?;
        Ok(ended)
    }

    /// Stores a new login or key over whatever the account has, a token held for a move included.
    pub(crate) fn replace_secret(
        &mut self,
        account_id: [u8; 16],
        ciphertext: &[u8],
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let receiving = self.receive()?;
        receiving.put_secret(account_id, ciphertext, now_ms)?;
        receiving.commit()
    }

    /// Deletes what is stored for each account and returns it, all or none. A token held for a move
    /// too: it could come back later, to a URL it is not for.
    pub(crate) fn set_aside(&mut self, accounts: &[[u8; 16]]) -> Result<Vec<Aside>, StoreError> {
        if accounts.is_empty() {
            return Ok(Vec::new());
        }
        let tx = self.moves()?;
        let mut old = Vec::new();
        for account_id in accounts {
            old.push(Aside {
                account_id: *account_id,
                ciphertext: token(&tx, *account_id)?,
                held: held(&tx, *account_id)?,
            });
            tx.execute(q::DELETE_ACCOUNT_SECRET, [account_id.as_slice()])?;
            tx.execute(DELETE_FENCE, [account_id.as_slice()])?;
        }
        tx.commit()?;
        Ok(old)
    }

    /// Undoes [`Self::set_aside`] for one account. One stored or held meanwhile stays instead.
    pub(crate) fn put_back(&mut self, old: &Aside, now_ms: i64) -> Result<(), StoreError> {
        let tx = self.moves()?;
        if token(&tx, old.account_id)?.is_some() || held(&tx, old.account_id)?.is_some() {
            return Ok(());
        }
        if let Some(ciphertext) = &old.ciphertext {
            tx.execute(
                q::INSERT_ACCOUNT_SECRET,
                params![old.account_id.as_slice(), ciphertext, now_ms],
            )?;
        }
        if let Some(held) = &old.held {
            insert_fence(&tx, held)?;
        }
        Ok(tx.commit()?)
    }

    /// Deletes whatever is stored for `account_id`, a key too, and a token fenced
    /// for a move included.
    pub fn delete_secret(&self, account_id: [u8; 16]) -> Result<bool, StoreError> {
        self.conn.execute_batch(MOVES_DDL)?;
        // Its first statement writes, so no move can fence the token in between.
        let tx = self.conn.unchecked_transaction()?;
        let fenced = tx.execute(DELETE_FENCE, [account_id.as_slice()])?;
        let stored = tx.execute(q::DELETE_ACCOUNT_SECRET, [account_id.as_slice()])?;
        tx.commit()?;
        Ok(fenced + stored > 0)
    }

    /// Deletes a token held for a move, and what is stored too if that `is_login`. `seen` is what
    /// the caller read. None if something else is stored by now, and nothing changed.
    pub(crate) fn end_login(
        &self,
        account_id: [u8; 16],
        seen: Option<&[u8]>,
        is_login: bool,
    ) -> Result<Option<bool>, StoreError> {
        self.conn.execute_batch(MOVES_DDL)?;
        // Its first statement writes, so no move can hold the token, or put it back, in between.
        let tx = self.conn.unchecked_transaction()?;
        let mut ended = tx.execute(DELETE_FENCE, [account_id.as_slice()])?;
        if token(&tx, account_id)?.as_deref() != seen {
            return Ok(None);
        }
        if is_login {
            ended += tx.execute(q::DELETE_ACCOUNT_SECRET, [account_id.as_slice()])?;
        }
        tx.commit()?;
        Ok(Some(ended > 0))
    }

    /// Starts taking what another machine sent. Nothing is stored until [`Receiving::commit`].
    pub(crate) fn receive(&mut self) -> Result<Receiving<'_>, StoreError> {
        Ok(Receiving { tx: self.moves()? })
    }

    /// Refuses every transfer not decided yet, for good, and says what each is.
    pub(crate) fn refuse(
        &mut self,
        transfers: &[Uuid],
        now_ms: i64,
    ) -> Result<Vec<Decision>, StoreError> {
        let receiving = self.receive()?;
        let decisions = transfers.iter().map(|id| receiving.refuse(*id, now_ms));
        let decisions = decisions.collect::<Result<_, _>>()?;
        receiving.commit()?;
        Ok(decisions)
    }

    /// Decides every offered transfer and stores `secrets`.
    #[cfg(test)]
    pub(crate) fn take(
        &mut self,
        offered: &[Offered],
        secrets: &[([u8; 16], Vec<u8>)],
        now_ms: i64,
    ) -> Result<Vec<Decision>, StoreError> {
        let receiving = self.receive()?;
        let mut decisions = Vec::with_capacity(offered.len());
        for offer in offered {
            decisions.push(receiving.take(offer, now_ms)?);
        }
        for (account_id, ciphertext) in secrets {
            receiving.put_secret(*account_id, ciphertext, now_ms)?;
        }
        receiving.commit()?;
        Ok(decisions)
    }

    /// Names this machine's custody, so that a repeated transfer goes to the same one.
    pub(crate) fn machine_id(&self) -> Result<String, StoreError> {
        self.conn.execute_batch(MOVES_DDL)?;
        let new = Uuid::now_v7();
        self.conn.execute(INSERT_MACHINE, [new.as_bytes()])?;
        let id = self
            .conn
            .query_row(SELECT_MACHINE, [], |r| r.get::<_, [u8; 16]>(0))?;
        Ok(Uuid::from_bytes(id).to_string())
    }
}

/// One push or bundle being stored: all of it on [`Self::commit`], none of it if dropped. Holds
/// the store's write lock, so what is received is stored one at a time.
pub(crate) struct Receiving<'a> {
    pub(super) tx: Transaction<'a>,
}

impl Receiving<'_> {
    pub(crate) fn upsert_account(
        &self,
        input: &UpsertAccount<'_>,
    ) -> Result<AccountRow, StoreError> {
        super::upsert_account(&self.tx, input)
    }

    /// Stores the secret over whatever its account has. An older token held for a move is of no
    /// more use, and goes with it, so a move that starts now finds one or the other.
    pub(crate) fn put_secret(
        &self,
        account_id: [u8; 16],
        ciphertext: &[u8],
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.tx.execute(
            REPLACE_ACCOUNT_SECRET,
            params![account_id.as_slice(), ciphertext, now_ms],
        )?;
        self.tx.execute(DELETE_FENCE, [account_id.as_slice()])?;
        Ok(())
    }

    /// What was decided about a transfer, if anything was.
    pub(crate) fn decided(&self, transfer_id: Uuid) -> Result<Option<Decision>, StoreError> {
        Ok(decided(&self.tx, transfer_id)?)
    }

    /// Decides one transfer. One not seen before is taken: its token replaces whatever its
    /// account has. One already decided changes nothing.
    pub(crate) fn take(&self, offer: &Offered, now_ms: i64) -> Result<Decision, StoreError> {
        if let Some(decision) = decided(&self.tx, offer.transfer_id)? {
            return Ok(decision);
        }
        self.put_secret(offer.account_id, &offer.ciphertext, now_ms)?;
        self.tx.execute(
            INSERT_DECISION,
            params![offer.transfer_id.as_bytes(), true, now_ms],
        )?;
        Ok(Decision::Took)
    }

    /// Refuses a transfer not decided yet, for good, and says what it is.
    pub(crate) fn refuse(&self, transfer_id: Uuid, now_ms: i64) -> Result<Decision, StoreError> {
        self.end(transfer_id, Decision::Refused, now_ms)
    }

    /// Ends each transfer not decided yet, for good, and says what each is. If a newer credential is
    /// stored here in their place, they are `replaced` and count as taken: the source must not use
    /// its token again, also when it asks later because this answer was lost. Called once everything
    /// received is stored, or a token offered under one of them would be called taken and lost.
    pub(crate) fn call_off(
        &self,
        transfers: &[Uuid],
        replaced: bool,
        now_ms: i64,
    ) -> Result<HashMap<Uuid, Decision>, StoreError> {
        let end = if replaced {
            Decision::Took
        } else {
            Decision::Refused
        };
        transfers
            .iter()
            .map(|id| Ok((*id, self.end(*id, end, now_ms)?)))
            .collect()
    }

    fn end(&self, transfer_id: Uuid, end: Decision, now_ms: i64) -> Result<Decision, StoreError> {
        if let Some(decision) = decided(&self.tx, transfer_id)? {
            return Ok(decision);
        }
        self.tx.execute(
            INSERT_DECISION,
            params![transfer_id.as_bytes(), end == Decision::Took, now_ms],
        )?;
        Ok(end)
    }

    pub(crate) fn commit(self) -> Result<(), StoreError> {
        Ok(self.tx.commit()?)
    }
}

#[cfg(test)]
#[path = "custody_moves_tests.rs"]
mod tests;
