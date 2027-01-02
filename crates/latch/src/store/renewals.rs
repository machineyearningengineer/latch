//! Logins that could not be renewed, for `latch doctor`: another process tried.

use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};

use super::queries_custody::{PUT_FAILED_RENEWAL, RENEWALS_DDL, SELECT_FAILED_RENEWAL};
use super::{Store, StoreError};

/// The last failed try to renew the login that is stored now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedRenewal {
    pub why: String,
    /// Only a new login helps, not another try.
    pub needs_login: bool,
    pub at_ms: i64,
}

/// A stored login that only a new sign-in helps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EndedLogin {
    /// 32 hex digits that name this login, and no other stored for the route before or after it.
    pub(crate) id: String,
    pub(crate) route_key: String,
    pub(crate) why: String,
}

impl Store {
    /// Records why the login sealed as `secret` was not renewed. False if it is the same as
    /// the last time. A login that ended stays so, whatever a later try met: that told nothing new.
    pub(crate) fn record_failed_renewal(
        &self,
        account_id: [u8; 16],
        secret: &[u8],
        failed: &FailedRenewal,
    ) -> Result<bool, StoreError> {
        self.conn.execute_batch(RENEWALS_DDL)?;
        let last = self.last_failed(account_id, secret)?;
        if !failed.needs_login && last.as_ref().is_some_and(|last| last.needs_login) {
            return Ok(false);
        }
        self.conn.execute(
            PUT_FAILED_RENEWAL,
            params![
                account_id.as_slice(),
                Sha256::digest(secret).as_slice(),
                failed.why,
                failed.needs_login,
                failed.at_ms
            ],
        )?;
        Ok(last.is_none_or(|last| last.why != failed.why))
    }

    /// Why the account's login was not renewed at the last try. `None` once it was renewed or
    /// replaced, by whatever build: then other bytes are stored.
    pub fn failed_renewal(
        &self,
        account_id: [u8; 16],
    ) -> Result<Option<FailedRenewal>, StoreError> {
        if !self.conn.table_exists(None, "failed_renewals")? {
            return Ok(None);
        }
        match self.get_secret(account_id)? {
            Some(stored) => self.last_failed(account_id, &stored.ciphertext),
            None => Ok(None),
        }
    }

    /// The logins of `owner_id` that only a new sign-in helps. One that was renewed, replaced,
    /// revoked or moved is not among them.
    pub(crate) fn ended_logins(&self, owner_id: [u8; 16]) -> Result<Vec<EndedLogin>, StoreError> {
        let mut ended = Vec::new();
        if !self.conn.table_exists(None, "failed_renewals")? {
            return Ok(ended);
        }
        for account in self.list_accounts(owner_id)? {
            let Some(stored) = self.get_secret(account.id)? else {
                continue;
            };
            let failed = self.last_failed(account.id, &stored.ciphertext)?;
            let Some(failed) = failed.filter(|failed| failed.needs_login) else {
                continue;
            };
            let login = Sha256::new()
                .chain_update(account.id)
                .chain_update(&stored.ciphertext)
                .finalize();
            ended.push(EndedLogin {
                id: login.iter().take(16).map(|b| format!("{b:02x}")).collect(),
                route_key: account.route_key,
                why: failed.why,
            });
        }
        Ok(ended)
    }

    fn last_failed(
        &self,
        account_id: [u8; 16],
        secret: &[u8],
    ) -> Result<Option<FailedRenewal>, StoreError> {
        let read = |row: &rusqlite::Row<'_>| {
            let about: Vec<u8> = row.get(0)?;
            let failed = FailedRenewal {
                why: row.get(1)?,
                needs_login: row.get(2)?,
                at_ms: row.get(3)?,
            };
            Ok((about, failed))
        };
        let last = self
            .conn
            .query_row(SELECT_FAILED_RENEWAL, [account_id.as_slice()], read)
            .optional()?;
        Ok(last
            .filter(|(about, _)| about.as_slice() == Sha256::digest(secret).as_slice())
            .map(|(_, failed)| failed))
    }
}
