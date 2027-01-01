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

impl Store {
    /// Records why the login sealed as `secret` was not renewed. False if it is the same as
    /// the last time.
    pub(crate) fn record_failed_renewal(
        &self,
        account_id: [u8; 16],
        secret: &[u8],
        failed: &FailedRenewal,
    ) -> Result<bool, StoreError> {
        self.conn.execute_batch(RENEWALS_DDL)?;
        let last = self.last_failed(account_id, secret)?;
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
