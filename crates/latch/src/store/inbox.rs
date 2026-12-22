//! Paired inbox devices, and paging through what the inbox lists.

use rusqlite::{OptionalExtension, params};

use super::queries_inbox as q;
use super::{Store, StoreError};

/// Where a page of a listing ends: the last entry's sort key. The first page starts after
/// [`Cursor::START`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub at_ms: i64,
    pub key: Vec<u8>,
}

impl Cursor {
    pub const START: Self = Self {
        at_ms: i64::MIN,
        key: Vec::new(),
    };

    /// `"<at_ms>.<hex key>"`, opaque to callers.
    #[must_use]
    pub fn encode(&self) -> String {
        let hex: String = self.key.iter().map(|b| format!("{b:02x}")).collect();
        format!("{}.{hex}", self.at_ms)
    }

    #[must_use]
    pub fn decode(text: &str) -> Option<Self> {
        let (at, hex) = text.split_once('.')?;
        if hex.len() % 2 != 0 || hex.len() > 256 {
            return None;
        }
        let key = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        Some(Self {
            at_ms: at.parse().ok()?,
            key,
        })
    }
}

/// A device paired to the inbox by SEAM's SPAKE2+ pairing. Its Ed25519 key signs every
/// inbox request it makes; approvals still need the operator's passkey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxDevice {
    /// SEAM `KeyId`: base64url SHA-256 of the raw public key.
    pub kid: String,
    pub public_key: [u8; 32],
    pub label: String,
    pub paired_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
}

impl Store {
    pub(crate) fn ensure_inbox_tables(&self) -> Result<(), StoreError> {
        self.conn.execute_batch(q::INBOX_DDL)?;
        Ok(())
    }

    /// Pins a newly paired device.
    pub fn insert_inbox_device(&self, device: &InboxDevice) -> Result<(), StoreError> {
        self.ensure_inbox_tables()?;
        self.conn.execute(
            q::INSERT_INBOX_DEVICE,
            params![
                device.kid,
                device.public_key.as_slice(),
                device.label,
                device.paired_at_ms
            ],
        )?;
        Ok(())
    }

    /// The device with this key ID, revoked or not.
    pub fn get_inbox_device(&self, kid: &str) -> Result<Option<InboxDevice>, StoreError> {
        self.ensure_inbox_tables()?;
        self.conn
            .query_row(q::SELECT_INBOX_DEVICE, params![kid], map_device)
            .optional()?
            .transpose()
    }

    /// Up to `limit` devices that are still paired, oldest first, after `after`.
    pub fn list_inbox_devices(
        &self,
        after: &Cursor,
        limit: i64,
    ) -> Result<Vec<InboxDevice>, StoreError> {
        self.ensure_inbox_tables()?;
        let kid = String::from_utf8_lossy(&after.key);
        let mut stmt = self.conn.prepare(q::LIST_INBOX_DEVICES)?;
        let rows = stmt.query_map(params![after.at_ms, kid, limit], map_device)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Unpairs a device for good. Returns whether a paired device was revoked.
    pub fn revoke_inbox_device(&self, kid: &str, now_ms: i64) -> Result<bool, StoreError> {
        self.ensure_inbox_tables()?;
        Ok(self
            .conn
            .execute(q::REVOKE_INBOX_DEVICE, params![kid, now_ms])?
            == 1)
    }

    /// Runs `f` only if the gate still waits, holding the database's writer lock from the
    /// check until `f` returns, so no decision can land in between. `None` when it does not
    /// wait (decided, expired out or gone).
    pub fn while_gate_pending<T>(
        &self,
        gate_id: [u8; 16],
        f: impl FnOnce() -> T,
    ) -> Result<Option<T>, StoreError> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let waiting = self
            .get_gate_by_id(gate_id)?
            .is_some_and(|g| g.status == super::m2::GateStatus::Pending as i64);
        let out = waiting.then(f);
        tx.commit()?;
        Ok(out)
    }

    /// Up to `limit` waiting gates, soonest expiry first, after `after`.
    pub fn list_inbox_gates(
        &self,
        now_ms: i64,
        after: &Cursor,
        limit: i64,
    ) -> Result<Vec<super::m2::GateRow>, StoreError> {
        self.ensure_inbox_tables()?;
        let mut stmt = self.conn.prepare(q::LIST_INBOX_GATES)?;
        let rows = stmt.query_map(
            params![now_ms, after.at_ms, after.key, limit],
            super::m2::map_gate_row,
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }
}

fn map_device(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<InboxDevice, StoreError>> {
    let key: Vec<u8> = row.get(1)?;
    let Ok(public_key) = <[u8; 32]>::try_from(key.as_slice()) else {
        return Ok(Err(StoreError::InvalidUuid("inbox_devices.public_key")));
    };
    Ok(Ok(InboxDevice {
        kid: row.get(0)?,
        public_key,
        label: row.get(2)?,
        paired_at_ms: row.get(3)?,
        revoked_at_ms: row.get(4)?,
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn pages_list_every_device_once() {
        let store = Store::open_in_memory().unwrap();
        // Equal pairing times straddle a page boundary: the key ID breaks the tie.
        for n in 0..7u8 {
            let device = InboxDevice {
                kid: format!("kid-{n}"),
                public_key: [n; 32],
                label: "phone".into(),
                paired_at_ms: 1_000 + i64::from(n / 3),
                revoked_at_ms: None,
            };
            store.insert_inbox_device(&device).unwrap();
        }
        let mut after = Cursor::START;
        let mut seen = Vec::new();
        loop {
            let page = store.list_inbox_devices(&after, 2).unwrap();
            let Some(last) = page.last() else { break };
            after = Cursor {
                at_ms: last.paired_at_ms,
                key: last.kid.clone().into_bytes(),
            };
            seen.extend(page.into_iter().map(|d| d.kid));
        }
        assert_eq!(seen.len(), 7);
        seen.dedup();
        assert_eq!(seen.len(), 7);
        assert_eq!(Cursor::decode(&after.encode()), Some(after));
        assert_eq!(Cursor::decode("1.abc"), None);
    }
}
