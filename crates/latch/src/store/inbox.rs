//! Paired inbox devices and the standing-grant offers beside gates.

use rusqlite::{OptionalExtension, params};

use super::grants::GrantScope;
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

    /// Records the standing grant a gate's approval may create (see `store::grants`). An
    /// offer is fixed once made, so the person approves exactly the scope they were shown:
    /// returns whether the gate now offers `scope` (`false` if it already offers another).
    pub fn put_inbox_offer(
        &self,
        gate_id: [u8; 16],
        scope: &GrantScope,
    ) -> Result<bool, StoreError> {
        if !scope.is_valid() {
            return Err(StoreError::InvalidGrant);
        }
        self.ensure_inbox_tables()?;
        self.conn.execute(
            q::INSERT_INBOX_OFFER,
            params![
                gate_id.as_slice(),
                scope.agent,
                scope.identity,
                scope.origin,
                scope.class
            ],
        )?;
        Ok(self.get_inbox_offer(gate_id)?.as_ref() == Some(scope))
    }

    /// The standing grant offered beside a gate, if any.
    pub fn get_inbox_offer(&self, gate_id: [u8; 16]) -> Result<Option<GrantScope>, StoreError> {
        self.ensure_inbox_tables()?;
        Ok(self
            .conn
            .query_row(q::SELECT_INBOX_OFFER, params![gate_id.as_slice()], |row| {
                Ok(GrantScope {
                    agent: row.get(0)?,
                    identity: row.get(1)?,
                    origin: row.get(2)?,
                    class: row.get(3)?,
                })
            })
            .optional()?)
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
