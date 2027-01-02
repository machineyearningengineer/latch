//! Paired inbox devices, their push subscriptions, and paging through what the inbox lists.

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

/// A device's Web Push subscription (RFC 8030, keys per RFC 8291).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushSubscription {
    pub kid: String,
    pub endpoint: String,
    /// The browser's P-256 key, uncompressed (65 bytes).
    pub p256dh: Vec<u8>,
    /// The 16-byte authentication secret.
    pub auth: Vec<u8>,
}

/// How long the Hub remembers that it already notified an item.
pub const NOTIFIED_KEEP_MS: i64 = 24 * 60 * 60 * 1_000;
/// How long after a push about an ended login that reached no device the next one goes.
pub(crate) const LOGIN_RETRY_MS: i64 = 60 * 1_000;
/// How long a recovered device may ask again, if the answer never reached it.
pub const REPEAT_MS: i64 = 24 * 60 * 60 * 1_000;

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
    /// Its push subscription goes with it, in the same transaction.
    pub fn revoke_inbox_device(&self, kid: &str, now_ms: i64) -> Result<bool, StoreError> {
        self.ensure_inbox_tables()?;
        let tx = self.conn.unchecked_transaction()?;
        let revoked = tx.execute(q::REVOKE_INBOX_DEVICE, params![kid, now_ms])? == 1;
        tx.execute(q::DELETE_INBOX_PUSH, params![kid])?;
        tx.commit()?;
        Ok(revoked)
    }

    /// Stores the hash of a new recovery code in place of any earlier one.
    pub fn put_inbox_recovery(&self, hash: &[u8; 32], now_ms: i64) -> Result<(), StoreError> {
        self.ensure_inbox_tables()?;
        self.conn
            .execute(q::REPLACE_INBOX_RECOVERY, params![hash.as_slice(), now_ms])?;
        Ok(())
    }

    /// Burns the recovery code hashed as `used` for `next`, unpairs every device, ends every
    /// standing browser grant and pairs `device`, all or nothing. With `replaces`, that device
    /// may replace the passkey. Returns the devices it unpaired, or `None`, changing nothing,
    /// if the code is wrong or the key was paired before. A device whose answer was lost may
    /// ask again with the same code for [`REPEAT_MS`]; only `next` then changes.
    pub fn recover_inbox(
        &self,
        used: &[u8; 32],
        next: &[u8; 32],
        device: &InboxDevice,
        replaces: bool,
    ) -> Result<Option<Vec<String>>, StoreError> {
        self.ensure_inbox_tables()?;
        self.ensure_browser_tables()?;
        let now_ms = device.paired_at_ms;
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let known = self.get_inbox_device(&device.kid)?.is_some();
        if known {
            let since = now_ms - REPEAT_MS;
            let repeated = tx.execute(
                q::REPEAT_INBOX_RECOVERY,
                params![used.as_slice(), next.as_slice(), device.kid, since],
            )?;
            tx.commit()?;
            return Ok((repeated == 1).then(Vec::new));
        }
        let burned = tx.execute(
            q::USE_INBOX_RECOVERY,
            params![
                used.as_slice(),
                next.as_slice(),
                now_ms,
                device.kid,
                replaces
            ],
        )?;
        if burned != 1 {
            tx.rollback()?;
            return Ok(None);
        }
        tx.execute(q::REVOKE_BROWSER_GRANTS, params![now_ms])?;
        let mut gone = Vec::new();
        loop {
            // Each page is unpaired before the next is read, so the first page is always new.
            let page = self.list_inbox_devices(&Cursor::START, 100)?;
            if page.is_empty() {
                break;
            }
            for old in page {
                tx.execute(q::REVOKE_INBOX_DEVICE, params![old.kid, now_ms])?;
                tx.execute(q::DELETE_INBOX_PUSH, params![old.kid])?;
                gone.push(old.kid);
            }
        }
        self.insert_inbox_device(device)?;
        tx.commit()?;
        Ok(Some(gone))
    }

    /// The recovered device that may still replace the operator's passkey.
    pub fn inbox_passkey_replacer(&self) -> Result<Option<String>, StoreError> {
        self.ensure_inbox_tables()?;
        Ok(self
            .conn
            .query_row(q::SELECT_INBOX_PASSKEY_REPLACER, [], |row| row.get(0))
            .optional()?
            .flatten())
    }

    /// Ends that permission: the passkey was replaced, or used, so it is not lost.
    pub fn clear_inbox_passkey_replacer(&self) -> Result<(), StoreError> {
        self.ensure_inbox_tables()?;
        self.conn.execute(q::CLEAR_INBOX_PASSKEY_REPLACER, [])?;
        Ok(())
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

    /// Stores or replaces a paired device's push subscription. Returns `false`, storing
    /// nothing, if the device is not (or no longer) paired.
    pub fn put_push_subscription(
        &self,
        sub: &PushSubscription,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        self.ensure_inbox_tables()?;
        Ok(self.conn.execute(
            q::UPSERT_INBOX_PUSH,
            params![sub.kid, sub.endpoint, sub.p256dh, sub.auth, now_ms],
        )? == 1)
    }

    /// Every stored subscription, a page at a time.
    pub fn list_push_subscriptions(&self) -> Result<Vec<PushSubscription>, StoreError> {
        self.ensure_inbox_tables()?;
        let mut stmt = self.conn.prepare(q::LIST_INBOX_PUSH)?;
        let mut out: Vec<PushSubscription> = Vec::new();
        loop {
            let after = out.last().map_or_else(String::new, |s| s.kid.clone());
            let page: Vec<PushSubscription> = stmt
                .query_map(params![after, 100i64], map_push)?
                .collect::<Result<_, _>>()?;
            let done = page.len() < 100;
            out.extend(page);
            if done {
                return Ok(out);
            }
        }
    }

    /// This device's subscription, if it has one.
    pub fn get_push_subscription(&self, kid: &str) -> Result<Option<PushSubscription>, StoreError> {
        self.ensure_inbox_tables()?;
        Ok(self
            .conn
            .query_row(q::SELECT_INBOX_PUSH, params![kid], map_push)
            .optional()?)
    }

    /// Drops a device's subscription; with `endpoint`, only if it is still that one.
    pub fn delete_push_subscription(
        &self,
        kid: &str,
        endpoint: Option<&str>,
    ) -> Result<(), StoreError> {
        self.ensure_inbox_tables()?;
        match endpoint {
            Some(e) => self
                .conn
                .execute(q::DELETE_INBOX_PUSH_ENDPOINT, params![kid, e])?,
            None => self.conn.execute(q::DELETE_INBOX_PUSH, params![kid])?,
        };
        Ok(())
    }

    /// Records that `item` was notified. Returns `true` only the first time, so a restart or
    /// a second Hub loop never notifies the same item twice.
    pub fn mark_inbox_notified(&self, item: &str, now_ms: i64) -> Result<bool, StoreError> {
        self.ensure_inbox_tables()?;
        self.conn
            .execute(q::PRUNE_INBOX_NOTIFIED, params![now_ms - NOTIFIED_KEEP_MS])?;
        Ok(self
            .conn
            .execute(q::INSERT_INBOX_NOTIFIED, params![item, now_ms])?
            == 1)
    }

    /// Whether to push that the login `id` ended. Not again once [`Self::login_notice_sent`]; until
    /// then, again after [`LOGIN_RETRY_MS`], as the network may be down when the daemon starts.
    pub(crate) fn claim_login_notice(&self, id: &str, now_ms: i64) -> Result<bool, StoreError> {
        self.ensure_inbox_tables()?;
        // Asked every second while a login is ended, so it only reads if there is nothing to do.
        let next: Option<i64> = self
            .conn
            .query_row(q::SELECT_LOGIN_NOTICE, params![id], |row| row.get(0))
            .optional()?;
        if next.is_some_and(|next| next > now_ms) {
            return Ok(false);
        }
        let claim = params![id, now_ms + LOGIN_RETRY_MS, now_ms];
        Ok(self.conn.execute(q::PUT_LOGIN_NOTICE, claim)? == 1)
    }

    /// The push reached a device's push service. Kept for good: the login may stay ended for weeks.
    pub(crate) fn login_notice_sent(&self, id: &str) -> Result<(), StoreError> {
        let sent = params![id, i64::MAX, i64::MAX];
        self.conn.execute(q::PUT_LOGIN_NOTICE, sent)?;
        Ok(())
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

fn map_push(row: &rusqlite::Row<'_>) -> rusqlite::Result<PushSubscription> {
    Ok(PushSubscription {
        kid: row.get(0)?,
        endpoint: row.get(1)?,
        p256dh: row.get(2)?,
        auth: row.get(3)?,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn device(n: u8, at: i64) -> InboxDevice {
        InboxDevice {
            kid: format!("kid-{n}"),
            public_key: [n; 32],
            label: "phone".into(),
            paired_at_ms: at,
            revoked_at_ms: None,
        }
    }

    #[test]
    fn a_recovery_code_works_once_and_leaves_one_device() {
        let store = Store::open_in_memory().unwrap();
        store.put_inbox_recovery(&[8; 32], 1).unwrap();
        store.put_inbox_recovery(&[1; 32], 1).unwrap();
        // More than a page of them.
        for n in 0..150 {
            store.insert_inbox_device(&device(n, 1)).unwrap();
        }
        let new = device(200, 2);
        let recover = |used: u8, next: u8, device: &InboxDevice, replaces: bool| {
            store.recover_inbox(&[used; 32], &[next; 32], device, replaces)
        };
        let wrong = recover(9, 2, &new, true).unwrap();
        assert_eq!(wrong, None);
        // A key that was paired before never comes back, and does not burn the code.
        let known = recover(1, 2, &device(3, 2), true);
        assert_eq!(known.unwrap(), None);
        assert_eq!(store.inbox_passkey_replacer().unwrap(), None);

        let gone = recover(1, 2, &new, true).unwrap();
        assert_eq!(gone.unwrap().len(), 150);
        assert_eq!(
            store.list_inbox_devices(&Cursor::START, 10).unwrap(),
            vec![new.clone()]
        );
        let replacer = store.inbox_passkey_replacer().unwrap();
        assert_eq!(replacer.as_deref(), Some("kid-200"));
        store.clear_inbox_passkey_replacer().unwrap();
        assert_eq!(store.inbox_passkey_replacer().unwrap(), None);

        let again = recover(1, 3, &device(201, 3), true);
        assert_eq!(again.unwrap(), None, "the code was burned");
        // The same device may have missed the answer. It gets another next code, for a while.
        assert_eq!(recover(1, 4, &new, true).unwrap(), Some(vec![]));
        let late = device(200, 2 + REPEAT_MS);
        assert_eq!(recover(1, 5, &late, true).unwrap(), None);
        assert_eq!(recover(2, 5, &device(201, 3), false).unwrap(), None);
        let next = recover(4, 5, &device(201, 3), false);
        assert_eq!(next.unwrap(), Some(vec!["kid-200".to_owned()]));
        assert_eq!(store.inbox_passkey_replacer().unwrap(), None);
        // Once unpaired it is out, whatever it still knows.
        assert_eq!(recover(1, 6, &new, true).unwrap(), None);
    }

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
