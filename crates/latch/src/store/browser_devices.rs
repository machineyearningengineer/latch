//! The devices a person lets sync their logins to a relay host (SEAM C2, Membership).
//!
//! A relay host asks about each device key paired with it, and a person allows it here. The
//! revocation log alone says a device was removed, and that is final for its key: no request or
//! grant brings it back.

use rusqlite::{OptionalExtension, Row, params};

use super::queries_browser as q;
use super::{Store, StoreError};

/// The most devices of one relay host that wait for a person at once. It asks again about any
/// past that at its next sync.
pub const MAX_WAITING_DEVICES: usize = 64;

/// A device key paired with a relay host, as that host reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// The relay host's key ID.
    pub host_kid: String,
    /// The device's own.
    pub kid: String,
    /// The name the relay host gave it: untrusted text.
    pub label: String,
    pub requested_at_ms: i64,
    pub granted_at_ms: Option<i64>,
    pub removed: bool,
}

impl Device {
    /// When a person allowed it, while it may still sync.
    #[must_use]
    pub const fn member_since(&self) -> Option<i64> {
        if self.removed {
            None
        } else {
            self.granted_at_ms
        }
    }
}

fn device_row(r: &Row<'_>) -> rusqlite::Result<Device> {
    Ok(Device {
        host_kid: r.get(0)?,
        kid: r.get(1)?,
        label: r.get(2)?,
        requested_at_ms: r.get(3)?,
        granted_at_ms: r.get(4)?,
        removed: r.get(5)?,
    })
}

impl Store {
    /// Records that a relay host asked about a device, and returns what is known of it. `None`,
    /// recording nothing, once the host's own key is no longer pinned, or for a new device while
    /// `MAX_WAITING_DEVICES` of its others wait for a person.
    pub fn request_device(
        &self,
        host_kid: &str,
        kid: &str,
        label: &str,
        now_ms: i64,
    ) -> Result<Option<Device>, StoreError> {
        if self.relay_host(host_kid)?.is_none() {
            return Ok(None);
        }
        // The host asks again at every sync, so nothing is written unless something changed.
        let known = self.device(host_kid, kid)?;
        if known.as_ref().is_some_and(|d| d.label == label) {
            return Ok(known);
        }
        let tx = self.browser_write()?;
        if self.relay_host(host_kid)?.is_none() {
            return Ok(None);
        }
        let waiting: i64 =
            tx.query_row(q::COUNT_WAITING_DEVICES, params![host_kid], |r| r.get(0))?;
        if known.is_none() && usize::try_from(waiting).is_ok_and(|n| n >= MAX_WAITING_DEVICES) {
            return Ok(None);
        }
        tx.execute(q::UPSERT_DEVICE, params![host_kid, kid, label, now_ms])?;
        tx.commit()?;
        self.device(host_kid, kid)
    }

    pub fn device(&self, host_kid: &str, kid: &str) -> Result<Option<Device>, StoreError> {
        let mut stmt = self.conn.prepare_cached(q::SELECT_DEVICE)?;
        Ok(stmt
            .query_row(params![host_kid, kid], device_row)
            .optional()?)
    }

    /// Whether a device's or relay host's key was removed. The log keeps that for good.
    pub fn device_revoked(&self, kid: &str) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .query_row(q::DEVICE_REVOKED, params![kid], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// Every device a pinned relay host asked about, removed ones too.
    pub fn devices(&self) -> Result<Vec<Device>, StoreError> {
        let mut stmt = self.conn.prepare_cached(q::LIST_DEVICES)?;
        let rows = stmt.query_map([], device_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Lets a device sync logins to a relay host that asked about it. Returns false, changing
    /// nothing, if it already may, was removed, or was never asked about.
    pub fn grant_device(&self, host_kid: &str, kid: &str, now_ms: i64) -> Result<bool, StoreError> {
        let tx = self.browser_write()?;
        let granted = tx.execute(q::GRANT_DEVICE, params![host_kid, kid, now_ms])? > 0;
        tx.commit()?;
        Ok(granted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{BrowserRevoke, RelayHost};

    fn store() -> Store {
        let store = Store::open_in_memory().unwrap();
        store.ensure_browser_tables().unwrap();
        for kid in ["home", "office"] {
            assert!(store.trust_relay_host(&relay_host(kid)).unwrap());
        }
        store
    }

    fn relay_host(kid: &str) -> RelayHost {
        RelayHost {
            kid: kid.into(),
            public_key: [1; 32],
            added_at_ms: 1,
        }
    }

    #[test]
    fn a_device_is_a_member_from_the_grant_until_it_is_removed() {
        let store = store();
        assert!(!store.grant_device("home", "laptop", 1).unwrap());
        let asked = store.request_device("home", "laptop", "Laptop", 2).unwrap();
        assert_eq!(asked.unwrap().member_since(), None);
        assert!(store.grant_device("home", "laptop", 3).unwrap());
        assert!(!store.grant_device("home", "laptop", 4).unwrap());
        // It asks again with a new name: the grant and the first request stay.
        let again = store.request_device("home", "laptop", "Work", 5).unwrap();
        let again = again.unwrap();
        assert_eq!((&*again.label, again.requested_at_ms), ("Work", 2));
        assert_eq!(again.member_since(), Some(3));

        store
            .revoke_browser(BrowserRevoke::Device("laptop"), 6)
            .unwrap();
        assert!(!store.grant_device("home", "laptop", 7).unwrap());
        let again = store.request_device("home", "laptop", "Work", 8).unwrap();
        assert_eq!(again.unwrap().member_since(), None);
    }

    /// Removed before anyone allowed it, or before this host asked: allowing it does nothing.
    #[test]
    fn a_key_removed_before_its_grant_stays_out() {
        let store = store();
        store.request_device("home", "phone", "Phone", 1).unwrap();
        store
            .revoke_browser(BrowserRevoke::Device("phone"), 2)
            .unwrap();
        store.request_device("office", "phone", "Phone", 3).unwrap();
        for host in ["home", "office"] {
            assert!(!store.grant_device(host, "phone", 4).unwrap());
            let device = store.device(host, "phone").unwrap().unwrap();
            assert!(device.removed && device.granted_at_ms.is_none());
        }
    }

    /// Each relay host needs its own grant, and one that is no longer pinned gets nothing.
    #[test]
    fn a_grant_is_for_one_relay_host() {
        let store = store();
        for host in ["home", "office"] {
            store.request_device(host, "laptop", "Laptop", 1).unwrap();
        }
        assert!(store.grant_device("home", "laptop", 2).unwrap());
        let other = store.device("office", "laptop").unwrap().unwrap();
        assert_eq!(other.member_since(), None);
        assert_eq!(store.devices().unwrap().len(), 2);

        store
            .revoke_browser(BrowserRevoke::Device("home"), 3)
            .unwrap();
        let left = store.devices().unwrap();
        assert_eq!(left, [other]);
        for kid in ["laptop", "new"] {
            assert_eq!(store.request_device("home", kid, "x", 4).unwrap(), None);
        }
        assert_eq!(store.device("home", "new").unwrap(), None);

        // Its key stays out: no person can pin it again, so it asks about nothing.
        let again = store.trust_relay_host(&relay_host("home"));
        assert!(matches!(again, Err(StoreError::RelayHostRemoved)));
        assert_eq!(store.relay_host("home").unwrap(), None);
    }

    /// A relay host cannot fill the store. Deciding about a device makes room for another.
    #[test]
    fn only_so_many_devices_wait_at_once() {
        let store = store();
        let ask = |host: &str, kid: &str| store.request_device(host, kid, "x", 1).unwrap();
        for i in 0..MAX_WAITING_DEVICES {
            assert!(ask("home", &format!("d{i}")).is_some());
        }
        assert_eq!(ask("home", "new"), None);
        assert!(ask("home", "d0").is_some() && ask("office", "new").is_some());
        assert!(store.grant_device("home", "d0", 2).unwrap());
        assert!(ask("home", "new").is_some());
        assert_eq!(ask("home", "newer"), None);
        store
            .revoke_browser(BrowserRevoke::Device("d1"), 3)
            .unwrap();
        assert!(ask("home", "newer").is_some());
    }
}
