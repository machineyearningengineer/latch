//! Standing grants (SEAM C3, C4): a person's lasting yes for one agent, Identity, origin and
//! consequence class, until it expires or is revoked.
//!
//! Lane N owns listing and revoking them here and in the inbox. Lane E2 owns what they mean:
//! which classes may be granted (never `pay`, `send`, `delete` or `unknown`), when an approval
//! offers one, and calling [`Store::find_standing_grant`] when it decides.

use rusqlite::{OptionalExtension, params};
use uuid::Uuid;

use super::queries_inbox as q;
use super::{Store, StoreError, decode_uuid};

/// Default lifetime of a standing grant: 30 days (latch PLAN L4).
pub const DEFAULT_GRANT_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1_000;

/// What a standing grant covers. All four must match exactly.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GrantScope {
    pub agent: String,
    pub identity: String,
    /// WHATWG-serialized origin, as SEAM's `Origin` spells it.
    pub origin: String,
    /// SEAM `ConsequenceClass`, such as `submit`.
    pub class: String,
}

/// Classes a standing grant may cover. SEAM C3: never `pay`, `send`, `delete` or `unknown`.
pub const GRANTABLE_CLASSES: &[&str] = &["read", "navigate", "input", "submit", "login"];

impl GrantScope {
    /// Whether this scope is one a standing grant may hold: SEAM's agent and Identity name
    /// patterns, a WHATWG-serialized http(s) origin, and a grantable class.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let agent = self.agent.len() <= 64
            && self.agent.bytes().enumerate().all(|(i, b)| {
                b.is_ascii_alphanumeric() || (i > 0 && matches!(b, b'.' | b'_' | b'-'))
            });
        let identity =
            self.identity.len() <= 63
                && self.identity.bytes().enumerate().all(|(i, b)| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || (i > 0 && b == b'-')
                });
        let origin = url::Url::parse(&self.origin).is_ok_and(|u| {
            matches!(u.scheme(), "http" | "https")
                && u.port() != Some(0)
                && u.origin().ascii_serialization() == self.origin
        });
        !self.agent.is_empty()
            && !self.identity.is_empty()
            && agent
            && identity
            && origin
            && GRANTABLE_CLASSES.contains(&self.class.as_str())
    }
}

/// A stored standing grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingGrant {
    pub id: [u8; 16],
    pub scope: GrantScope,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
    /// The gate whose approval made it, if any.
    pub source_gate: Option<[u8; 16]>,
}

impl Store {
    pub(crate) fn ensure_inbox_tables(&self) -> Result<(), StoreError> {
        self.conn.execute_batch(q::INBOX_DDL)?;
        Ok(())
    }

    /// Records a standing grant for `scope` until `expires_at_ms`.
    pub fn insert_standing_grant(
        &self,
        scope: &GrantScope,
        now_ms: i64,
        expires_at_ms: i64,
        source_gate: Option<[u8; 16]>,
    ) -> Result<[u8; 16], StoreError> {
        if !scope.is_valid() {
            return Err(StoreError::InvalidGrant);
        }
        self.ensure_inbox_tables()?;
        let id = *Uuid::now_v7().as_bytes();
        self.conn.execute(
            q::INSERT_STANDING_GRANT,
            params![
                id.as_slice(),
                scope.agent,
                scope.identity,
                scope.origin,
                scope.class,
                now_ms,
                expires_at_ms,
                source_gate.as_ref().map(<[u8; 16]>::as_slice),
            ],
        )?;
        Ok(id)
    }

    /// Up to `limit` live grants (unexpired, unrevoked), soonest expiry first, after `after`.
    pub fn list_standing_grants(
        &self,
        now_ms: i64,
        after: &super::inbox::Cursor,
        limit: i64,
    ) -> Result<Vec<StandingGrant>, StoreError> {
        self.ensure_inbox_tables()?;
        let mut stmt = self.conn.prepare(q::LIST_STANDING_GRANTS)?;
        let rows = stmt.query_map(params![now_ms, after.at_ms, after.key, limit], map_grant)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// The live grant for exactly this scope, if any.
    pub fn find_standing_grant(
        &self,
        scope: &GrantScope,
        now_ms: i64,
    ) -> Result<Option<StandingGrant>, StoreError> {
        self.ensure_inbox_tables()?;
        self.conn
            .query_row(
                q::FIND_STANDING_GRANT,
                params![
                    scope.agent,
                    scope.identity,
                    scope.origin,
                    scope.class,
                    now_ms
                ],
                map_grant,
            )
            .optional()?
            .transpose()
    }

    /// Revokes a grant at once. Returns whether a live grant was revoked.
    pub fn revoke_standing_grant(&self, id: [u8; 16], now_ms: i64) -> Result<bool, StoreError> {
        self.ensure_inbox_tables()?;
        Ok(self
            .conn
            .execute(q::REVOKE_STANDING_GRANT, params![id.as_slice(), now_ms])?
            == 1)
    }
}

fn map_grant(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<StandingGrant, StoreError>> {
    let id: Vec<u8> = row.get(0)?;
    let source: Option<Vec<u8>> = row.get(8)?;
    let scope = GrantScope {
        agent: row.get(1)?,
        identity: row.get(2)?,
        origin: row.get(3)?,
        class: row.get(4)?,
    };
    let (created_at_ms, expires_at_ms, revoked_at_ms) = (row.get(5)?, row.get(6)?, row.get(7)?);
    Ok((|| {
        Ok(StandingGrant {
            id: decode_uuid(&id, "standing_grants.id")?,
            scope,
            created_at_ms,
            expires_at_ms,
            revoked_at_ms,
            source_gate: source
                .map(|s| decode_uuid(&s, "standing_grants.source_gate"))
                .transpose()?,
        })
    })())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn scope(class: &str) -> GrantScope {
        GrantScope {
            agent: "jobs".into(),
            identity: "mac-chrome".into(),
            origin: "https://shop.example".into(),
            class: class.into(),
        }
    }

    #[test]
    fn grants_match_exactly_expire_and_revoke_at_once() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .insert_standing_grant(&scope("submit"), 1_000, 5_000, None)
            .unwrap();
        assert_eq!(
            store
                .find_standing_grant(&scope("submit"), 2_000)
                .unwrap()
                .unwrap()
                .id,
            id
        );
        assert!(
            store
                .find_standing_grant(&scope("navigate"), 2_000)
                .unwrap()
                .is_none()
        );
        let mut other = scope("submit");
        other.origin = "https://shop.example:8443".into();
        assert!(store.find_standing_grant(&other, 2_000).unwrap().is_none());
        assert!(
            store
                .find_standing_grant(&scope("submit"), 5_000)
                .unwrap()
                .is_none()
        );
        let start = super::super::inbox::Cursor::START;
        assert_eq!(
            store.list_standing_grants(2_000, &start, 50).unwrap().len(),
            1
        );
        assert!(store.revoke_standing_grant(id, 3_000).unwrap());
        assert!(!store.revoke_standing_grant(id, 3_001).unwrap());
        assert!(
            store
                .find_standing_grant(&scope("submit"), 3_000)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .list_standing_grants(3_000, &start, 50)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn pages_list_every_grant_once() {
        use super::super::inbox::Cursor;
        let store = Store::open_in_memory().unwrap();
        // Equal expiries straddle a page boundary: the ID breaks the tie.
        for n in 0..7 {
            let mut s = scope("submit");
            s.origin = format!("https://s{n}.example");
            store
                .insert_standing_grant(&s, 1, 10_000 + n / 3, None)
                .unwrap();
        }
        let mut after = Cursor::START;
        let mut seen = Vec::new();
        loop {
            let page = store.list_standing_grants(2, &after, 2).unwrap();
            let Some(last) = page.last() else { break };
            after = Cursor {
                at_ms: last.expires_at_ms,
                key: last.id.to_vec(),
            };
            seen.extend(page.iter().map(|g| g.id));
        }
        seen.dedup();
        assert_eq!(seen.len(), 7);
        assert_eq!(Cursor::decode(&after.encode()), Some(after));
    }

    #[test]
    fn a_grant_never_covers_pay_send_delete_unknown_or_a_misspelt_origin() {
        let store = Store::open_in_memory().unwrap();
        for class in ["pay", "send", "delete", "unknown", "write"] {
            assert!(
                store
                    .insert_standing_grant(&scope(class), 1, 2, None)
                    .is_err()
            );
        }
        for origin in [
            "https://Shop.example",
            "https://shop.example/",
            "https://shop.example:443",
            "https://shop.example:0",
            "ftp://x.example",
        ] {
            let mut s = scope("submit");
            s.origin = origin.into();
            assert!(!s.is_valid(), "{origin}");
        }
        let mut s = scope("submit");
        s.identity = "Mac".into();
        assert!(!s.is_valid());
    }
}
