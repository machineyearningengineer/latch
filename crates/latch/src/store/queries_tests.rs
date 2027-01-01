//! `gate-sql`: every registered query plan is indexed.

use super::*;
use crate::store::schema;
use uuid::Uuid;

#[test]
fn gate_sql_all_registered_queries_indexed() {
    let conn = Connection::open_in_memory().unwrap();
    schema::initialize(&conn).unwrap();
    conn.execute_batch(schema::TASKS_DDL).unwrap();
    conn.execute_batch(schema::CALLS_DDL).unwrap();
    conn.execute_batch(crate::store::queries_inbox::INBOX_DDL)
        .unwrap();
    conn.execute_batch(super::super::browser::BROWSER_DDL)
        .unwrap();
    conn.execute_batch(super::super::browser::queries::BROWSER_LEASE_DDL)
        .unwrap();

    conn.execute_batch(super::super::queries_custody::MOVES_DDL)
        .unwrap();
    conn.execute_batch(super::super::queries_custody::RENEWALS_DDL)
        .unwrap();

    let owner_id = Uuid::now_v7().as_bytes().to_vec();
    conn.execute(
        INSERT_PRINCIPAL,
        rusqlite::params![
            owner_id,
            1i64,
            1i64,
            "local-owner",
            Option::<Vec<u8>>::None,
            Option::<Vec<u8>>::None,
            Option::<String>::None,
            Option::<Vec<u8>>::None,
            1_700_000_000_000i64
        ],
    )
    .unwrap();

    let policy_hash = vec![9u8; 32];
    conn.execute(
        INSERT_POLICY_IF_ABSENT,
        rusqlite::params![policy_hash, b"snap".as_slice()],
    )
    .unwrap();

    for idx in 0..64u32 {
        let acct_id = Uuid::now_v7().as_bytes().to_vec();
        let lease_id = Uuid::now_v7().as_bytes().to_vec();
        let gate_id = Uuid::now_v7().as_bytes().to_vec();
        let route = format!("route-{idx:03}");
        let ts = 1_700_000_000_000i64 + i64::from(idx) * 3_600_000;

        conn.execute(
            UPSERT_ACCOUNT,
            rusqlite::params![
                acct_id,
                owner_id,
                route,
                "http",
                format!("https://api-{idx}.example.com"),
                Option::<String>::None,
                Option::<String>::None,
                "{}",
                ts,
            ],
        )
        .unwrap();
        conn.execute(
            INSERT_ACCOUNT_SECRET,
            rusqlite::params![acct_id, vec![1u8; 48], ts],
        )
        .unwrap();
        conn.execute(
            INSERT_LEASE,
            rusqlite::params![
                lease_id,
                lease_id,
                Option::<Vec<u8>>::None,
                owner_id,
                Option::<Vec<u8>>::None,
                Option::<Vec<u8>>::None,
                policy_hash,
                Some(1_000_000i64),
                ts + 600_000,
            ],
        )
        .unwrap();
        conn.execute(
            INSERT_GATE_IF_ABSENT,
            rusqlite::params![
                gate_id,
                lease_id,
                route,
                vec![u8::try_from(idx).unwrap_or(0); 32],
                format!("Confirm call {idx}?"),
                ts + 300_000,
                ts,
                64,
            ],
        )
        .unwrap();
        conn.execute(
            UPSERT_REPO_TRUST,
            rusqlite::params![format!("/tmp/repo-{idx}"), vec![3u8; 32], ts],
        )
        .unwrap();
        conn.execute(
            UPSERT_UPSTREAM_SESSION,
            rusqlite::params![
                route,
                "default",
                format!("sess-{idx}"),
                "2025-11-25",
                ts,
                "u"
            ],
        )
        .unwrap();
        conn.execute(
            UPSERT_PAIRED_HUB,
            rusqlite::params![
                format!("hub-{idx}"),
                "https://hub.example.com",
                vec![4u8; 32],
                ts
            ],
        )
        .unwrap();
        conn.execute(
            INSERT_OAUTH_PENDING,
            rusqlite::params![format!("state-{idx}"), route, vec![2u8; 32], ts + 600_000],
        )
        .unwrap();
        conn.execute(
            INSERT_EVENT,
            rusqlite::params![
                Uuid::now_v7().as_bytes().to_vec(),
                lease_id,
                owner_id,
                Option::<Vec<u8>>::None,
                route,
                Some("gpt-4o-mini"),
                1i64,
                200i64,
                420i64,
                100i64,
                50i64,
                0i64,
                0i64,
                45i64,
                Some("2026-12-01"),
            ],
        )
        .unwrap();
        conn.execute(
            UPSERT_BUDGET_COUNTER,
            rusqlite::params![2i64, route.as_bytes(), ts, 1i64, 0i64, 45i64],
        )
        .unwrap();
    }

    conn.execute(
        INSERT_KEY_CANARY_IF_ABSENT,
        rusqlite::params![vec![7u8; 40]],
    )
    .unwrap();

    conn.execute_batch("ANALYZE;").unwrap();
    let plans = audit_query_plans(&conn).unwrap();
    let added = crate::store::queries_inbox::INBOX_QUERIES
        .iter()
        .chain(crate::store::browser::queries::BROWSER_LEASE_QUERIES)
        .chain(crate::store::queries_custody::MOVE_QUERIES)
        .filter(|q| q.explainable)
        .count();
    assert_eq!(plans.len(), 60 + added + 14);
}
