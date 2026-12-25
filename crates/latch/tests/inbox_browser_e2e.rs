//! Browser requests, human steps and standing grants in the inbox, end to end: gates the
//! browser policy opens are listed, approved with the software passkey, and leave grants the
//! person can revoke.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/inbox.rs"]
mod support;
use latch::browser::policy::{self, Operation, Spend};
use latch::browser::provider::ProviderKey;
use latch::custody::crypto::MasterKey;
use latch::store::BrowserGate;
use latch_kernel::browser::{Class, LoginKind};
use support::*;

const ORIGIN: &str = "https://shop.example";

/// The gate the policy opens for `class`, if it opens one.
fn ask(store: &Store, class: Class, evidence: Option<&Value>) -> Option<BrowserGate> {
    let op = Operation {
        operation_id: "op-1",
        lease_id: "lease-1",
        lease_ends_at_ms: i64::MAX,
        identity: "mac-chrome",
        origin: ORIGIN,
        class,
        epoch: 3,
        ticket: "ticket-3",
        password_field: false,
        login: LoginKind::Credentials,
        evidence,
    };
    let key = ProviderKey::from_master(&MasterKey::generate().unwrap());
    let now = now_unix_ms();
    policy::decide(store, &key, "agent-a", &op, Spend::default(), true, now)
        .unwrap()
        .gate
}

async fn start(hub: &mut Hub, device: &Device, id: &str, remember: bool) -> (StatusCode, Value) {
    let op = json!({"type": "browser_approve_start", "request": id, "remember": remember});
    api(hub, device, op).await
}

async fn list(hub: &mut Hub, device: &Device) -> Value {
    api(hub, device, json!({"type": "list"})).await.1
}

fn outcome(store: &Store, id: &str) -> Option<String> {
    store.browser_gate(id).unwrap().unwrap().outcome
}

#[tokio::test]
async fn browser_requests_are_approved_and_their_grants_listed_and_revoked() {
    let mut hub = start_hub("browser_viewer_url = \"https://relay.example/view\"\n").await;
    let device = paired(&mut hub, [2; 32]).await;
    let store = Store::open(&hub.home.join("state.db")).unwrap();
    store.ensure_browser_tables().unwrap();
    let ok = StatusCode::OK;
    let conflict = StatusCode::CONFLICT;

    let site = ask(&store, Class::Navigate, None).unwrap();
    let id = site.request_id.as_str();
    let seen = list(&mut hub, &device).await;
    let item = &seen["browser"][0];
    assert_eq!(
        (&item["kind"], &item["id"]),
        (&json!("browser"), &json!(id))
    );
    assert_eq!(item["headline"], "agent-a wants to open the site");
    assert_eq!(item["remember"], true);
    assert_eq!(seen["viewer"], "https://relay.example/view");
    assert_eq!(seen["grants"], json!([]));

    // Nothing is approved without the enrolled passkey.
    assert_eq!(start(&mut hub, &device, id, true).await.0, conflict);
    enroll(&mut hub, &device).await;

    // An assertion for "once" cannot approve "remember", nor the other way round.
    let (_, once) = start(&mut hub, &device, id, false).await;
    let (_, keep) = start(&mut hub, &device, id, true).await;
    let (status, _) = approve_finish(&mut hub, &device, &keep, &once).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(outcome(&store, id), None);

    let (_, keep) = start(&mut hub, &device, id, true).await;
    assert_eq!(approve_finish(&mut hub, &device, &keep, &keep).await.0, ok);
    assert_eq!(outcome(&store, id).as_deref(), Some("approved"));
    // The other open ceremony for the same request can no longer answer it.
    assert_eq!(
        approve_finish(&mut hub, &device, &once, &once).await.0,
        conflict
    );

    // The approval left one grant, which answers the next request; revoking it asks again.
    let seen = list(&mut hub, &device).await;
    assert_eq!(seen["browser"], json!([]));
    let grant = &seen["grants"][0];
    assert_eq!(
        (&grant["agent"], &grant["origin"], &grant["class"]),
        (&json!("agent-a"), &json!(ORIGIN), &json!("navigate"))
    );
    assert!(ask(&store, Class::Navigate, None).is_none());
    let revoke = json!({"type": "revoke_grant", "grant": grant["id"]});
    assert_eq!(api(&mut hub, &device, revoke.clone()).await.0, ok);
    assert_eq!(api(&mut hub, &device, revoke).await.0, conflict);
    assert_eq!(list(&mut hub, &device).await["grants"], json!([]));

    // Approved once: no grant. Denied: no passkey, and it is final.
    let again = ask(&store, Class::Navigate, None).unwrap().request_id;
    let (_, once) = start(&mut hub, &device, &again, false).await;
    assert_eq!(approve_finish(&mut hub, &device, &once, &once).await.0, ok);
    assert_eq!(list(&mut hub, &device).await["grants"], json!([]));
    let no = ask(&store, Class::Navigate, None).unwrap().request_id;
    let (_, late) = start(&mut hub, &device, &no, true).await;
    let deny = json!({"type": "browser_deny", "request": no});
    assert_eq!(api(&mut hub, &device, deny).await.0, ok);
    assert_eq!(
        approve_finish(&mut hub, &device, &late, &late).await.0,
        conflict
    );
    assert_eq!(outcome(&store, &no).as_deref(), Some("denied"));

    // Revoking the agent's lease ends a request, even mid-ceremony.
    let cut = ask(&store, Class::Navigate, None).unwrap().request_id;
    let (_, late) = start(&mut hub, &device, &cut, true).await;
    store
        .close_browser_gates_for_lease("lease-1", now_unix_ms())
        .unwrap();
    assert_eq!(
        approve_finish(&mut hub, &device, &late, &late).await.0,
        conflict
    );
    assert_eq!(list(&mut hub, &device).await["grants"], json!([]));

    // A payment without an adapter is the person's own step: never approvable, dismissable.
    let step = ask(&store, Class::Pay, None).unwrap().request_id;
    let seen = list(&mut hub, &device).await;
    assert_eq!(seen["browser"][0]["kind"], "human_step");
    assert_eq!(start(&mut hub, &device, &step, false).await.0, conflict);
    let dismiss = json!({"type": "browser_deny", "request": step});
    assert_eq!(api(&mut hub, &device, dismiss).await.0, ok);

    // With one, the amount and payee are shown, and paying is never remembered.
    let evidence = json!({"adapter": "shop.example", "amount": "1999", "currency": "USD", "destination": "Shop Ltd"});
    let pay = ask(&store, Class::Pay, Some(&evidence)).unwrap().request_id;
    let seen = list(&mut hub, &device).await;
    let item = &seen["browser"][0];
    assert_eq!(item["amount"], json!({"minor": "1999", "currency": "USD"}));
    assert_eq!(item["fields"][4], json!(["Pays", "Shop Ltd"]));
    assert_eq!(item["remember"], false);
    assert_eq!(start(&mut hub, &device, &pay, true).await.0, conflict);
}

/// A sign-in with an agent passkey is an item like any other: who, where and as whom. Approving
/// it takes the person's own passkey, and it is never remembered.
#[tokio::test]
async fn an_agent_passkey_sign_in_is_approved_once() {
    let mut hub = start_hub("").await;
    let device = paired(&mut hub, [2; 32]).await;
    enroll(&mut hub, &device).await;
    let store = Store::open(&hub.home.join("state.db")).unwrap();
    store.ensure_browser_tables().unwrap();
    let now = now_unix_ms();
    let waiting = |id: &str| {
        let ceremony = json!({"rp_id": "shop.example", "account": "agent@shop.example",
            "verification_required": true});
        let gate = BrowserGate {
            request_id: id.into(),
            decision_id: id.into(),
            operation_id: id.into(),
            lease_id: "lease-1".into(),
            agent: "agent-a".into(),
            identity: "mac-chrome".into(),
            origin: "https://login.shop.example".into(),
            class: "passkey".into(),
            epoch: 3,
            ticket: String::new(),
            evidence: Some(ceremony.to_string()),
            kind: "ask".into(),
            grants_standing: false,
            created_at_ms: now,
            expires_at_ms: now + 60_000,
            outcome: None,
            approval_id: None,
            decided_at_ms: None,
        };
        store.insert_browser_gate(&gate).unwrap();
    };
    waiting("yes");
    let item = list(&mut hub, &device).await["browser"][0].clone();
    assert_eq!(
        item["headline"],
        "agent-a wants to sign in with its passkey"
    );
    assert_eq!(
        item["fields"],
        json!([
            ["Agent", "agent-a"],
            ["Identity", "mac-chrome"],
            ["Site", "https://login.shop.example"],
            ["Account", "agent@shop.example"],
            ["Action", "sign in once"]
        ])
    );
    assert_eq!(
        (&item["remember"], &item["amount"]),
        (&json!(false), &json!(null))
    );
    let (status, _) = start(&mut hub, &device, "yes", true).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, open) = start(&mut hub, &device, "yes", false).await;
    let (status, _) = approve_finish(&mut hub, &device, &open, &open).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outcome(&store, "yes").as_deref(), Some("approved"));

    waiting("no");
    let deny = json!({"type": "browser_deny", "request": "no"});
    assert_eq!(api(&mut hub, &device, deny).await.0, StatusCode::OK);
    assert_eq!(outcome(&store, "no").as_deref(), Some("denied"));
}
