#![allow(clippy::unwrap_used)]
//! `latch-seam` says what each request should get, and reads what latch signs.

use ed25519_dalek::{SigningKey, VerifyingKey};
use latch_seam::meaning::{LeaseChannel, LeaseGrant, LeaseState, check_lease_reply, lease_refusal};
use latch_seam::sign;
use latch_seam::types::{Envelope, LeaseReply, LeaseRequest, PayloadType, SessionLease};
use latch_seam::validate::Target;

use sha2::{Digest as _, Sha256};

use super::*;
use crate::custody::crypto::MasterKey;
use crate::store::m2::NewLease;
use crate::store::{AgentGrant, BrowserRevoke};

const NOW: i64 = 1_800_000_000_000;
const DAY: i64 = 24 * LEASE_MS;
const ROOT: [u8; 16] = [1; 16];

struct Latch {
    _dir: tempfile::TempDir,
    issuer: LeaseIssuer,
}

impl Latch {
    /// latch with one session, opened for `agent`.
    fn new(agent: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        let store = Store::open(&db).unwrap();
        let principal_id = store.ensure_local_owner(NOW).unwrap();
        store.put_policy([1; 32], b"p").unwrap();
        let row = |id, parent_id| NewLease {
            id,
            root_lease_id: ROOT,
            parent_id,
            principal_id,
            policy_hash: [1; 32],
            budget_micros: None,
            expires_at_ms: NOW + DAY,
        };
        let links = [row(ROOT, None), row([2; 16], Some(ROOT))];
        store.insert_session_leases(&links, agent).unwrap();
        let key = ProviderKey::from_master(&MasterKey::generate().unwrap());
        Self {
            _dir: dir,
            issuer: LeaseIssuer::new(db, key),
        }
    }

    fn store(&self) -> Store {
        Store::open(&self.issuer.db).unwrap()
    }

    fn grant(&self, scopes: &[&str], created_at_ms: i64, expires_at_ms: i64) {
        self.grant_for(false, scopes, created_at_ms, expires_at_ms);
    }

    fn grant_for(&self, direct: bool, scopes: &[&str], created_at_ms: i64, expires_at_ms: i64) {
        let grant = AgentGrant {
            id: "grant-1".into(),
            agent: "codex".into(),
            identities: vec!["work".into(), "home".into()],
            scopes: scopes.iter().map(|&s| s.to_owned()).collect(),
            direct,
            created_at_ms,
            expires_at_ms,
            revoked_at_ms: None,
        };
        assert!(self.store().insert_agent_grant(&grant).unwrap());
    }

    fn ask(&self, wanted: &Wanted) -> Result<Issued, Refused> {
        self.issuer.issue_fronted(Some(ROOT), wanted, NOW)
    }
}

fn session_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn wanted(agent: Option<&str>, identities: Option<&[&str]>, scopes: &[&str]) -> Wanted {
    let owned = |names: &[&str]| names.iter().map(|&n| n.to_owned()).collect::<Vec<_>>();
    Wanted {
        session_key: latch_seam::decode::b64url_encode(session_key().verifying_key().as_bytes()),
        agent: agent.map(str::to_owned),
        identities: identities.map(owned),
        scopes: owned(scopes),
    }
}

/// `wanted` as the adapter sends it.
fn request(wanted: &Wanted) -> LeaseRequest {
    let mut request = json!({"type": "lease_request", "generation": "seam/v1",
        "tool": {"name": "browser-relay", "version": "1"}, "capabilities": ["seam.lease"],
        "request_id": "r", "session_key": wanted.session_key, "scopes": wanted.scopes});
    if let Some(agent) = &wanted.agent {
        request["agent"] = json!(agent);
    }
    if let Some(identities) = &wanted.identities {
        request["identities"] = json!(identities);
    }
    serde_json::from_value(request).unwrap()
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Grant {
    None,
    Live,
    ObserveOnly,
    Expired,
    Revoked,
}

/// Every mix of grant and request gets the contract's answer.
#[test]
fn a_request_is_decided_as_the_contract_says() {
    let fronted = LeaseChannel::Fronted { agent: "codex" };
    assert_eq!(issued(fronted, false), 2 * 2 * 3 + 2 * 2);
    assert_eq!(issued(fronted, true), 2 * 2 * 3 + 2 * 2);
    // One that names no agent, or whose grant is not direct, gets nothing.
    assert_eq!(issued(LeaseChannel::Direct, true), 2 * 3 + 2);
    assert_eq!(issued(LeaseChannel::Direct, false), 0);
}

/// How many of the requests on `channel` got a lease, each as the contract says.
fn issued(channel: LeaseChannel<'_>, direct: bool) -> usize {
    use latch_seam::types::Scope;
    let mut issued = 0;
    for grant in [
        Grant::None,
        Grant::Live,
        Grant::ObserveOnly,
        Grant::Expired,
        Grant::Revoked,
    ] {
        let latch = Latch::new(Some("codex"));
        let scopes: &[&str] = match grant {
            Grant::ObserveOnly => &["observe"],
            _ => &["act", "observe"],
        };
        match grant {
            Grant::None => {}
            Grant::Expired => latch.grant_for(direct, scopes, NOW - DAY, NOW),
            _ => latch.grant_for(direct, scopes, NOW - DAY, NOW + DAY),
        }
        if grant == Grant::Revoked {
            let target = BrowserRevoke::Lease("grant-1");
            latch.store().revoke_browser(target, NOW).unwrap();
        }
        let held = (grant != Grant::None).then(|| LeaseGrant {
            agent: "codex",
            identities: &["work", "home"],
            scopes: match grant {
                Grant::ObserveOnly => &[Scope::Observe],
                _ => &[Scope::Act, Scope::Observe],
            },
            direct,
            revoked: grant == Grant::Revoked,
            expired: grant == Grant::Expired,
        });
        let state = LeaseState {
            channel,
            grant: held,
            unavailable: false,
        };
        for agent in [None, Some("codex"), Some("claude-code")] {
            for identities in [None, Some(&["work"][..]), Some(&["work", "other"][..])] {
                for scopes in [&["act"][..], &["observe"], &["observe", "act"]] {
                    let wanted = wanted(agent, identities, scopes);
                    let ours = match channel {
                        LeaseChannel::Fronted { .. } => latch.ask(&wanted),
                        LeaseChannel::Direct => latch.issuer.issue_direct(&wanted, NOW),
                    };
                    let theirs = lease_refusal(&request(&wanted), &state).map(|r| r.to_string());
                    issued += usize::from(ours.is_ok());
                    assert_eq!(
                        ours.err().map(|r| r.as_str().to_owned()),
                        theirs,
                        "{grant:?} {wanted:?}"
                    );
                }
            }
        }
    }
    issued
}

fn open(latch: &Latch, issued: &Issued) -> SessionLease {
    let envelope: Envelope = serde_json::from_value(issued.envelope.clone()).unwrap();
    let key = VerifyingKey::from_bytes(&latch.issuer.key.public()).unwrap();
    assert_eq!(latch.issuer.key.id(), sign::key_id(&key));
    sign::open_as(
        &envelope,
        &[key],
        PayloadType::SessionLease,
        Target::SessionLease,
    )
    .unwrap()
}

#[test]
fn a_lease_says_what_was_granted_and_ends_with_its_grant() {
    let latch = Latch::new(Some("codex"));
    latch.grant(&["act", "observe"], NOW - DAY, NOW + DAY);
    let issued = latch.ask(&wanted(None, None, &["act"])).unwrap();
    let lease = serde_json::to_value(open(&latch, &issued)).unwrap();
    let want = json!({"type": "session_lease", "lease_id": issued.lease_id,
        "parent_lease_id": "grant-1", "agent": "codex", "identities": ["work", "home"],
        "scopes": ["act"], "session_key": wanted(None, None, &[]).session_key,
        "issued_at_ms": NOW - CLOCK_SKEW_MS, "expires_at_ms": NOW + LEASE_MS,
        "parent_expires_at_ms": NOW + DAY, "revocation_seq": 0});
    assert_eq!(lease, want);
    assert_eq!(issued.expires_at_ms, NOW + LEASE_MS);
    let stored = latch.store().browser_lease(&issued.lease_id).unwrap();
    assert_eq!(stored.unwrap().session.unwrap().root, ROOT);

    // One asked for by name is no wider than was asked, and never outlives or predates its grant.
    let young = Latch::new(Some("codex"));
    young.grant(&["act", "observe"], NOW - 1, NOW + 5);
    let issued = young
        .ask(&wanted(None, Some(&["home"]), &["observe"]))
        .unwrap();
    let lease = serde_json::to_value(open(&young, &issued)).unwrap();
    assert_eq!(lease["identities"], json!(["home"]));
    assert_eq!(lease["issued_at_ms"], NOW - 1);
    assert_eq!(lease["expires_at_ms"], NOW + 5);
    assert_eq!(lease["parent_expires_at_ms"], NOW + 5);
}

/// A signed lease names exact Identities, whatever its grant holds.
#[test]
fn a_prefix_never_reaches_a_lease() {
    let grant = |identities: &[&str]| {
        let latch = Latch::new(Some("codex"));
        let grant = AgentGrant {
            id: "grant-1".into(),
            agent: "codex".into(),
            identities: identities.iter().map(|&i| i.to_owned()).collect(),
            scopes: vec!["act".into()],
            direct: true,
            created_at_ms: NOW - DAY,
            expires_at_ms: NOW + DAY,
            revoked_at_ms: None,
        };
        assert!(latch.store().insert_agent_grant(&grant).unwrap());
        latch
    };
    let named = wanted(Some("codex"), Some(&["jobs-app-x"]), &["act"]);
    let unnamed = wanted(Some("codex"), None, &["act"]);
    let identities = |latch: &Latch, issued: &Issued| {
        serde_json::to_value(open(latch, issued)).unwrap()["identities"].clone()
    };

    let mixed = grant(&["jobs-*", "work"]);
    let only = grant(&["jobs-*"]);
    for issue in [
        (|latch, wanted| latch.ask(wanted)) as fn(&Latch, &Wanted) -> Result<Issued, Refused>,
        |latch, wanted| latch.issuer.issue_direct(wanted, NOW),
    ] {
        let issued = issue(&mixed, &unnamed).unwrap();
        assert_eq!(identities(&mixed, &issued), json!(["work"]));
        for latch in [&mixed, &only] {
            let issued = issue(latch, &named).unwrap();
            assert_eq!(identities(latch, &issued), json!(["jobs-app-x"]));
        }
        assert_eq!(issue(&only, &unnamed).unwrap_err(), Refused::NotGranted);
        let other = wanted(Some("codex"), Some(&["jobs"]), &["act"]);
        assert_eq!(issue(&mixed, &other).unwrap_err(), Refused::NotGranted);
    }

    let target = BrowserRevoke::Identity("jobs-app-x");
    mixed.store().revoke_browser(target, NOW).unwrap();
    assert_eq!(mixed.ask(&named).unwrap_err(), Refused::NotGranted);
    assert!(mixed.ask(&unnamed).is_ok());
}

/// The relay host accepts the lease from the holder of its session key, and the adapter
/// accepts the reply that carries it.
#[test]
fn a_relay_host_accepts_the_lease_from_its_holder() {
    let latch = Latch::new(Some("codex"));
    latch.grant(&["act", "observe"], NOW - DAY, NOW + DAY);
    let issued = latch.ask(&wanted(None, None, &["act"])).unwrap();
    let envelope: Envelope = serde_json::from_value(issued.envelope.clone()).unwrap();
    let key = VerifyingKey::from_bytes(&latch.issuer.key.public()).unwrap();
    let payload = sign::open_envelope(&envelope, &[key], PayloadType::SessionLease).unwrap();
    let context = sign::AuthContext {
        provider_keys: &[key],
        nonce: &[3; 32],
        binding: latch_seam::types::ChannelBinding::Unix,
        binding_value: &[],
        hello_capabilities: &[],
        now_ms: u64::try_from(NOW - CLOCK_SKEW_MS).unwrap(),
    };
    let scope = latch_seam::types::Scope::Act;
    let transcript = sign::Transcript {
        generation: "seam/v1",
        nonce: context.nonce,
        lease_sha256: Sha256::digest(&payload).into(),
        binding: context.binding,
        binding_value: context.binding_value,
        scope,
        hello_capabilities: &[],
        auth_capabilities: &[],
    };
    let enter = |holder: &SigningKey| {
        let proof = sign::sign_transcript(holder, &transcript);
        sign::verify_auth(&context, "seam/v1", &[], &envelope, &proof, scope)
    };
    assert!(enter(&session_key()).is_ok());
    assert!(enter(&SigningKey::from_bytes(&[8; 32])).is_err());

    let reply = json!({"type": "lease", "request_id": "r", "capabilities": ["seam.lease"],
        "lease_id": issued.lease_id, "expires_at_ms": issued.expires_at_ms,
        "lease": issued.envelope});
    let reply: LeaseReply = serde_json::from_value(reply).unwrap();
    let offered = ["seam.lease".parse().unwrap()];
    assert!(check_lease_reply(&reply, "r", &offered).is_ok());
}

#[test]
fn a_revoked_session_gets_no_more_and_loses_what_it_had() {
    let latch = Latch::new(Some("codex"));
    latch.grant(&["act"], NOW - DAY, NOW + DAY);
    let act = wanted(None, None, &["act"]);
    let issued = latch.ask(&act).unwrap();
    let store = latch.store();
    store.revoke_lease_by_root(ROOT, NOW).unwrap();
    assert_eq!(latch.ask(&act).unwrap_err(), Refused::Revoked);
    let other = wanted(Some("claude-code"), None, &["act"]);
    assert_eq!(latch.ask(&other).unwrap_err(), Refused::WrongAgent);
    let log = store.browser_revocations_after(0).unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!((&*log[0].kind, &log[0].target), ("lease", &issued.lease_id));
}

#[test]
fn a_caller_latch_cannot_name_gets_nothing() {
    let act = wanted(None, None, &["act"]);
    let unnamed = Latch::new(None);
    unnamed.grant(&["act"], NOW - DAY, NOW + DAY);
    assert_eq!(unnamed.ask(&act).unwrap_err(), Refused::NotGranted);
    for outside in [None, Some([9; 16])] {
        let refused = unnamed.issuer.issue_fronted(outside, &act, NOW);
        assert_eq!(refused.unwrap_err(), Refused::NotGranted);
    }
    // Nor does anyone while the store cannot be read.
    let dir = tempfile::tempdir().unwrap();
    let key = ProviderKey::from_master(&MasterKey::generate().unwrap());
    let locked = LeaseIssuer::new(dir.path().to_owned(), key);
    let refused = locked.issue_fronted(Some(ROOT), &act, NOW);
    assert_eq!(refused.unwrap_err(), Refused::Unavailable);
    let refused = locked.issue_direct(&act, NOW);
    assert_eq!(refused.unwrap_err(), Refused::Unavailable);
}

/// Relay hosts pin the key: it outlives a restart, and another latch has another.
#[test]
fn the_provider_key_comes_from_the_master_key() {
    let master = MasterKey::generate().unwrap();
    let id = ProviderKey::from_master(&master).id();
    assert_eq!(ProviderKey::from_master(&master).id(), id);
    let other = MasterKey::generate().unwrap();
    assert_ne!(ProviderKey::from_master(&other).id(), id);
}

/// What a relay host reading the whole log cuts: every lease from before a revoke, and none
/// from a new grant after it, even when the clock went back in between.
#[test]
fn a_new_grant_outlives_the_revoke_before_it() {
    use latch_seam::revoke::revoke_cuts;
    use latch_seam::types::Revoke;
    let latch = Latch::new(Some("codex"));
    latch.grant(&["act"], NOW, NOW + DAY);
    let wanted = wanted(None, None, &["act"]);
    let lease = |issued: Issued| -> SessionLease {
        let envelope: Envelope = serde_json::from_value(issued.envelope).unwrap();
        sign::open_as(
            &envelope,
            &[VerifyingKey::from_bytes(&latch.issuer.key.public()).unwrap()],
            PayloadType::SessionLease,
            Target::SessionLease,
        )
        .unwrap()
    };
    let old = lease(latch.ask(&wanted).unwrap());

    let earlier = NOW - 1_000;
    let store = latch.store();
    let entry = store
        .revoke_browser(BrowserRevoke::Agent("codex"), earlier)
        .unwrap()
        .entry;
    let again = AgentGrant {
        id: "grant-2".into(),
        created_at_ms: earlier,
        ..store.agent_grant("codex").unwrap().unwrap()
    };
    assert!(store.insert_agent_grant(&again).unwrap());
    let new = lease(latch.ask(&wanted).unwrap());

    for target in [
        json!({"type": "agent", "agent": "codex"}),
        json!({"type": "identity", "identity": "work"}),
    ] {
        let revoke: Revoke = serde_json::from_value(json!({"type": "revoke", "seq": entry.seq,
            "target": target, "issued_at_ms": entry.at_ms}))
        .unwrap();
        assert!(revoke_cuts(&revoke, &old));
        assert!(!revoke_cuts(&revoke, &new));
    }
}
