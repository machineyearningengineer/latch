//! Fixtures for the lease channel (SEAM C1): Relay's adapter asks latch for
//! a session lease, on fd 3 when latch fronts it or on the latch daemon's
//! socket in the direct topology.

use latch_seam::decode::b64url_encode;
use latch_seam::types::{ErrorTag as E, PayloadType};
use latch_seam::validate::Target::{LeaseReply, LeaseRequest};
use serde_json::{Value, json};

use super::build::{self, tool};
use super::{CLOSED, Case, Input, key};

const REQUEST_ID: &str = "lr-1";

/// What latch speaks: its generation and capabilities.
fn latch_context() -> Value {
    json!({ "latch": { "generation": "seam/v1", "capabilities": ["seam.core", "seam.lease"] } })
}

/// The adapter's open request.
fn open_context() -> Value {
    json!({ "request_id": REQUEST_ID })
}

/// A fronted adapter's request: the channel is bound to one agent session,
/// so it names none.
fn fronted() -> Value {
    json!({
        "type": "lease_request",
        "generation": "seam/v1",
        "tool": tool(),
        "capabilities": ["seam.core", "seam.lease"],
        "request_id": REQUEST_ID,
        "session_key": b64url_encode(key("session").verifying_key().as_bytes()),
        "scopes": ["act"],
    })
}

/// A direct adapter's request, naming the agent from its launch config.
fn direct() -> Value {
    with(fronted(), |v| {
        v["agent"] = json!("claude-code");
        v["identities"] = json!(["work"]);
        v["scopes"] = json!(["act", "observe"]);
    })
}

fn granted() -> Value {
    json!({
        "type": "lease",
        "request_id": REQUEST_ID,
        "capabilities": ["seam.core", "seam.lease"],
        "lease": build::signed("provider", PayloadType::SessionLease, &build::lease(&["act"], "session")),
    })
}

fn with(mut v: Value, f: impl FnOnce(&mut Value)) -> Value {
    f(&mut v);
    v
}

fn ok(
    name: &'static str,
    message: latch_seam::validate::Target,
    description: &'static str,
    v: Value,
    context: Value,
) -> Case {
    Case {
        name,
        message,
        description,
        input: Input::json(&v),
        context: Some(context),
        reject: None,
    }
}

fn no(
    name: &'static str,
    message: latch_seam::validate::Target,
    tag: E,
    description: &'static str,
    v: Value,
    context: Value,
) -> Case {
    Case {
        name,
        message,
        description,
        input: Input::json(&v),
        context: Some(context),
        reject: Some((tag, CLOSED)),
    }
}

pub fn accept_cases() -> Vec<Case> {
    vec![
        ok(
            "lease-request-fronted",
            LeaseRequest,
            "A fronted adapter asks on fd 3 for an act lease for its own session key; it names no agent.",
            fronted(),
            latch_context(),
        ),
        ok(
            "lease-request-direct",
            LeaseRequest,
            "A direct adapter asks the latch daemon, naming the agent from its launch config, one Identity and both scopes.",
            direct(),
            latch_context(),
        ),
        ok(
            "lease-reply-lease",
            LeaseReply,
            "The lease, a session_lease envelope signed by the provider for the request's session key.",
            granted(),
            open_context(),
        ),
        ok(
            "lease-reply-refused",
            LeaseReply,
            "Latch refuses: the request asks for an Identity the agent's grant does not cover.",
            json!({ "type": "refused", "request_id": REQUEST_ID, "reason": "not_granted" }),
            open_context(),
        ),
        ok(
            "lease-reply-error",
            LeaseReply,
            "Latch could not negotiate the request; the channel closes.",
            json!({ "type": "error", "tag": "meaning.version_mismatch", "supported": ["seam/v1"] }),
            open_context(),
        ),
    ]
}

pub fn reject_cases() -> Vec<Case> {
    vec![
        no(
            "lease-request-carries-grant",
            LeaseRequest,
            E::SchemaInvalid,
            "A request has no field for a grant or token: an unknown field is a schema failure.",
            with(fronted(), |v| v["grant"] = json!("secret-grant")),
            latch_context(),
        ),
        no(
            "lease-request-bad-session-key",
            LeaseRequest,
            E::SchemaInvalid,
            "The session key is not a canonical 32-byte base64url key.",
            with(fronted(), |v| v["session_key"] = json!("AAAA")),
            latch_context(),
        ),
        no(
            "lease-request-no-scope",
            LeaseRequest,
            E::SchemaInvalid,
            "A request must ask for at least one scope.",
            with(fronted(), |v| v["scopes"] = json!([])),
            latch_context(),
        ),
        no(
            "lease-request-version-mismatch",
            LeaseRequest,
            E::MeaningVersionMismatch,
            "The adapter speaks seam/v2; there is no fallback.",
            with(fronted(), |v| v["generation"] = json!("seam/v2")),
            latch_context(),
        ),
        no(
            "lease-request-without-lease-capability",
            LeaseRequest,
            E::MeaningNoCommonCapability,
            "The adapter does not offer seam.lease, so the lease channel cannot be used.",
            with(fronted(), |v| v["capabilities"] = json!(["seam.core"])),
            latch_context(),
        ),
        no(
            "lease-reply-unknown-request",
            LeaseReply,
            E::MeaningUnknownOperation,
            "A lease for a request the adapter does not have open.",
            with(granted(), |v| v["request_id"] = json!("lr-9")),
            open_context(),
        ),
        no(
            "lease-reply-refused-unknown-request",
            LeaseReply,
            E::MeaningUnknownOperation,
            "A refusal for a request the adapter does not have open.",
            json!({ "type": "refused", "request_id": "lr-9", "reason": "revoked" }),
            open_context(),
        ),
        no(
            "lease-reply-without-lease-capability",
            LeaseReply,
            E::MeaningNoCommonCapability,
            "A lease whose negotiated capabilities leave out seam.lease.",
            with(granted(), |v| v["capabilities"] = json!(["seam.core"])),
            open_context(),
        ),
        no(
            "lease-reply-unknown-reason",
            LeaseReply,
            E::SchemaInvalid,
            "The refusal reasons are a closed set.",
            json!({ "type": "refused", "request_id": REQUEST_ID, "reason": "busy" }),
            open_context(),
        ),
    ]
}
