//! More rejected fixtures: sanitized URLs, page-initiated operations,
//! capability binding and session leases.

use latch_seam::types::{ErrorTag as E, PayloadType};
use latch_seam::validate::Target::{Descriptor, Handshake, SessionLease};
use serde_json::json;

use super::Case;
use super::build::{self, Auth};
use super::reject::{auth, auth_msg, env, value, with, without};

pub fn cases() -> Vec<Case> {
    let action = build::action();
    let page = json!({
        "type": "page", "operation_id": "op-8", "identity": "work", "op": "request", "class": "submit",
        "origin": "https://api.shop.example", "url": "https://api.shop.example/v1/cart",
        "method": "POST", "initiator": build::ORIGIN, "epoch": build::EPOCH, "ticket": build::TICKET,
        "at_ms": super::NOW_MS,
    });
    let url = |u: &str| with(action.clone(), &["url"], json!(u));

    let base = Auth::new("unix");
    let mut stripped = base.context();
    stripped["hello"]["capabilities"] = json!(["seam.core"]);
    let mut malformed = Auth::new("unix");
    malformed.lease = with(base.lease.clone(), &["identities"], json!([]));
    let driver_changed = with(build::page_held(), &["ticket"], json!("t-4-20"));
    let sd = |d: &serde_json::Value| build::signed("provider", PayloadType::Decision, d);
    let sa = |a: &serde_json::Value| build::signed("provider", PayloadType::Approval, a);

    vec![
        value(
            "descriptor-url-userinfo",
            Descriptor,
            E::SchemaInvalid,
            "A URL with userinfo: credentials never reach policy.",
            url("https://user:secret@shop.example/checkout"),
        ),
        value(
            "descriptor-url-query",
            Descriptor,
            E::SchemaInvalid,
            "A URL with a query: the relay strips it before reporting.",
            url("https://shop.example/callback?access_token=TEST"),
        ),
        value(
            "descriptor-url-fragment",
            Descriptor,
            E::SchemaInvalid,
            "A URL with a fragment: the relay strips it before reporting.",
            url("https://shop.example/callback#access_token=TEST"),
        ),
        value(
            "descriptor-url-uppercase-host",
            Descriptor,
            E::SchemaInvalid,
            "Hosts are reported in lowercase, so one host has one spelling.",
            url("https://Shop.example/checkout"),
        ),
        value(
            "descriptor-page-without-ticket",
            Descriptor,
            E::SchemaInvalid,
            "A page-initiated request carries the current driver's ticket.",
            without(page, "ticket"),
        ),
        auth_msg(
            "auth-capabilities-changed",
            E::AuthBadSignature,
            "The auth frame's capabilities changed after the session key signed them.",
            &base,
            with(base.message(), &["capabilities"], json!(["seam.money"])),
        ),
        Case {
            name: "auth-hello-capabilities-stripped",
            message: Handshake,
            description: "The relay host offered fewer capabilities than the client saw in hello: the proof covers the hello the client answered.",
            input: super::Input::json(&base.message()),
            context: Some(stripped),
            reject: Some((E::AuthBadSignature, super::CLOSED)),
        },
        auth(
            "auth-lease-schema-invalid",
            E::SchemaInvalid,
            "A correctly signed lease that names no identity still fails the schema.",
            &malformed,
        ),
        value(
            "session-lease-no-identities",
            SessionLease,
            E::SchemaInvalid,
            "A lease covers at least one identity.",
            with(
                build::lease(&["act"], "session"),
                &["identities"],
                json!([]),
            ),
        ),
        value(
            "session-lease-duplicate-scopes",
            SessionLease,
            E::SchemaInvalid,
            "Scopes are a set.",
            build::lease(&["act", "act"], "session"),
        ),
        value(
            "session-lease-unknown-scope",
            SessionLease,
            E::SchemaInvalid,
            "The scope set is closed.",
            build::lease(&["admin"], "session"),
        ),
        value(
            "session-lease-bad-key",
            SessionLease,
            E::SchemaInvalid,
            "A session key is 32 bytes.",
            with(
                build::lease(&["act"], "session"),
                &["session_key"],
                json!("AAAA"),
            ),
        ),
        env(
            "envelope-decision-page-driver-changed",
            E::MeaningStaleTicket,
            "A gate for a page-initiated request is void once the driver changes.",
            sd(&build::page_decision()),
            build::envelope_context("decision", driver_changed.clone(), &[]),
        ),
        env(
            "envelope-approval-page-driver-changed",
            E::MeaningStaleTicket,
            "An approval for a page-initiated request is void once the driver changes.",
            sa(&build::page_approval()),
            build::envelope_context("approval", driver_changed, &[]),
        ),
    ]
}
