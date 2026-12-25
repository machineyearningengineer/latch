#![allow(clippy::unwrap_used, clippy::panic)]
//! latch and `latch-seam` accept the same descriptors.

use std::path::Path;

use latch_seam::decode::decode_value;
use latch_seam::validate::Target;
use serde_json::json;

use super::*;

/// Every `describe` and descriptor fixture of the contract, as a `describe`.
fn fixtures() -> Vec<Value> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../seam/v1/fixtures");
    let mut found = Vec::new();
    for dir in ["accept", "reject"] {
        for entry in std::fs::read_dir(root.join(dir)).unwrap() {
            let case: Value =
                serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
            let Some(input) = case["input"]
                .as_str()
                .and_then(|i| serde_json::from_str::<Value>(i).ok())
            else {
                continue;
            };
            match case["message"].as_str() {
                Some("Descriptor") => found.push(json!({"type": "describe", "descriptor": input})),
                Some("HostToProvider") if input["type"] == "describe" => found.push(input),
                _ => {}
            }
        }
    }
    found
}

fn read(frame: &Value) -> Result<Described, &'static str> {
    decode(frame.to_string().as_bytes(), frame, false)
}

/// Whether both accept `frame`. latch's refusal for a capability it does not offer is not about
/// the form.
fn agree(frame: &Value) -> bool {
    let ours = read(frame).err() != Some(INVALID);
    let theirs = decode_value(Target::HostToProvider, frame.to_string().as_bytes()).is_ok();
    assert_eq!(ours, theirs, "{frame}");
    ours
}

#[test]
fn latch_reads_descriptors_exactly_as_the_contract_does() {
    let all = fixtures();
    let good: Vec<_> = all.iter().filter(|f| agree(f)).collect();
    assert!(good.len() >= 17 && all.len() - good.len() >= 20);

    let long = |n: usize| "a".repeat(n);
    let mut values = vec![
        json!(null),
        json!(true),
        json!(false),
        json!(-1),
        json!(0),
        json!(1.5),
        json!(MAX_INT),
        json!(MAX_INT + 1),
        json!([]),
        json!({}),
        json!(["a", "a"]),
        json!(["", "é"]),
        json!((0..65).map(|n| n.to_string()).collect::<Vec<_>>()),
        json!([long(128)]),
        json!([long(129)]),
        json!({"role": "button", "name": "é"}),
        json!({"role": "Button"}),
        json!({"name": null}),
        json!({"name": "é".repeat(256)}),
        json!({"name": "é".repeat(257)}),
        json!(["button", "a"]),
        json!({"org.job-harness/acp-session": "a:b"}),
        json!({"org.job-harness/acp-session": ":"}),
        json!({"adapter": "a.b", "amount": "0", "currency": "USD"}),
        json!({"adapter": "a.b", "amount": "01", "currency": "USD"}),
        json!({"adapter": "a.b", "amount": "1", "currency": "usd"}),
        json!({"adapter": "a.b", "amount": "1", "currency": "USD", "account": null}),
    ];
    let words = [
        "",
        "a",
        "A",
        "_-",
        "a b",
        "é",
        "a\n",
        "work-1",
        "-work",
        "restore",
        "credentials",
        "GET",
        "type",
        "request",
        "websocket",
        "worker",
        "status",
        "takeover",
        "read",
        "pay",
        "unknown",
        "action",
        "page",
        "observe",
        "human",
        "about:blank",
        "https://shop.example",
        "https://shop.example/",
        "https://shop.example/a?b",
        "https://shop.example/a;b",
        "https://shop.example/é",
        "https://shop.example:443",
        "https://shop.example:8443",
        "https://shop.example.",
        "https://SHOP.example",
        "https://a@shop.example",
        "http://127.0.0.1:80",
        "http://127.0.0.1:81",
        "http://127.1",
        "http://[::1]",
        "http://[::1]:99999",
        "http://[0:0::1]",
        "wss://shop.example",
        "file:///a",
        "null",
    ];
    values.extend(words.iter().map(|w| json!(w)));
    for n in [16, 17, 32, 33, 63, 64, 65, 128, 129] {
        values.push(json!(long(n)));
        values.push(json!(long(n).to_uppercase()));
    }
    let mut accepted = 0;
    for base in good {
        let members: Vec<_> = all
            .iter()
            .flat_map(|f| {
                f["descriptor"]
                    .as_object()
                    .into_iter()
                    .flat_map(|d| d.keys())
            })
            .chain([&"x".to_owned()])
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        for member in &members {
            let mut without = base.clone();
            without["descriptor"]
                .as_object_mut()
                .unwrap()
                .remove(member);
            accepted += usize::from(agree(&without));
            for value in &values {
                let mut changed = base.clone();
                changed["descriptor"][member] = value.clone();
                accepted += usize::from(agree(&changed));
            }
        }
        let mut extra = base.clone();
        extra["x"] = json!(1);
        assert!(!agree(&extra));
    }
    assert!(accepted > 1000, "{accepted}");
}

#[test]
fn a_member_named_twice_or_a_struct_as_a_list_is_refused() {
    let line = br#"{"type":"describe","descriptor":{"type":"human","type":"human","identity":"work","op":"key","at_ms":1,"epoch":1}}"#;
    let shape = serde_json::from_slice(line).unwrap();
    assert_eq!(decode(line, &shape, false).err(), Some(INVALID));
    for descriptor in [json!(null), json!([]), json!(["human", "work", "key", 1])] {
        assert!(!agree(
            &json!({"type": "describe", "descriptor": descriptor})
        ));
    }
}

#[test]
fn what_is_asked_is_what_the_descriptor_said() {
    let frame = json!({"type": "describe", "descriptor": {
        "type": "action", "operation_id": "op", "lease_id": "lease", "identity": "work",
        "op": "type", "class": "login", "origin": "https://shop.example",
        "url": "https://shop.example/in", "epoch": 4, "ticket": "t", "at_ms": 1,
        "password_field": true, "login": "restore"}});
    let Ok(Described::Asked(asked)) = read(&frame) else {
        panic!("not asked");
    };
    assert_eq!(
        (
            &*asked.operation_id,
            asked.lease_id.as_deref(),
            &*asked.identity,
            &*asked.op
        ),
        ("op", Some("lease"), "work", "type")
    );
    assert_eq!(
        (&*asked.origin, asked.epoch, &*asked.ticket),
        ("https://shop.example", 4, "t")
    );
    assert!(!asked.page && asked.password_field);
    assert_eq!(
        (asked.class, asked.login),
        (Class::Login, LoginKind::Restore)
    );

    // Unsaid, a sign-in may type a password: the stricter reading.
    let mut unsaid = frame;
    unsaid["descriptor"]
        .as_object_mut()
        .unwrap()
        .remove("login");
    let Ok(Described::Asked(asked)) = read(&unsaid) else {
        panic!("not asked");
    };
    assert_eq!(asked.login, LoginKind::Credentials);
    assert_eq!(asked.acp_session, None);

    // It may name a caller only where both sides agreed to that.
    let mut named = unsaid.clone();
    named["descriptor"]["caller"] = json!({"org.job-harness/acp-session": "acp-1"});
    assert_eq!(read(&named).err(), Some("meaning.no_common_capability"));
    let Ok(Described::Asked(asked)) = decode(named.to_string().as_bytes(), &named, true) else {
        panic!("not asked");
    };
    assert_eq!(asked.acp_session.as_deref(), Some("acp-1"));

    let mut money = unsaid;
    money["descriptor"]["evidence"] = json!({"adapter": "a", "amount": "1", "currency": "USD"});
    assert_eq!(read(&money).err(), Some("meaning.no_common_capability"));
}
