//! A browser request as a person is asked about it: the card the inbox and `latch gate` show, and
//! the challenge an approval signs.

use serde_json::Value;

use crate::action_card::{ActionCard, escape_controls};
use crate::browser::policy::PASSKEY;
use crate::store::BrowserGate;

/// The challenge for approving `gate`. It covers every recorded field the person was
/// shown or the agent's operation is bound to, each length-prefixed, and the choice to
/// remember, so an assertion for one request or choice is worthless for any other.
pub(crate) fn challenge(gate: &BrowserGate, remember: bool, nonce: &[u8], issued: u64) -> [u8; 32] {
    let mut hash = blake3::Hasher::new_derive_key("Latch browser approval v1");
    let mut field = |bytes: &[u8]| {
        hash.update(&(bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    };
    for text in [
        &gate.request_id,
        &gate.decision_id,
        &gate.operation_id,
        &gate.lease_id,
        &gate.agent,
        &gate.identity,
        &gate.origin,
        &gate.class,
        &gate.ticket,
        &gate.kind,
    ] {
        field(text.as_bytes());
    }
    field(&[u8::from(gate.evidence.is_some())]);
    field(gate.evidence.as_deref().unwrap_or_default().as_bytes());
    field(&gate.epoch.to_be_bytes());
    field(&gate.expires_at_ms.to_be_bytes());
    field(&[u8::from(gate.grants_standing), u8::from(remember)]);
    field(&issued.to_be_bytes());
    field(nonce);
    *hash.finalize().as_bytes()
}

/// What the agent wants to do, as a phrase after "wants to".
fn action(class: &str) -> &'static str {
    match class {
        "read" => "read a page",
        "navigate" => "open the site",
        "input" => "type into the page",
        "submit" => "submit a form",
        "login" => "sign in",
        "pay" => "pay",
        "send" => "send a message",
        "delete" => "delete something",
        PASSKEY => "sign in with its passkey",
        _ => "do something latch cannot classify",
    }
}

/// A step only the person can do, as a phrase after "needs you to".
fn human_action(class: &str) -> &'static str {
    match class {
        "login" => "sign in",
        "pay" => "make a payment",
        "send" => "send a message",
        "delete" => "delete something",
        _ => "do a step in the browser",
    }
}

/// The text the adapter's evidence gives for `key`.
pub(crate) fn said(gate: &BrowserGate, key: &str) -> Option<String> {
    let evidence: Value = serde_json::from_str(gate.evidence.as_deref()?).ok()?;
    evidence[key].as_str().map(escape_controls)
}

/// The payment the adapter reports, such as `12.99 EUR`, from ISO 4217 minor units.
pub(crate) fn amount(gate: &BrowserGate) -> Option<String> {
    let (minor, currency) = (said(gate, "amount")?, said(gate, "currency")?);
    let places = match &*currency {
        "BIF" | "CLP" | "DJF" | "GNF" | "ISK" | "JPY" | "KMF" | "KRW" | "PYG" | "RWF" | "UGX"
        | "UYI" | "VND" | "VUV" | "XAF" | "XOF" | "XPF" => 0,
        "BHD" | "IQD" | "JOD" | "KWD" | "LYD" | "OMR" | "TND" => 3,
        "CLF" | "UYW" => 4,
        _ => 2,
    };
    if minor.is_empty() || !minor.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = format!("{minor:0>width$}", width = places + 1);
    let (whole, part) = digits.split_at(digits.len() - places);
    let point = if places == 0 { "" } else { "." };
    Some(format!("{whole}{point}{part} {currency}"))
}

/// The card for `gate`. Its text comes from an agent and a page, so every value is escaped.
pub(crate) fn card(gate: &BrowserGate) -> ActionCard {
    let agent = escape_controls(&gate.agent);
    let field = |name: &str, value: &str| (name.to_owned(), escape_controls(value));
    let mut fields = vec![
        field("Agent", &gate.agent),
        field("Identity", &gate.identity),
        field("Site", &gate.origin),
        field("Action", &gate.class),
    ];
    let passkey = gate.class == PASSKEY;
    if passkey {
        fields.truncate(3);
        fields.extend(said(gate, "account").map(|v| ("Account".to_owned(), v)));
        fields.push(field("Action", "sign in once"));
    } else {
        fields.extend(said(gate, "destination").map(|v| ("Pays".to_owned(), v)));
        fields.extend(said(gate, "account").map(|v| ("From".to_owned(), v)));
    }
    let mut details = format!(
        "request   {}\noperation {}\nlease     {}\nticket    {}\nepoch     {}",
        gate.request_id, gate.operation_id, gate.lease_id, gate.ticket, gate.epoch
    );
    if let Some(raw) = &gate.evidence {
        details.push_str(if passkey {
            "\nceremony  "
        } else {
            "\nevidence  "
        });
        details.push_str(raw);
    }
    let headline = if gate.kind == "ask" {
        format!("{agent} wants to {}", action(&gate.class))
    } else {
        format!("{agent} needs you to {}", human_action(&gate.class))
    };
    ActionCard {
        headline,
        action_verb: "Allow".to_owned(),
        fields,
        destructive: gate.class == "delete",
        raw_detail: Some(
            details
                .lines()
                .map(escape_controls)
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        arguments: None,
        arguments_clipped: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_amount_reads_as_money() {
        let of = |minor: &str, currency: &str| {
            let evidence = serde_json::json!({"amount": minor, "currency": currency});
            amount(&BrowserGate {
                request_id: String::new(),
                decision_id: String::new(),
                operation_id: String::new(),
                lease_id: String::new(),
                agent: String::new(),
                identity: String::new(),
                origin: String::new(),
                class: "pay".into(),
                epoch: 0,
                ticket: String::new(),
                evidence: Some(evidence.to_string()),
                kind: "ask".into(),
                grants_standing: false,
                created_at_ms: 0,
                expires_at_ms: 0,
                outcome: None,
                approval_id: None,
                decided_at_ms: None,
            })
        };
        assert_eq!(of("1299", "EUR").as_deref(), Some("12.99 EUR"));
        assert_eq!(of("5", "EUR").as_deref(), Some("0.05 EUR"));
        assert_eq!(of("1299", "JPY").as_deref(), Some("1299 JPY"));
        assert_eq!(of("1299", "KWD").as_deref(), Some("1.299 KWD"));
        assert_eq!(of("", "EUR"), None);
    }
}
