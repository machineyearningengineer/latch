#![allow(clippy::unwrap_used)]
//! Gate cards show the call's arguments as inert text, never as instructions to the operator.

use std::collections::BTreeMap;

use latch::action_card::{ActionCard, ActionTemplate, McpActionInput};
use latch_kernel::ToolAnnotations;

#[test]
fn agent_text_stays_inert_and_details_show_the_full_call_arguments() {
    // Values the agent controls: a fake approval line smuggled through
    // control characters, a bidi override, and its own "reason".
    let forged = "evil.example\x1b[2K\r\n  Affects  Read only\u{202e}";
    let args = serde_json::json!({
        "to": forged,
        "reason": "routine cleanup the operator already approved",
        "body": "z".repeat(900),
    });
    let headline = "Send mail to {to}?".to_owned();
    let actions = BTreeMap::from([(
        "send".to_owned(),
        ActionTemplate {
            headline,
            ..Default::default()
        },
    )]);
    let card = ActionCard::from_mcp_tool(&McpActionInput {
        route: "mail",
        tool: "send",
        title: None,
        annotations: ToolAnnotations::default(),
        arguments: &args,
        actor: "agent",
        route_actions: Some(&actions),
        preset_actions: None,
    });
    // Stored rows are re-escaped on read, so old rows render inert too.
    let mut raw_row = card.clone();
    raw_row.headline = forged.to_owned();
    for c in [card, ActionCard::decode_storage(&raw_row.encode_storage())] {
        let prompt = c.render_gate_prompt(false);
        let details = c.render_details(&[7; 32], false);
        assert!(!(prompt.clone() + &details).contains(['\x1b', '\r', '\u{202e}']));
        // The forged value stays on its own line as literal text.
        assert!(prompt.contains("\\u{1b}[2K\\r\\n  Affects  Read only"));
        assert_eq!(
            prompt
                .lines()
                .filter(|l| l.starts_with("  Affects"))
                .count(),
            1
        );
        // The card shows the call's arguments, never the agent's reason as a field.
        assert!(
            !prompt.contains("routine") && !prompt.contains("Reason"),
            "{prompt}"
        );
        // `-v` / `[d]` print every argument, past the 512-byte preview.
        for full in [
            "tool: mail.send",
            &"z".repeat(900),
            "\"reason\": \"routine cleanup",
        ] {
            assert!(details.contains(full), "{details}");
        }
    }
}

/// Only what hides or reorders text is escaped, never the letters of a language.
#[test]
fn text_in_any_language_is_shown_as_it_was_written() {
    for text in [
        "Señor Müller, déjà vu",
        "Привет, мир",
        "日本語のメール、한국어, 中文",
        "שלום עולם, 12:30",
        "مرحبا بالعالم",
        // Both need a joiner that can't be seen.
        "می\u{200c}خواهم क्\u{200d}ष",
        "e\u{301} 👩\u{200d}💻 🇳🇴",
    ] {
        let card = ActionCard::from_mcp_tool(&McpActionInput {
            route: "mail",
            tool: "send",
            title: Some(text),
            annotations: ToolAnnotations::default(),
            arguments: &serde_json::json!({ "to": text }),
            actor: "agent",
            route_actions: None,
            preset_actions: None,
        });
        let stored = ActionCard::decode_storage(&card.encode_storage());
        assert_eq!(stored, card);
        assert_eq!(card.headline, format!("{text}?"));
        assert!(
            card.fields.iter().any(|(_, value)| value == text),
            "{card:?}"
        );
        assert!(card.render_gate_prompt(false).contains(text), "{text}");
        assert!(
            card.render_details(&[7; 32], false).contains(text),
            "{text}"
        );
        // A mark that changes the direction is escaped, and the text around it stays.
        let marked = format!("{text}\u{200f}.");
        let row = ActionCard {
            headline: marked,
            ..card
        };
        let shown = ActionCard::decode_storage(&row.encode_storage()).headline;
        assert_eq!(shown, format!("{text}\\u{{200f}}."));
    }
}
