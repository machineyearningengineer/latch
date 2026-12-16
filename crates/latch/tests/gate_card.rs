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
