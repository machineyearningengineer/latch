//! Keeps one tool result from filling a context window without losing a completed call.
use serde_json::{Value, json};

pub(crate) const MAX_BYTES: usize = 32_768;

/// Bytes the model reads as text. Image and audio data is sent as media, not tokens.
fn text_size(result: &Value) -> usize {
    let media: usize = result["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|block| matches!(block["type"].as_str(), Some("image" | "audio")))
        .filter_map(|block| block["data"].as_str())
        .map(str::len)
        .sum();
    result.to_string().len().saturating_sub(media)
}

/// Shortens an oversized tool result in place. Returns whether it now fits.
pub(crate) fn shrink(result: &mut Value, max: usize) -> bool {
    let full = text_size(result);
    if full <= max {
        return true;
    }
    // MCP asks servers to repeat structured content as text, so the copy goes first.
    let has_text = result["content"]
        .as_array()
        .is_some_and(|blocks| blocks.iter().any(|b| b["type"] == "text"));
    if has_text && let Some(fields) = result.as_object_mut() {
        fields.remove("structuredContent");
    }
    if text_size(result) <= max {
        return true;
    }
    let note = format!(
        "\n[Cut by Latch: {full} bytes, limit {max}. The call finished. Narrow the request for the rest.]"
    );
    let budget = max.saturating_sub(note.len() + 64);
    while text_size(result) > budget {
        let excess = text_size(result) - budget;
        let Some(text) = result["content"].as_array_mut().and_then(|blocks| {
            blocks
                .iter_mut()
                .filter(|b| b["type"] == "text")
                .filter_map(|b| match b.get_mut("text") {
                    Some(Value::String(text)) if !text.is_empty() => Some(text),
                    _ => None,
                })
                .max_by_key(|text| text.len())
        }) else {
            return false;
        };
        // Escaped text shrinks faster than its raw length, so cut in proportion. Each pass
        // removes at least one byte, so this always ends.
        let encoded = json!(text).to_string().len();
        let cut = (excess * text.len() / encoded).max(1);
        let mut end = text.len().saturating_sub(cut);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    if let Some(blocks) = result["content"].as_array_mut() {
        blocks.push(json!({"type":"text","text":note.trim_start()}));
    }
    true
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn long_text_is_cut_on_a_character_and_marked() {
        let mut r = json!({"content":[{"type":"text","text":"é\"".repeat(30_000)},{"type":"text","text":"tail"}],"isError":true});
        assert!(shrink(&mut r, MAX_BYTES));
        assert!(r.to_string().len() <= MAX_BYTES);
        assert!(r.to_string().len() > MAX_BYTES / 2);
        assert_eq!(r["isError"], true);
        assert_eq!(r["content"][1]["text"], "tail");
        assert!(
            r["content"][2]["text"]
                .as_str()
                .unwrap()
                .contains("The call finished")
        );
    }

    #[test]
    fn the_structured_copy_goes_before_any_text() {
        let mut r = json!({"content":[{"type":"text","text":"x".repeat(20_000)}],"structuredContent":{"a":"x".repeat(20_000)}});
        assert!(shrink(&mut r, MAX_BYTES));
        assert!(r.get("structuredContent").is_none());
        assert_eq!(r["content"][0]["text"].as_str().unwrap().len(), 20_000);
    }

    #[test]
    fn images_pass_and_unshrinkable_results_are_reported() {
        let image =
            json!({"content":[{"type":"image","mimeType":"image/png","data":"A".repeat(90_000)}]});
        let mut r = image.clone();
        assert!(shrink(&mut r, MAX_BYTES));
        assert_eq!(r, image);
        let mut r = json!({"structuredContent":{"a":"x".repeat(40_000)}});
        assert!(!shrink(&mut r, MAX_BYTES));
    }
}
