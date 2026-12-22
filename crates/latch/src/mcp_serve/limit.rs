//! Keeps one reply from filling a context window without losing a completed call.
use serde_json::{Value, json};

const MAX_BYTES: usize = 32_768;
/// Room for the JSON-RPC and protocol fields around a result.
const ENVELOPE_BYTES: usize = 1024;
const NOTE_BYTES: usize = 1024;
const MAX_NAMED: usize = 3;
const MAX_ERROR_CHARS: usize = 4000;

/// Strips internal fields from a `tools/call` or `tasks/get` reply and cuts it to 32 KiB.
/// Returns whether the result is complete.
pub(crate) fn bound(reply: &mut Value) -> bool {
    if let Some(Value::String(message)) = reply.pointer_mut("/error/message")
        && let Some((end, _)) = message.char_indices().nth(MAX_ERROR_CHARS)
    {
        message.truncate(end);
        message.push_str(" [cut by Latch]");
    }
    let Some(result) = reply.get_mut("result") else {
        return false;
    };
    clean(result);
    let target = if result["result"].is_object() {
        let nested = &mut result["result"];
        clean(nested);
        nested
    } else {
        result
    };
    let fit = shrink(target, MAX_BYTES - ENVELOPE_BYTES);
    if fit == Fit::Never {
        let id = reply["id"].clone();
        *reply = json!({"jsonrpc":"2.0","id":id,"error":{
            "code":-32000,
            "message":"Response exceeded 32 KiB. The call may have completed. Check before retrying."
        }});
    }
    fit == Fit::Whole
}

#[derive(PartialEq)]
enum Fit {
    /// Nothing is lost, though data repeated as text may be sent once.
    Whole,
    Cut,
    Never,
}

/// Bytes of a result, without its media.
fn size(result: &Value) -> usize {
    let media = result["content"].as_array().map_or(0, |blocks| {
        blocks.iter().filter_map(media).map(str::len).sum()
    });
    result.to_string().len().saturating_sub(media)
}

fn clean(result: &mut Value) {
    let Some(obj) = result.as_object_mut() else {
        return;
    };
    obj.retain(|k, v| !v.is_null() && !(k == "isError" && v == false));
    if let Some(content) = obj.get_mut("content").and_then(Value::as_array_mut) {
        for block in content {
            if let Some(fields) = block.as_object_mut() {
                fields.retain(|k, v| k != "_meta" && !v.is_null());
            }
        }
    }
    if let Some(data) = obj
        .get_mut("structuredContent")
        .and_then(Value::as_object_mut)
    {
        data.remove("_meta");
    }
}

/// Encoded image, audio or file bytes. A client passes these on as media, not as text.
fn media(block: &Value) -> Option<&str> {
    let data = match block["type"].as_str() {
        Some("image" | "audio") => block["data"].as_str(),
        _ => block["resource"]["blob"].as_str(),
    };
    // Text under a media label still counts as text.
    data.filter(|data| {
        data.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=-_\r\n".contains(&b))
    })
}

/// What to call a block that did not fit.
fn name(block: &Value) -> Option<String> {
    let mut name = block["resource"]["uri"]
        .as_str()
        .or(block["uri"].as_str())
        .or(block["name"].as_str())?
        .to_owned();
    cut(&mut name, 200);
    Some(name)
}

fn text_mut(block: &mut Value) -> Option<&mut String> {
    let holder = if block["type"] == "text" {
        block
    } else {
        block.get_mut("resource")?
    };
    match holder.get_mut("text") {
        Some(Value::String(text)) => Some(text),
        _ => None,
    }
}

/// Bytes of a block the model reads as text, including the separator after it.
fn cost(block: &Value) -> usize {
    (block.to_string().len() + 1).saturating_sub(media(block).map_or(0, str::len))
}

fn encoded_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        c if c < ' ' => 6,
        c => c.len_utf8(),
    }
}

/// The longest prefix whose JSON encoding fits in `room` bytes.
fn cut(text: &mut String, mut room: usize) {
    let end = text.char_indices().find_map(|(at, c)| {
        let Some(left) = room.checked_sub(encoded_len(c)) else {
            return Some(at);
        };
        room = left;
        None
    });
    if let Some(end) = end {
        text.truncate(end);
    }
}

/// Shortens an oversized result in place, first blocks first.
fn shrink(result: &mut Value, max: usize) -> Fit {
    let full = size(result);
    if full <= max {
        return Fit::Whole;
    }
    let Some(fields) = result.as_object_mut() else {
        return Fit::Never;
    };
    let mut content = match fields.remove("content") {
        Some(Value::Array(blocks)) => blocks,
        Some(other) => {
            fields.insert("content".into(), other);
            return Fit::Never;
        }
        None => Vec::new(),
    };
    // Servers often repeat structured content as text. Otherwise it may be the only copy of
    // the data, so keep it as text to be cut like the rest.
    if let Some(data) = fields.remove("structuredContent") {
        let repeated = content.iter().any(|block| {
            block["text"]
                .as_str()
                .and_then(|text| serde_json::from_str::<Value>(text).ok())
                .is_some_and(|text| text == data)
        });
        if !repeated {
            content.push(json!({"type":"text","text":data.to_string()}));
        }
    }
    let rest = result.to_string().len() + r#","content":[]"#.len();
    let whole = rest + content.iter().map(cost).sum::<usize>();
    if whole <= max {
        result["content"] = json!(content);
        return Fit::Whole;
    }
    let reserved: usize = content
        .iter()
        .filter(|block| media(block).is_some())
        .map(cost)
        .sum();
    let Some(mut room) = max.checked_sub(rest + NOTE_BYTES + reserved) else {
        return Fit::Never;
    };
    let mut left_out = Vec::new();
    content.retain_mut(|block| {
        if media(block).is_some() {
            return true;
        }
        let size = cost(block);
        if size <= room {
            room -= size;
            return true;
        }
        let label = name(block);
        if let Some(text) = text_mut(block) {
            let frame = size - text.chars().map(encoded_len).sum::<usize>();
            let left = room.saturating_sub(frame);
            if text.chars().next().is_some_and(|c| encoded_len(c) <= left) {
                cut(text, left);
                room = 0;
                return true;
            }
        }
        left_out.extend(label);
        false
    });
    let mut note = format!(
        "[Cut by Latch: {full} bytes, limit {max}. The call finished. Narrow the request for the rest."
    );
    if !left_out.is_empty() {
        let more = left_out.len().saturating_sub(MAX_NAMED);
        left_out.truncate(MAX_NAMED);
        note += &format!(" Left out: {}", left_out.join(", "));
        if more > 0 {
            note += &format!(" and {more} more");
        }
        note.push('.');
    }
    note.push(']');
    content.push(json!({"type":"text","text":note}));
    result["content"] = json!(content);
    Fit::Cut
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn bounded(result: Value) -> Value {
        let mut reply = json!({"jsonrpc":"2.0","id":1,"result":result});
        bound(&mut reply);
        // A reply carries a result or an error, never both.
        assert_ne!(reply.get("result").is_some(), reply.get("error").is_some());
        reply
    }
    fn text(s: &str) -> Value {
        json!({"type":"text","text":s})
    }
    fn is_note(block: &Value) -> bool {
        block["text"]
            .as_str()
            .is_some_and(|t| t.contains("The call finished"))
    }

    #[test]
    fn long_text_is_cut_to_the_limit_on_a_character_and_marked() {
        let r = bounded(json!({"content":[text(&"é\"\n\u{1}".repeat(30_000))],"isError":true}));
        let size = r.to_string().len();
        assert!(
            (MAX_BYTES - 3 * ENVELOPE_BYTES..=MAX_BYTES).contains(&size),
            "{size}"
        );
        assert_eq!(r["result"]["isError"], true);
        assert!(is_note(&r["result"]["content"][1]));
    }

    #[test]
    fn many_small_blocks_keep_the_first_ones_whole() {
        let blocks: Vec<_> = (0..5000)
            .map(|i| text(&format!("{i} {}", "x".repeat(200))))
            .collect();
        let started = std::time::Instant::now();
        let r = bounded(json!({"content":blocks}));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        let kept = r["result"]["content"].as_array().unwrap();
        assert!(kept.len() > 100 && kept.iter().all(|b| b["text"] != ""));
        assert_eq!(kept[0], blocks[0]);
        assert!(is_note(kept.last().unwrap()));
    }

    #[test]
    fn structured_data_is_dropped_only_when_the_text_repeats_it() {
        let data = json!({"rows":vec!["r"; 3_500]});
        let r = bounded(json!({"content":[text(&data.to_string())],"structuredContent":data}));
        assert_eq!(r["result"]["content"], json!([text(&data.to_string())]));
        let data = json!({"rows":vec!["r"; 20_000]});
        let r = bounded(json!({"content":[text("Found 20000 rows")],"structuredContent":data}));
        assert_eq!(r["result"]["content"][0]["text"], "Found 20000 rows");
        assert!(r["result"]["content"][1]["text"].as_str().unwrap().len() > 20_000);
        assert!(is_note(&r["result"]["content"][2]));
    }

    #[test]
    fn files_are_cut_and_media_passes_whole() {
        let r = bounded(json!({"content":[
            text("a.txt"),
            {"type":"resource","resource":{"uri":"file:///a.txt","text":"x".repeat(50_000)}},
            {"type":"image","mimeType":"image/png","data":"A".repeat(90_000)},
            {"type":"resource","resource":{"uri":"file:///b","blob":"B".repeat(90_000)}}
        ]}));
        let c = &r["result"]["content"];
        assert!(c[1]["resource"]["text"].as_str().unwrap().len() > 30_000);
        assert_eq!(c[2]["data"].as_str().unwrap().len(), 90_000);
        assert_eq!(c[3]["resource"]["blob"].as_str().unwrap().len(), 90_000);
        assert!(is_note(&c[4]));
    }

    #[test]
    fn what_did_not_fit_is_named_and_takes_no_room() {
        let file = |uri: &str, size| json!({"type":"resource","resource":{"uri":uri,"text":"x".repeat(size)}});
        let r = bounded(json!({"content":[
            {"type":"resource_link","uri":"file:///link","name":"l","description":"d".repeat(40_000)},
            text("IMPORTANT"),
            {"type":"image","data":"not base64 ".repeat(5_000)},
            file("file:///big", 40_000),
            file("file:///late", 3_000)
        ]}));
        let c = r["result"]["content"].as_array().unwrap();
        assert_eq!(c[0]["text"], "IMPORTANT");
        assert_eq!(c[1]["resource"]["uri"], "file:///big");
        assert_eq!(c.len(), 3);
        assert!(
            c[2]["text"]
                .as_str()
                .unwrap()
                .contains("Left out: file:///link, file:///late.")
        );
        assert!(r.to_string().len() <= MAX_BYTES);
    }

    /// The one answer that tells a caller not to retry.
    #[test]
    fn an_unknown_outcome_passes_unchanged() {
        use crate::pipe::mcp::protocol::McpCallResult;
        let lost = json!(McpCallResult::outcome_unknown("connection reset"));
        let direct = bounded(lost.clone());
        assert!(McpCallResult::is_outcome_unknown(&direct["result"]));
        let task = bounded(json!({"taskId":"t","status":"completed","result":lost}));
        assert!(McpCallResult::is_outcome_unknown(&task["result"]["result"]));
    }

    #[test]
    fn a_resource_that_cannot_fit_leaves_its_room_to_the_next_block() {
        let r = bounded(json!({"content":[
            text(&"a".repeat(25_000)),
            {"type":"resource","resource":{"uri":format!("file:///{}", "u".repeat(8_000)),"text":"t"}},
            text("IMPORTANT")
        ]}));
        assert_eq!(r["result"]["content"][1]["text"], "IMPORTANT");
    }

    #[test]
    fn a_result_is_complete_unless_data_is_lost() {
        let complete = |size: usize| {
            let data = json!({"a":"x".repeat(size)});
            bound(&mut json!({"id":1,"result":{
                "content":[{"type":"text","text":data.to_string()}],"structuredContent":data}}))
        };
        assert!(complete(20_000), "only the copy goes");
        assert!(!complete(40_000));
    }

    #[test]
    fn long_errors_are_cut_and_unknown_shapes_are_reported() {
        let mut reply = json!({"id":1,"error":{"code":-32000,"message":"é".repeat(300_000)}});
        bound(&mut reply);
        assert!(reply.to_string().len() < 10_000);
        let r = bounded(json!({"other":"x".repeat(40_000)}));
        assert!(r["error"]["message"].as_str().unwrap().contains("exceeded"));
    }
}
