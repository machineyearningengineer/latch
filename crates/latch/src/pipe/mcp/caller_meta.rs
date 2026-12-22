//! The caller metadata latch forwards upstream (SEAM C6, `seam/v1` `CallerMeta`).
//!
//! Only the allowlisted keys pass, each value a valid `CallerTag`; every other `_meta` key a
//! caller sends is dropped. Tags correlate calls and never grant authority.

use serde_json::{Value, json};

/// Job Harness's ACP session tag: the one key `CallerMeta` defines.
pub(crate) const ACP_SESSION: &str = "org.job-harness/acp-session";

/// `raw` if it is a valid `CallerTag` (at most 128 characters of `[A-Za-z0-9._:-]`, starting
/// with a letter or digit); otherwise nothing, so an invalid tag is dropped, not forwarded.
pub(crate) fn caller_tag(raw: &str) -> Option<String> {
    latch_seam::types::CallerTag::try_from(raw)
        .ok()
        .map(String::from)
}

/// The `_meta` to send with a `tools/call`, if the caller gave a valid ACP session tag.
pub(crate) fn upstream_meta(acp_session: Option<&str>) -> Option<Value> {
    let tag = caller_tag(acp_session?)?;
    Some(json!({ ACP_SESSION: tag }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_valid_tags_are_forwarded() {
        let uuid = "0b7c9a52-5d41-4a8e-9f1e-3c2d7e8f9a10";
        assert_eq!(
            upstream_meta(Some(uuid)),
            Some(json!({ ACP_SESSION: uuid }))
        );
        assert_eq!(upstream_meta(None), None);
        for bad in [
            "",
            "-leading-dash",
            "has space",
            "new\nline",
            "slash/inside",
            "\u{202e}rtl",
            &"a".repeat(129),
        ] {
            assert_eq!(upstream_meta(Some(bad)), None, "{bad:?}");
        }
        assert!(upstream_meta(Some(&"a".repeat(128))).is_some());
    }
}
