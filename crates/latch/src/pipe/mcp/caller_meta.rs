//! The caller metadata latch forwards upstream (SEAM C6, `seam/v1` `CallerMeta`).
//!
//! Only the allowlisted keys pass, each value a valid `CallerTag`; every other `_meta` key a
//! caller sends is dropped. Tags correlate calls and never grant authority.

use serde_json::{Value, json};

/// Job Harness's ACP session tag: the one key `CallerMeta` defines.
pub(crate) const ACP_SESSION: &str = "org.job-harness/acp-session";

/// The longest `CallerTag`, in characters (all ASCII, so also bytes).
const MAX_TAG: usize = 128;

/// `raw` if it is a valid `CallerTag`: `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`. Otherwise
/// nothing, so an invalid tag is dropped, not forwarded. A test checks this against the
/// validator generated from `seam/v1` (a dev-dependency, so `latch-cli` still packages alone).
pub(crate) fn caller_tag(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let valid = bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.len() <= MAX_TAG
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(b));
    valid.then(|| raw.to_owned())
}

/// The ACP session tag for a call: `ACP_SESSION_TAG` if set, else the call's `_meta` key.
/// Unvalidated; `call_gated` drops an invalid one.
pub(crate) fn acp_session(params: &Value) -> Option<String> {
    std::env::var("ACP_SESSION_TAG")
        .ok()
        .or_else(|| params["_meta"][ACP_SESSION].as_str().map(str::to_owned))
}

/// The `_meta` sent upstream with a `tools/call`. Built only from a valid tag, so a transport
/// given one never forwards anything else.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct UpstreamMeta(Value);

impl UpstreamMeta {
    /// The `_meta` for `acp_session`, if it is a valid `CallerTag`.
    pub(crate) fn for_session(acp_session: Option<&str>) -> Option<Self> {
        let tag = caller_tag(acp_session?)?;
        Some(Self(json!({ ACP_SESSION: tag })))
    }

    /// Adds this `_meta` to a `tools/call`'s params.
    pub(crate) fn attach(meta: Option<&Self>, params: &mut Value) {
        if let Some(Self(meta)) = meta {
            params["_meta"] = meta.clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_valid_tags_are_forwarded() {
        let uuid = "0b7c9a52-5d41-4a8e-9f1e-3c2d7e8f9a10";
        let mut params = json!({});
        UpstreamMeta::attach(UpstreamMeta::for_session(Some(uuid)).as_ref(), &mut params);
        assert_eq!(params, json!({"_meta": { ACP_SESSION: uuid }}));
        assert_eq!(UpstreamMeta::for_session(None), None);
        for bad in [
            "",
            "-leading-dash",
            "has space",
            "new\nline",
            "slash/inside",
            "\u{202e}rtl",
            &"a".repeat(129),
        ] {
            assert_eq!(UpstreamMeta::for_session(Some(bad)), None, "{bad:?}");
        }
        assert!(UpstreamMeta::for_session(Some(&"a".repeat(128))).is_some());
    }

    /// The hand-written check agrees with the one generated from `seam/v1`'s `CallerTag`.
    #[test]
    fn the_tag_check_matches_the_contract() {
        let mut cases: Vec<String> = ["", "a", "A.b_c:d-e", "_x", ".x", ":x", "x/y", "x y"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        for c in (0u32..0x250).chain([0x202e, 0x1f600, 0xff21, 0x0660]) {
            let Some(c) = char::from_u32(c) else { continue };
            cases.push(format!("{c}"));
            cases.push(format!("a{c}"));
            cases.push(format!("a{c}b"));
        }
        for n in [127, 128, 129, 200] {
            cases.push("a".repeat(n));
            cases.push(format!("{}\u{e9}", "a".repeat(n - 1)));
        }
        for case in cases {
            let contract = latch_seam::types::CallerTag::try_from(case.as_str()).is_ok();
            assert_eq!(caller_tag(&case).is_some(), contract, "{case:?}");
        }
    }
}
