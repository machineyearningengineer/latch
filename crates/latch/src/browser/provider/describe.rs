//! `describe` (SEAM C3): reads what a relay host says an agent or a page wants to do.
//!
//! `latch-seam`, which defines it, is not published, so latch reads it here and its tests hold
//! the two together.

use latch_kernel::browser::{Class, LoginKind};
use serde::Deserialize;
use serde_json::Value;

use super::shape::{MAX_INT, digit, lower, name, opaque, present};
use crate::browser::policy::class_name;

const INVALID: &str = "schema.invalid";

const CLASSES: [Class; 9] = [
    Class::Read,
    Class::Navigate,
    Class::Input,
    Class::Submit,
    Class::Login,
    Class::Pay,
    Class::Send,
    Class::Delete,
    Class::Unknown,
];

/// What a relay host reported.
#[derive(Debug)]
pub(super) enum Described {
    /// It waits for a decision.
    Asked(Asked),
    /// A WebSocket it could not stop: recorded, never decided.
    Reported(Asked),
    /// `observe` and `human`, which agent policy does not decide.
    Undecided,
}

/// An `action` or `page` descriptor. Its URL, target and field names are checked and dropped:
/// policy goes by the origin, and the decision log keeps nothing a page could have written.
#[derive(Debug)]
pub(super) struct Asked {
    pub page: bool,
    pub operation_id: String,
    pub lease_id: Option<String>,
    pub identity: String,
    pub op: String,
    pub class: Class,
    pub origin: String,
    pub epoch: u64,
    pub ticket: String,
    pub password_field: bool,
    pub login: LoginKind,
    /// The caller's ACP session tag. It correlates and grants nothing.
    pub acp_session: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Describe {
    #[serde(rename = "type")]
    _type: String,
    descriptor: Descriptor,
}

/// Every member of the four variants. [`members`] says which of them each has.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    r#type: String,
    identity: String,
    op: String,
    at_ms: u64,
    #[serde(default, deserialize_with = "present")]
    operation_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    lease_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    connection_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    class: Option<String>,
    #[serde(default, deserialize_with = "present")]
    origin: Option<String>,
    #[serde(default, deserialize_with = "present")]
    url: Option<String>,
    #[serde(default, deserialize_with = "present")]
    target: Option<Target>,
    #[serde(default, deserialize_with = "present")]
    field_names: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    password_field: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    login: Option<String>,
    #[serde(default, deserialize_with = "present")]
    epoch: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    ticket: Option<String>,
    #[serde(default, deserialize_with = "present")]
    evidence: Option<Evidence>,
    #[serde(default, deserialize_with = "present")]
    caller: Option<Caller>,
    #[serde(default, deserialize_with = "present")]
    method: Option<String>,
    #[serde(default, deserialize_with = "present")]
    initiator: Option<String>,
    #[serde(default, deserialize_with = "present")]
    reported_only: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    #[serde(default, deserialize_with = "present")]
    role: Option<String>,
    #[serde(default, deserialize_with = "present")]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Evidence {
    adapter: String,
    amount: String,
    currency: String,
    #[serde(default, deserialize_with = "present")]
    destination: Option<String>,
    #[serde(default, deserialize_with = "present")]
    account: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Caller {
    #[serde(
        rename = "org.job-harness/acp-session",
        default,
        deserialize_with = "present"
    )]
    pub(super) session: Option<String>,
}

/// The members a variant must and may have besides `type`, `identity`, `op` and `at_ms`, and its
/// operations.
type Members = (
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
);

fn members(variant: &str) -> Option<Members> {
    Some(match variant {
        "action" => (
            &[
                "operation_id",
                "lease_id",
                "class",
                "origin",
                "url",
                "epoch",
                "ticket",
            ],
            &[
                "target",
                "field_names",
                "password_field",
                "login",
                "evidence",
                "caller",
            ],
            &[
                "click",
                "key",
                "type",
                "fill",
                "upload",
                "navigate",
                "scroll",
                "tab",
                "close",
                "read",
                "snapshot",
                "screenshot",
            ],
        ),
        "page" => (
            &["operation_id", "class", "origin", "url", "epoch", "ticket"],
            &["lease_id", "method", "initiator", "reported_only"],
            &["navigation", "request", "websocket", "worker"],
        ),
        "observe" => (
            &["lease_id", "connection_id"],
            &["origin", "url", "caller"],
            &["status", "events"],
        ),
        "human" => (
            &["epoch"],
            &["origin", "url"],
            &["click", "key", "type", "navigate", "takeover", "handback"],
        ),
        _ => return None,
    })
}

/// Reads one `describe`, whose JSON is `shape`, strictly. It may name a caller only if `callers`,
/// which both sides agreed. The error is a SEAM tag.
pub(super) fn decode(line: &[u8], shape: &Value, callers: bool) -> Result<Described, &'static str> {
    let d = &shape["descriptor"];
    // Serde would take a struct written as an array.
    let nested = ["target", "evidence", "caller"];
    if !d.is_object() || nested.iter().any(|k| d[*k].is_array()) {
        return Err(INVALID);
    }
    let read: Describe = serde_json::from_slice(line).map_err(|_| INVALID)?;
    let read = read.descriptor;
    let (must, may, ops) = members(&read.r#type).ok_or(INVALID)?;
    let known = |k: &str| {
        ["type", "identity", "op", "at_ms"].contains(&k) || must.contains(&k) || may.contains(&k)
    };
    let fits = must.iter().all(|k| d.get(k).is_some())
        && d.as_object().is_some_and(|d| d.keys().all(|k| known(k)))
        && ops.contains(&&*read.op);
    if !fits || !read.valid() {
        return Err(INVALID);
    }
    // latch does not offer `seam.money`.
    if read.evidence.is_some() || (read.caller.is_some() && !callers) {
        return Err("meaning.no_common_capability");
    }
    if !["action", "page"].contains(&&*read.r#type) {
        return Ok(Described::Undecided);
    }
    let reported = read.reported_only.is_some();
    let asked = read.asked().ok_or(INVALID)?;
    Ok(if reported {
        Described::Reported(asked)
    } else {
        Described::Asked(asked)
    })
}

impl Descriptor {
    /// Whether every member has a value the contract allows.
    fn valid(&self) -> bool {
        fn all<T>(member: Option<&T>, valid: impl FnOnce(&T) -> bool) -> bool {
            member.is_none_or(valid)
        }
        let ids = [&self.operation_id, &self.lease_id, &self.connection_id];
        name(
            &self.identity,
            63,
            |c| lower(c) || digit(c),
            |c| lower(c) || digit(c) || c == b'-',
        ) && self.at_ms <= MAX_INT
            && ids.into_iter().all(|m| all(m.as_ref(), |id| valid_id(id)))
            && all(self.class.as_ref(), |c| class(c).is_some())
            && [&self.origin, &self.initiator]
                .into_iter()
                .all(|m| all(m.as_ref(), |o| origin(o)))
            && all(self.url.as_ref(), |url| self.url_fits(url))
            && all(self.target.as_ref(), Target::valid)
            && all(self.field_names.as_ref(), |names| {
                super::shape::list(names, 0, 64, |n| n.chars().count() <= 128)
            })
            && all(self.login.as_ref(), |l| login(l).is_some())
            && all(self.epoch.as_ref(), |e| *e <= MAX_INT)
            && all(self.ticket.as_ref(), |t| name(t, 128, opaque, opaque))
            && all(self.evidence.as_ref(), Evidence::valid)
            && all(self.caller.as_ref(), Caller::valid)
            && all(self.method.as_ref(), |m| {
                name(
                    m,
                    16,
                    |c| c.is_ascii_uppercase(),
                    |c| c.is_ascii_uppercase(),
                )
            })
            && all(self.reported_only.as_ref(), |r| {
                *r && self.op == "websocket"
            })
    }

    /// Whether `url` is sanitized and at exactly the descriptor's origin.
    fn url_fits(&self, url: &str) -> bool {
        if url == "about:blank" {
            return self.op != "websocket";
        }
        let host = url.find("://").map_or(0, |at| at + 3);
        let end = url[host..].find('/').map_or(url.len(), |at| host + at);
        let (at, path) = url.split_at(end);
        url.len() <= 4096
            && origin_shape(at)
            && self.origin.as_ref().is_none_or(|origin| at == origin)
            && path
                .bytes()
                .all(|c| c.is_ascii_graphic() && !b"#;?".contains(&c))
    }

    fn asked(self) -> Option<Asked> {
        Some(Asked {
            page: self.r#type == "page",
            operation_id: self.operation_id?,
            lease_id: self.lease_id,
            identity: self.identity,
            op: self.op,
            class: class(&self.class?)?,
            origin: self.origin?,
            epoch: self.epoch?,
            ticket: self.ticket?,
            password_field: self.password_field == Some(true),
            login: self
                .login
                .map_or(Some(LoginKind::Credentials), |l| login(&l))?,
            acp_session: self.caller.and_then(|c| c.session),
        })
    }
}

impl Target {
    fn valid(&self) -> bool {
        self.role.as_ref().is_none_or(|r| name(r, 32, lower, lower))
            && self.name.as_ref().is_none_or(|n| n.chars().count() <= 256)
    }
}

impl Evidence {
    pub(super) fn valid(&self) -> bool {
        let upper = |c: u8| c.is_ascii_uppercase();
        let party = |p: &Option<String>| p.as_ref().is_none_or(|p| p.chars().count() <= 256);
        name(
            &self.adapter,
            64,
            |c| lower(c) || digit(c),
            |c| lower(c) || digit(c) || b".-".contains(&c),
        ) && name(&self.amount, 19, digit, digit)
            && (self.amount == "0" || !self.amount.starts_with('0'))
            && self.currency.len() == 3
            && name(&self.currency, 3, upper, upper)
            && party(&self.destination)
            && party(&self.account)
    }
}

impl Caller {
    pub(super) fn valid(&self) -> bool {
        let first = |c: u8| c.is_ascii_alphanumeric();
        self.session
            .as_ref()
            .is_none_or(|s| name(s, 128, first, |c| first(c) || b"._:-".contains(&c)))
    }
}

/// An `Id`.
pub(super) fn valid_id(text: &str) -> bool {
    name(text, 64, opaque, opaque)
}

fn class(text: &str) -> Option<Class> {
    CLASSES.into_iter().find(|c| class_name(*c) == text)
}

fn login(text: &str) -> Option<LoginKind> {
    match text {
        "restore" => Some(LoginKind::Restore),
        "credentials" => Some(LoginKind::Credentials),
        _ => None,
    }
}

/// An `http` or `https` scheme and authority of the characters the contract allows.
fn origin_shape(text: &str) -> bool {
    let Some(authority) = text
        .strip_prefix("https://")
        .or_else(|| text.strip_prefix("http://"))
    else {
        return false;
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (host, Some(port)),
        _ => (authority, None),
    };
    let alnum = |c: u8| lower(c) || digit(c);
    let host_fits = match host.strip_prefix('[') {
        Some(address) => address.strip_suffix(']').is_some_and(|a| {
            (2..=45).contains(&a.len())
                && a.bytes()
                    .all(|c| digit(c) || (b'a'..=b'f').contains(&c) || b":.".contains(&c))
        }),
        None => {
            name(host, 253, alnum, |c| alnum(c) || b".-".contains(&c))
                && host.bytes().last().is_some_and(alnum)
        }
    };
    text.len() <= 270 && host_fits && port.is_none_or(|p| name(p, 5, digit, digit))
}

/// An origin as the WHATWG URL standard writes it, so that one origin has one spelling.
pub(super) fn origin(text: &str) -> bool {
    origin_shape(text)
        && url::Url::parse(text).is_ok_and(|url| url.origin().ascii_serialization() == text)
}

#[cfg(test)]
#[path = "describe_tests.rs"]
mod tests;
