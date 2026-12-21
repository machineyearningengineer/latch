//! A strict reader for AWS STS Query API responses.
//!
//! STS answers in a small, fixed XML shape. This reads exactly that shape
//! and refuses the rest: no DTDs, comments, CDATA or processing
//! instructions (one leading `<?xml ...?>` declaration aside), no unknown
//! entities, bounded depth. Element names are compared without prefix.

use zeroize::Zeroizing;

use super::OidcError;

const MAX_DEPTH: usize = 16;
const MAX_NODES: usize = 256;

/// The four credential values of an `AssumeRoleWithWebIdentity` result.
pub(super) struct StsCredentials {
    pub access_key_id: Zeroizing<String>,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Zeroizing<String>,
}

struct Node {
    /// As written, prefix included: the end tag must repeat it exactly.
    qname: String,
    name: String,
    text: Zeroizing<String>,
    children: Vec<Node>,
}

/// Reads an `AssumeRoleWithWebIdentityResponse`, or the `<Code>` of an
/// `ErrorResponse` as the error. Nothing else from the body is surfaced.
pub(super) fn parse_assume_role(body: &str) -> Result<StsCredentials, OidcError> {
    let root = parse(body)?;
    if root.name == "ErrorResponse" {
        let code = one(&root, "Error")
            .and_then(|e| one(e, "Code"))
            .map(|c| c.text.trim().to_owned())
            .filter(|c| {
                !c.is_empty() && c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric())
            })
            .unwrap_or_else(|| "unknown".to_owned());
        return Err(OidcError::Exchange(format!("AWS STS refused: {code}")));
    }
    if root.name != "AssumeRoleWithWebIdentityResponse" {
        return Err(malformed());
    }
    let creds = one(&root, "AssumeRoleWithWebIdentityResult")
        .and_then(|r| one(r, "Credentials"))
        .ok_or_else(malformed)?;
    let field = |name: &str| -> Result<Zeroizing<String>, OidcError> {
        let value = one(creds, name).ok_or_else(malformed)?;
        if !value.children.is_empty() {
            return Err(malformed());
        }
        let text = value.text.trim();
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(malformed());
        }
        Ok(Zeroizing::new(text.to_owned()))
    };
    // Latch keeps its own, shorter expiry; the element must still be a time.
    if !is_timestamp(&field("Expiration")?) {
        return Err(malformed());
    }
    Ok(StsCredentials {
        access_key_id: field("AccessKeyId")?,
        secret_access_key: field("SecretAccessKey")?,
        session_token: field("SessionToken")?,
    })
}

/// `2026-12-20T12:15:00Z`, with optional fractional seconds.
fn is_timestamp(t: &str) -> bool {
    let b = t.as_bytes();
    let digits =
        |r: std::ops::Range<usize>| b.get(r).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    let fraction = b.get(19..b.len().saturating_sub(1)).is_some_and(|f| {
        f.is_empty()
            || (f.len() >= 2 && f.first() == Some(&b'.') && f[1..].iter().all(u8::is_ascii_digit))
    });
    b.len() >= 20
        && digits(0..4)
        && b.get(4) == Some(&b'-')
        && digits(5..7)
        && b.get(7) == Some(&b'-')
        && digits(8..10)
        && b.get(10) == Some(&b'T')
        && digits(11..13)
        && b.get(13) == Some(&b':')
        && digits(14..16)
        && b.get(16) == Some(&b':')
        && digits(17..19)
        && b.last() == Some(&b'Z')
        && fraction
}

fn malformed() -> OidcError {
    OidcError::Exchange("AWS STS response is malformed".to_owned())
}

/// The only child named `name`; `None` if absent or repeated.
fn one<'a>(node: &'a Node, name: &str) -> Option<&'a Node> {
    let mut found = node.children.iter().filter(|c| c.name == name);
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

fn parse(body: &str) -> Result<Node, OidcError> {
    let mut rest = body.trim_start_matches('\u{feff}');
    if rest.starts_with("<?xml ") || rest.starts_with("<?xml?>") {
        let end = rest.find("?>").ok_or_else(malformed)?;
        rest = rest.get(end + 2..).ok_or_else(malformed)?;
    }
    if rest.contains("<!") || rest.contains("<?") {
        return Err(malformed());
    }
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    let mut nodes = 0usize;
    while !rest.is_empty() {
        let Some(open) = rest.find('<') else {
            push_text(&mut stack, rest)?;
            break;
        };
        let (text, tag) = rest.split_at(open);
        push_text(&mut stack, text)?;
        let close = tag.find('>').ok_or_else(malformed)?;
        let inner = tag.get(1..close).ok_or_else(malformed)?;
        rest = tag.get(close + 1..).ok_or_else(malformed)?;
        if let Some(name) = inner.strip_prefix('/') {
            let node = stack.pop().ok_or_else(malformed)?;
            if name.trim_end() != node.qname {
                return Err(malformed());
            }
            attach(&mut stack, &mut root, node)?;
            continue;
        }
        let (inner, empty) = match inner.strip_suffix('/') {
            Some(inner) => (inner, true),
            None => (inner, false),
        };
        let name = inner.split(char::is_whitespace).next().unwrap_or_default();
        attributes(&inner[name.len()..])?;
        nodes += 1;
        if nodes > MAX_NODES || stack.len() >= MAX_DEPTH {
            return Err(malformed());
        }
        let node = Node {
            qname: name.to_owned(),
            name: local(name)?,
            text: Zeroizing::new(String::new()),
            children: Vec::new(),
        };
        if empty {
            attach(&mut stack, &mut root, node)?;
        } else {
            stack.push(node);
        }
    }
    if !stack.is_empty() {
        return Err(malformed());
    }
    root.ok_or_else(malformed)
}

fn attach(stack: &mut [Node], root: &mut Option<Node>, node: Node) -> Result<(), OidcError> {
    match stack.last_mut() {
        Some(parent) => parent.children.push(node),
        None if root.is_none() => *root = Some(node),
        None => return Err(malformed()),
    }
    Ok(())
}

fn push_text(stack: &mut [Node], raw: &str) -> Result<(), OidcError> {
    match stack.last_mut() {
        Some(node) => node.text.push_str(&unescape(raw)?),
        None if raw.trim().is_empty() => {}
        None => return Err(malformed()),
    }
    Ok(())
}

/// Checks a start tag's attributes are well-formed `name="value"` pairs.
/// Their values are not used.
fn attributes(mut rest: &str) -> Result<(), OidcError> {
    loop {
        let trimmed = rest.trim_start();
        if trimmed.is_empty() {
            return Ok(());
        }
        if trimmed.len() == rest.len() {
            return Err(malformed());
        }
        let (name, value) = trimmed.split_once('=').ok_or_else(malformed)?;
        local(name)?;
        let quote = value.chars().next().filter(|q| *q == '"' || *q == '\'');
        let quote = quote.ok_or_else(malformed)?;
        let body = &value[1..];
        let end = body.find(quote).ok_or_else(malformed)?;
        let text = &body[..end];
        if text.contains('<') {
            return Err(malformed());
        }
        unescape(text)?;
        rest = &body[end + 1..];
    }
}

/// The element name without any namespace prefix.
fn local(name: &str) -> Result<String, OidcError> {
    let (prefix, local) = name.split_once(':').unwrap_or(("", name));
    if local.is_empty()
        || (name.contains(':') && prefix.is_empty())
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(malformed());
    }
    Ok(local.to_owned())
}

fn unescape(raw: &str) -> Result<Zeroizing<String>, OidcError> {
    let mut out = Zeroizing::new(String::with_capacity(raw.len()));
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        let (plain, entity) = rest.split_at(amp);
        out.push_str(plain);
        let end = entity.find(';').ok_or_else(malformed)?;
        let name = entity.get(1..end).ok_or_else(malformed)?;
        out.push(match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => numeric(name).ok_or_else(malformed)?,
        });
        rest = entity.get(end + 1..).ok_or_else(malformed)?;
    }
    out.push_str(rest);
    Ok(out)
}

fn numeric(name: &str) -> Option<char> {
    let digits = name.strip_prefix('#')?;
    let code = match digits.strip_prefix('x') {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => digits.parse().ok()?,
    };
    char::from_u32(code).filter(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
}
