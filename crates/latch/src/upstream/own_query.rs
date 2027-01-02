//! The query that a route's own URL has is latch's to add. Replies name addresses without it.

use http::header::LOCATION;
use http::{HeaderMap, HeaderValue, StatusCode};

use super::base_url;

/// How often an address inside an address inside another is decoded.
const DEPTH: usize = 8;
/// The longest `[a][b]` after a parameter's name.
const LIST: usize = 100;

/// The parameters in a route's URL, for the reply to one request.
pub(crate) struct OwnQuery(Vec<Param>);

/// One parameter, decoded.
struct Param {
    /// Without the `[]` or `[0]` of a list.
    name: Vec<u8>,
    value: Vec<u8>,
    /// The request has the same, inside a value of its own.
    asked: bool,
}

/// A byte of a text that may be percent-encoded, and where it was in there.
#[derive(Clone, Copy)]
struct Char {
    byte: u8,
    start: usize,
    end: usize,
}

impl Char {
    const fn len(self) -> usize {
        self.end - self.start
    }

    /// How often it is encoded: `?`, `%3F`, `%253F`.
    const fn depth(self) -> usize {
        self.len() / 2
    }

    /// Ends an address in a header.
    const fn ends(self) -> bool {
        self.byte.is_ascii_whitespace() || matches!(self.byte, b'<' | b'>' | b'"')
    }
}

impl OwnQuery {
    /// For a request to `path` with `query`, on a route at `base`.
    pub(crate) fn of(base: &str, path: &str, query: Option<&str>) -> Self {
        let url = base_url(base);
        let own = url.as_ref().and_then(url::Url::query).unwrap_or_default();
        let mut params = Vec::new();
        for pair in own.split('&') {
            params.push(Param::read(pair));
            // Some servers split on `;` too.
            if pair.contains(';') {
                params.extend(pair.split(';').map(Param::read));
            }
        }
        // PHP drops spaces before a name.
        let trimmed = params.iter().filter_map(|param| {
            let spaces = param.name.iter().take_while(|b| **b == b' ').count();
            (0 < spaces && spaces < param.name.len()).then(|| Param {
                name: param.name.iter().skip(spaces).copied().collect(),
                value: param.value.clone(),
                asked: false,
            })
        });
        let trimmed: Vec<_> = trimmed.collect();
        params.extend(trimmed);
        params.retain(|param| !param.name.is_empty() || !param.value.is_empty());
        let request = format!("{path}?{}", query.unwrap_or_default());
        let asked = |param: Param| {
            let one = Self(vec![param]);
            let asked = one.without(request.as_bytes()).len() < request.len();
            one.0.into_iter().map(move |one| Param { asked, ..one })
        };
        Self(params.into_iter().flat_map(asked).collect())
    }

    /// A header of the reply, such as `Location` or `Link`, without these parameters.
    pub(crate) fn strip(&self, value: &HeaderValue) -> Option<HeaderValue> {
        if self.0.is_empty() {
            return Some(value.clone());
        }
        HeaderValue::from_bytes(&self.without(value.as_bytes())).ok()
    }

    /// Whether the reply is a redirect whose page would repeat them: many servers write the address
    /// there too.
    pub(crate) fn in_page(&self, status: StatusCode, headers: &HeaderMap) -> bool {
        !self.0.is_empty() && status.is_redirection() && headers.contains_key(LOCATION)
    }

    fn without(&self, text: &[u8]) -> Vec<u8> {
        let mut chars = chars(text);
        for _ in 0..DEPTH {
            chars = self.pass(&chars);
            let Some(decoded) = decoded(&chars) else {
                break;
            };
            chars = decoded;
        }
        let kept = chars.iter().filter_map(|c| text.get(c.start..c.end));
        kept.flatten().copied().collect()
    }

    /// Takes each parameter out with one separator, so the rest is still a query.
    fn pass(&self, chars: &[Char]) -> Vec<Char> {
        let mut kept: Vec<Char> = Vec::with_capacity(chars.len());
        // How many `?` this address has so far, by how often each is encoded.
        let mut asks = [0_usize; DEPTH + 1];
        let mut in_query = false;
        let mut at = 0;
        while let Some(&char) = chars.get(at) {
            if let Some(&before) = kept.last()
                && (matches!(before.byte, b'?' | b'&' | b'#')
                    || in_query && matches!(before.byte, b';' | b'='))
            {
                let [plain, ..] = asks;
                let same = asks.get(before.depth()).copied().unwrap_or_default();
                // Inside a value, where some servers leave the `?` as it is.
                let inside = before.byte == b'=' || same > 1;
                // Not inside one for sure.
                let outer = before.len() == 1
                    && match before.byte {
                        b'=' => false,
                        b'?' => plain == 1,
                        _ => plain > 0,
                    };
                let rest = chars.get(at..).unwrap_or_default();
                let found = self.0.iter().filter(|param| outer || !param.asked);
                let found = found.filter_map(|param| param.at(before, inside, rest));
                if let Some(len) = found.max() {
                    at += len;
                    let after = chars.get(at + 1);
                    match chars.get(at) {
                        Some(next)
                            if next.len() >= before.len()
                                && (next.byte == b'&'
                                    || next.byte == b';' && after.is_some_and(|c| !c.ends())) =>
                        {
                            at += 1;
                        }
                        _ if before.byte == b'=' => {}
                        _ => {
                            kept.pop();
                            let first = kept.last().is_none_or(|c| c.ends() || c.byte == b'=');
                            if before.byte == b'?' && first {
                                // Without it, this would be no address.
                                kept.push(before);
                            } else if before.byte == b'?'
                                && let Some(asks) = asks.get_mut(before.depth())
                            {
                                *asks = asks.saturating_sub(1);
                            }
                        }
                    }
                    continue;
                }
            }
            // An encoded space is part of an address.
            if char.len() == 1 && char.ends() {
                (in_query, asks) = (false, [0; DEPTH + 1]);
            }
            in_query |= matches!(char.byte, b'?' | b'#');
            if char.byte == b'?'
                && let Some(asks) = asks.get_mut(char.depth())
            {
                *asks += 1;
            }
            kept.push(char);
            at += 1;
        }
        kept
    }
}

impl Param {
    fn read(pair: &str) -> Self {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let decode = |text: &str| -> Vec<u8> {
            let chars = chars(text.as_bytes());
            let decoded = decoded(&chars).unwrap_or(chars);
            decoded.iter().map(|c| c.byte).collect()
        };
        let mut name = decode(&name.replace('+', " "));
        if let Some(list) = name.iter().position(|b| *b == b'[')
            && name.get(list..).is_some_and(|list| list.contains(&b']'))
        {
            name.truncate(list);
        }
        Self {
            name,
            value: decode(value),
            asked: false,
        }
    }

    /// The length of this parameter at the start of `chars`, after `before`. `inside` if that is
    /// inside the value of another.
    fn at(&self, before: Char, inside: bool, chars: &[Char]) -> Option<usize> {
        if self.value.is_empty() && matches!(before.byte, b'#' | b'=') {
            return None;
        }
        // PHP puts `_` for these.
        let mut len = starts(chars, &self.name, b" .[")?;
        let lists = chars.len().min(len + LIST);
        while chars.get(len).is_some_and(|c| c.byte == b'[') {
            let mut list = chars.get(len..lists)?.iter();
            len += list.position(|c| c.byte == b']')? + 1;
        }
        let equals = chars.get(len).filter(|c| c.byte == b'=');
        if !self.value.is_empty() && equals.is_none() {
            return None;
        }
        len += usize::from(equals.is_some());
        len += starts(chars.get(len..)?, &self.value, b"")?;
        let Some(next) = chars.get(len) else {
            return Some(len);
        };
        // Encoded more often than what is around it, a character is part of the value.
        let depth = (before.depth() + usize::from(inside)).max(equals.map_or(0, |c| c.depth()));
        let ends = match next.byte {
            // A list of addresses, not of values.
            b',' => chars.get(len + 1).is_none_or(|c| c.ends()),
            byte => next.ends() || b"&;#/?')]}|\\`".contains(&byte),
        };
        (ends && next.depth() <= depth).then_some(len)
    }
}

/// The length of `text` at the start of `chars`, if it is there. A `+` can be a space, and servers
/// may change the case or put `_` for one of `replaced`.
fn starts(chars: &[Char], text: &[u8], replaced: &[u8]) -> Option<usize> {
    let same = |a: u8, b: u8| {
        a.eq_ignore_ascii_case(&b)
            || [a, b].iter().all(|c| b"+ ".contains(c))
            || a == b'_' && replaced.contains(&b)
    };
    let found = chars.get(..text.len())?;
    let same = found.iter().zip(text).all(|(c, b)| same(c.byte, *b));
    same.then_some(text.len())
}

fn chars(text: &[u8]) -> Vec<Char> {
    let char = |(start, byte): (usize, &u8)| Char {
        byte: *byte,
        start,
        end: start + 1,
    };
    text.iter().enumerate().map(char).collect()
}

/// With each `%3F` as one character, or none if there is none.
fn decoded(chars: &[Char]) -> Option<Vec<Char>> {
    let hex = |c: &Char| char::from(c.byte).to_digit(16);
    let mut out = Vec::with_capacity(chars.len());
    let mut rest = chars;
    while let Some((first, after)) = rest.split_first() {
        rest = after;
        let mut char = *first;
        if let [a, b, after @ ..] = after
            && first.byte == b'%'
            && first.end == a.start
            && a.end == b.start
            && let (Some(high), Some(low)) = (hex(a), hex(b))
            && let Ok(byte) = u8::try_from(high * 16 + low)
        {
            char = Char {
                byte,
                end: b.end,
                ..char
            };
            rest = after;
        }
        out.push(char);
    }
    (out.len() < chars.len()).then_some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const BASE: &str = "https://a.example/api?key=S%2Fx+y&on";

    fn told(base: &str, query: Option<&str>, header: &str) -> String {
        let own = OwnQuery::of(base, "/b", query);
        let value = HeaderValue::from_str(header).unwrap();
        let told = own.strip(&value).unwrap();
        told.to_str().unwrap().to_owned()
    }

    #[test]
    fn an_address_is_told_without_what_the_route_adds() {
        for (header, want) in [
            // Relative, absolute and on another host.
            ("/api/b/?key=S%2Fx+y&on", "/api/b/"),
            ("/api/b/?key=S/x%20y&on&page=2#top", "/api/b/?page=2#top"),
            ("/b?page=2&on&key=S%2fx+y#top", "/b?page=2#top"),
            (
                "https://b.example/?a=b&KEY=S%2Fx%2By",
                "https://b.example/?a=b",
            ),
            ("//b.example?on=&a", "//b.example?a"),
            ("?key=S/x+y&page=2", "?page=2"),
            ("?on", "?"),
            ("/b#key=S/x+y", "/b"),
            ("/b?a=1;on;c=2", "/b?a=1;c=2"),
            ("/b?key[0]=S/x+y&a", "/b?a"),
            // Put together from the whole URL.
            ("/api?key=S%2Fx+y&on/items", "/api/items"),
            ("/api?on?page=2", "/api?page=2"),
            // Inside another address, also twice.
            (
                "https://b.example/in?to=%2Fapi%3Fkey%3DS%252Fx%2By%26on%26a%3D1&c=2",
                "https://b.example/in?to=%2Fapi%3Fa%3D1&c=2",
            ),
            (
                "/in?to=%2Fapi%3Fa%3D1%26key%3DS%252Fx%2By&c=2",
                "/in?to=%2Fapi%3Fa%3D1&c=2",
            ),
            (
                "/in?to=%2Fin%3Fto%3D%252Fapi%253Fkey%253DS%25252Fx%252By%26c%3D2",
                "/in?to=%2Fin%3Fto%3D%252Fapi%26c%3D2",
            ),
            // Inside one where not all is encoded.
            ("/in?to=/b?key%3DS%252Fx%2By%26a%3D1", "/in?to=/b?a%3D1"),
            ("/in?to=%2Fb?key=S%2Fx+y%26a=1", "/in?to=%2Fb?a=1"),
            (
                "/in?to=%2Fb?a=1%26key=S%2Fx+y%23top",
                "/in?to=%2Fb?a=1%23top",
            ),
            ("/in?to=/b?on%26a%3D1&c=2", "/in?to=/b?a%3D1&c=2"),
            ("/in?to=/b?on&c=2", "/in?to=/b?c=2"),
            ("/in?args=key=S/x+y&page=2", "/in?args=page=2"),
            // An encoded space does not end the address.
            (
                "/in?q=a%20b&to=%2Fb?key=S%2Fx+y%26a=1",
                "/in?q=a%20b&to=%2Fb?a=1",
            ),
            (
                "/in?q=a%20b&args=key=S/x+y&page=2",
                "/in?q=a%20b&args=page=2",
            ),
            ("/b?q=a%20b;key=S/x+y;page=2", "/b?q=a%20b;page=2"),
            ("/in?args=key%3DS%252Fx%2By%26a%3D1&c", "/in?args=a%3D1&c"),
            ("/in?args=a%3D1%26key%3DS%252Fx%2By&c", "/in?args=a%3D1&c"),
            // Refresh and Link.
            ("5; url=/b?on&a=1", "5; url=/b?a=1"),
            ("0;url='/b?on'", "0;url='/b'"),
            ("report-uri /b?on; img-src *", "report-uri /b; img-src *"),
            (
                "</b?on&page=2>; rel=\"next\", </b?page=1&on>; rel=\"prev\"",
                "</b?page=2>; rel=\"next\", </b?page=1>; rel=\"prev\"",
            ),
            (
                "https://a.example/b?on, https://a.example/c",
                "https://a.example/b, https://a.example/c",
            ),
        ] {
            assert_eq!(told(BASE, None, header), want, "{header}");
        }
        assert_eq!(told("https://a.example?a=1;b=2", None, "/x?b=2&c"), "/x?c");
        assert_eq!(
            told("https://a.example?a=1;b=2", None, "/x?a=1%3Bb=2"),
            "/x"
        );
        // As PHP writes the names.
        let base = "https://a.example?a.b=S.1&c%20d[]=2&e[f=3";
        for header in [
            "/x?a_b=S.1&c_d[0]=2&e_f=3&g",
            "/x?g&a.b=S.1&c+d=2&e[f=3",
            "/x?g&A%5Fb=S.1",
        ] {
            assert_eq!(told(base, None, header), "/x?g", "{header}");
        }
        assert_eq!(told(base, None, "/x?a_b=S_1&ab=S.1"), "/x?a_b=S_1&ab=S.1");
        assert_eq!(
            told("https://a.example? k=1", None, "/x?k=1&+k=1&g"),
            "/x?g"
        );
        let odd = told("https://a.example?%20=1", None, "/x?a==1&c");
        assert_eq!(odd, "/x?a==1&c");
        // But not the other way round: these are a caller's own.
        for (own, header) in [
            ("page_size=", "/x?page[size]=10&c"),
            ("sort_by", "/x?c&sort[by]=name"),
            ("a_=", "/x?a[]=1"),
            ("a_b=1", "/x?a.b=1"),
            ("a%2Bb=1", "/x?a_b=1"),
        ] {
            let base = format!("https://a.example?{own}");
            assert_eq!(told(&base, None, header), header, "{own}");
        }
    }

    #[test]
    fn all_else_in_a_header_stays() {
        for header in [
            "/b?key=S&on=1&only&page=2",
            "/b?key=S/x+y1&a=on",
            "/b?key=S/x+y%26c",
            "/b?a=on&b=on",
            "/on?a#on",
            // Values that only begin with the route's.
            "/b?key=S/x+y%20z&a=1",
            "/b?key=S/x+y%2Fz",
            "/b?key=S/x+y%22",
            "/in?to=%2Fb%3Fkey%3DS%252Fx%2By%2520z",
            "100%",
            "%",
            "/b?a=%zz&b=%2",
            "",
        ] {
            assert_eq!(told(BASE, None, header), header);
            assert_eq!(told("https://a.example/api", None, header), header);
        }
        // No address: these are not parameters of one.
        let base = "https://a.example?charset=utf-8&max-age=60&rel=next";
        for header in [
            "text/html;charset=utf-8",
            "public, max-age=60",
            "</b?a=1>;rel=next",
        ] {
            assert_eq!(told(base, None, header), header);
        }
    }

    #[test]
    fn a_requests_own_values_stay() {
        let base = "https://a.example/api?on=1";
        for own in [
            "to=%2Fb%3Fon%3D1%26c",
            "to=/b?on=1",
            "c=2&to=%3Fon%3D1",
            "q=x%20y&to=/b?on=1",
        ] {
            let header = format!("/api/b/?on=1&{own}");
            assert_eq!(told(base, Some(own), &header), format!("/api/b/?{own}"));
            let header = format!("/api/b/?{own}&on=1");
            assert_eq!(told(base, Some(own), &header), format!("/api/b/?{own}"));
        }
    }

    #[test]
    fn a_long_header_takes_no_time() {
        let began = std::time::Instant::now();
        for part in [
            "?on",
            "%25",
            "&key=S/x+",
            "&on[",
            "&on[]",
            "[&on[]",
            "?on=1&",
        ] {
            told(BASE, None, &format!("/b?on{}x", part.repeat(60_000)));
            let encoded = format!("/b?on{}x", part.repeat(60_000).replace('[', "%5B"));
            told(BASE, Some(&encoded), &encoded);
        }
        assert!(began.elapsed() < std::time::Duration::from_secs(20));
    }
}
