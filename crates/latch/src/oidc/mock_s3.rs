//! A loopback S3 for tests. It checks each request's SigV4 signature from
//! the bytes it received, with its own canonicalization (written apart from
//! `sigv4.rs`, on aws-lc-rs rather than `hmac`/`sha2`), then serves objects.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use aws_lc_rs::{digest, hmac};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

/// Secret and session token for an access key ID, as the mock STS issued them.
pub(crate) type Keys = dyn Fn(&str) -> Option<(String, String)> + Send + Sync;

/// One request as received, and whether its signature held.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub verdict: Result<(), String>,
}

pub(crate) struct MockS3 {
    pub url: Url,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl MockS3 {
    /// Serves `objects` (raw path to body) to requests signed for `region`.
    pub async fn start(
        region: &'static str,
        objects: BTreeMap<String, Vec<u8>>,
        keys: Arc<Keys>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let objects = Arc::new(objects);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (log, objects, keys) =
                    (Arc::clone(&log), Arc::clone(&objects), Arc::clone(&keys));
                tokio::spawn(async move {
                    let Some((method, target, headers, body)) = read(&mut stream).await else {
                        return;
                    };
                    let verdict = verify(region, &method, &target, &headers, &body, &*keys);
                    let path = target.split('?').next().unwrap_or_default().to_owned();
                    let (status, reply) = match (&verdict, objects.get(&path)) {
                        (Err(_), _) => (
                            403,
                            b"<Error><Code>SignatureDoesNotMatch</Code></Error>".to_vec(),
                        ),
                        (Ok(()), Some(obj)) if method == "GET" => (200, obj.clone()),
                        // Real S3 errors can echo the request; this one
                        // echoes its credentials so tests see them withheld.
                        (Ok(()), _) => (
                            404,
                            format!(
                                "<Error><Code>NoSuchKey</Code><Request>{headers:?}</Request></Error>"
                            )
                            .into_bytes(),
                        ),
                    };
                    log.lock().unwrap().push(Seen {
                        method,
                        target,
                        headers,
                        verdict,
                    });
                    let head = format!(
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        reply.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&reply).await;
                });
            }
        });
        Self { url, seen }
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

type Request = (String, String, Vec<(String, String)>, Vec<u8>);

async fn read(stream: &mut tokio::net::TcpStream) -> Option<Request> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
    };
    let head = String::from_utf8(buf[..head_end].to_vec()).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target) = (first.next()?.to_owned(), first.next()?.to_owned());
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.to_ascii_lowercase(), v.to_owned()))
        .collect();
    let length = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .map_or(0, |(_, v)| v.trim().parse().unwrap());
    while buf.len() < head_end + 4 + length {
        let n = stream.read(&mut chunk).await.ok()?;
        buf.extend_from_slice(&chunk[..n]);
    }
    Some((
        method,
        target,
        headers,
        buf[head_end + 4..head_end + 4 + length].to_vec(),
    ))
}

fn verify(
    region: &str,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
    keys: &Keys,
) -> Result<(), String> {
    let all = |name: &str| -> Vec<String> {
        headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect()
    };
    let one = |name: &str| -> Result<String, String> {
        match all(name).as_slice() {
            [v] => Ok(v.clone()),
            _ => Err(format!("want exactly one {name}")),
        }
    };
    let auth = one("authorization")?;
    let rest = auth
        .strip_prefix("AWS4-HMAC-SHA256 Credential=")
        .ok_or("not SigV4")?;
    let mut parts = rest.split(',');
    let credential = parts.next().ok_or("no credential")?;
    let signed_list = parts
        .next()
        .and_then(|p| p.strip_prefix("SignedHeaders="))
        .ok_or("no SignedHeaders")?;
    let signature = parts
        .next()
        .and_then(|p| p.strip_prefix("Signature="))
        .ok_or("no Signature")?;
    let (akid, scope) = credential.split_once('/').ok_or("bad credential")?;
    let (secret, token) = keys(akid).ok_or("unknown access key")?;
    let amz_date = one("x-amz-date")?;
    let want_scope = format!("{}/{region}/s3/aws4_request", &amz_date[..8]);
    if scope != want_scope {
        return Err(format!("scope {scope}, want {want_scope}"));
    }
    if one("x-amz-security-token")? != token {
        return Err("wrong session token".to_owned());
    }
    let payload = one("x-amz-content-sha256")?;
    if payload != to_hex(digest::digest(&digest::SHA256, body).as_ref()) {
        return Err("payload hash does not match the body".to_owned());
    }
    let names: Vec<&str> = signed_list.split(';').collect();
    for required in ["host", "x-amz-date", "x-amz-security-token"] {
        if !names.contains(&required) {
            return Err(format!("{required} is not signed"));
        }
    }
    if let Some((n, _)) = headers
        .iter()
        .find(|(n, _)| n.starts_with("x-amz-") && !names.contains(&n.as_str()))
    {
        return Err(format!("{n} is sent unsigned"));
    }
    let mut canonical_headers = String::new();
    for name in &names {
        canonical_headers.push_str(&format!("{name}:{}\n", all(name).join(",")));
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let uri: Vec<String> = path.split('/').map(|seg| enc(&dec(seg), b"")).collect();
    let mut q: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (n, v) = p.split_once('=').unwrap_or((p, ""));
            (enc(&dec(n), b"/"), enc(&dec(v), b"/"))
        })
        .collect();
    q.sort();
    let q: Vec<String> = q.into_iter().map(|(n, v)| format!("{n}={v}")).collect();
    let canonical = format!(
        "{method}\n{}\n{}\n{canonical_headers}\n{signed_list}\n{payload}",
        uri.join("/"),
        q.join("&")
    );
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        to_hex(digest::digest(&digest::SHA256, canonical.as_bytes()).as_ref())
    );
    let mut key = format!("AWS4{secret}").into_bytes();
    for part in [&amz_date[..8], region, "s3", "aws4_request"] {
        key = mac(&key, part);
    }
    if to_hex(&mac(&key, &to_sign)) == signature {
        Ok(())
    } else {
        Err(format!("signature mismatch over:\n{canonical}"))
    }
}

fn mac(key: &[u8], data: &str) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data.as_bytes())
        .as_ref()
        .to_vec()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn dec(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut it = s.bytes();
    while let Some(c) = it.next() {
        if c == b'%' {
            let h: String = it.by_ref().take(2).map(char::from).collect();
            out.push(u8::from_str_radix(&h, 16).unwrap());
        } else {
            out.push(c);
        }
    }
    out
}

/// Encodes all but unreserved bytes; `also` lists extra bytes to encode.
fn enc(b: &[u8], also: &[u8]) -> String {
    b.iter()
        .map(|&c| {
            if (c.is_ascii_alphanumeric() || b"-._~/".contains(&c)) && !also.contains(&c) {
                char::from(c).to_string()
            } else {
                format!("%{c:02X}")
            }
        })
        .collect()
}
