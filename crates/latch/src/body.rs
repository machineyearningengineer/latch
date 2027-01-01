//! Reads a request body up to a size and for a time, and a line up to a size.

use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::Body;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _};

const KIB: usize = 1024;

/// How large a body may be, and how long all of it may take to arrive.
#[derive(Clone, Copy)]
pub(crate) struct Limit {
    bytes: usize,
    within: Duration,
}

/// The small JSON of a pairing, token exchange, inbox or passkey request.
pub(crate) const SMALL: Limit = Limit {
    bytes: 64 * KIB,
    within: Duration::from_secs(10),
};

/// A webhook, which a Hub reads before it can check who signed it.
pub(crate) const WEBHOOK: Limit = Limit {
    bytes: KIB * KIB,
    within: Duration::from_secs(30),
};

/// What a lease may send through a proxy in one request, on a laptop and on a Hub.
pub(crate) const PROXIED: Limit = Limit {
    bytes: 16 * KIB * KIB,
    within: Duration::from_secs(300),
};

/// Reads `body`, called `what` in the answer to a caller whose body is over `max` or broke
/// off. It stops at the limit, and does not wait for the rest.
pub(crate) async fn read<B>(body: B, what: &str, max: Limit) -> Result<Bytes, (StatusCode, String)>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let whole = Limited::new(body, max.bytes).collect();
    let Ok(whole) = tokio::time::timeout(max.within, whole).await else {
        let message = format!("{what} took too long");
        return Err((StatusCode::REQUEST_TIMEOUT, message));
    };
    match whole {
        Ok(whole) => Ok(whole.to_bytes()),
        Err(e) if e.is::<LengthLimitError>() => {
            let size = match max.bytes / KIB {
                kib if kib >= KIB => format!("{} MiB", kib / KIB),
                kib => format!("{kib} KiB"),
            };
            let message = format!("{what} exceeds {size}");
            Err((StatusCode::PAYLOAD_TOO_LARGE, message))
        }
        Err(_) => Err((StatusCode::BAD_REQUEST, format!("failed reading {what}"))),
    }
}

/// What [`read_line`] found.
#[derive(Debug)]
pub(crate) enum Line {
    /// A whole line, its newline included.
    Whole(Vec<u8>),
    /// The other end closed it.
    Closed,
    /// Longer than `max` bytes.
    TooLong,
}

/// Reads the next line into `partial`, which keeps what was read of it if this is dropped
/// before the newline, so the next read goes on from there.
pub(crate) async fn read_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
    partial: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<Line> {
    loop {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            return Ok(Line::Closed);
        }
        let (take, whole) = match buf.iter().position(|b| *b == b'\n') {
            Some(at) => (at + 1, true),
            None => (buf.len(), false),
        };
        // No await between keeping these bytes and consuming them.
        partial.extend_from_slice(&buf[..take]);
        r.consume(take);
        if partial.len() > max {
            partial.clear();
            return Ok(Line::TooLong);
        }
        if whole {
            return Ok(Line::Whole(std::mem::take(partial)));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::Instant;

    use http_body_util::Full;

    use super::*;

    #[tokio::test]
    async fn a_body_may_be_as_large_as_the_limit_and_no_larger() {
        for max in [SMALL, PROXIED] {
            let whole = read(Full::new(vec![b'x'; max.bytes].into()), "body", max).await;
            assert_eq!(whole.unwrap().len(), max.bytes);
        }
        let over = |max: Limit| read(Full::new(vec![b'x'; max.bytes + 1].into()), "body", max);
        let (status, message) = over(SMALL).await.unwrap_err();
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(message, "body exceeds 64 KiB");
        let (_, message) = over(PROXIED).await.unwrap_err();
        assert_eq!(message, "body exceeds 16 MiB");
    }

    #[tokio::test]
    async fn a_body_that_breaks_off_is_not_too_large() {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let body = crate::pipe::http_proxy::ProxyBody::stream(rx);
        tx.send(Err(std::io::Error::other("gone"))).await.unwrap();
        let (status, message) = read(body, "webhook body", SMALL).await.unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(message, "failed reading webhook body");
    }

    /// One limit for the whole body, however often a little more of it comes.
    #[tokio::test]
    async fn a_body_that_keeps_coming_slowly_is_given_up() {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let body = crate::pipe::http_proxy::ProxyBody::stream(rx);
        tokio::spawn(async move {
            let byte = || Ok(hyper::body::Frame::data(Bytes::from_static(b"x")));
            while tx.send(byte()).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let start = Instant::now();
        let max = Limit {
            within: Duration::from_millis(300),
            ..SMALL
        };
        let (status, message) = read(body, "request body", max).await.unwrap_err();
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
        assert_eq!(message, "request body took too long");
        assert!(start.elapsed() >= max.within);
    }
}
