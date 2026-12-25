//! Reads a request body up to a size.

use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::Body;

const KIB: usize = 1024;

/// The small JSON a Hub reads from callers it does not know yet: a code, a key or a token.
pub(crate) const SMALL: usize = 64 * KIB;

/// What a lease may send through a proxy in one request, on a laptop and on a Hub.
pub(crate) const PROXIED: usize = 16 * KIB * KIB;

/// Reads `body`, called `what` in the answer to a caller whose body is over `max` bytes or
/// broke off. It stops at the limit, and does not wait for the rest.
pub(crate) async fn read<B>(body: B, what: &str, max: usize) -> Result<Bytes, (StatusCode, String)>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    match Limited::new(body, max).collect().await {
        Ok(whole) => Ok(whole.to_bytes()),
        Err(e) if e.is::<LengthLimitError>() => {
            let size = match max / KIB {
                kib if kib >= KIB => format!("{} MiB", kib / KIB),
                kib => format!("{kib} KiB"),
            };
            let message = format!("{what} exceeds {size}");
            Err((StatusCode::PAYLOAD_TOO_LARGE, message))
        }
        Err(_) => Err((StatusCode::BAD_REQUEST, format!("failed reading {what}"))),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use http_body_util::Full;

    use super::*;

    #[tokio::test]
    async fn a_body_may_be_as_large_as_the_limit_and_no_larger() {
        for max in [SMALL, PROXIED] {
            let whole = read(Full::new(vec![b'x'; max].into()), "body", max).await;
            assert_eq!(whole.unwrap().len(), max);
        }
        let over = |max: usize| read(Full::new(vec![b'x'; max + 1].into()), "body", max);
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
}
