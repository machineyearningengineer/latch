//! Sends a request with its route's credential, and renews a login that the server no longer takes.
//!
//! Nothing may have said when a login ends, and a server can end it early. So a 401 renews it, once
//! for all the requests it was sent with. No one knows for sure that a server did nothing before it
//! answered so. The request is sent once more only if that does no harm.

use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use latch_kernel::{HttpMethod, RequestFrame, RequestTarget};
use reqwest::{RequestBuilder, Response};

use crate::budget::BudgetReservation;
use crate::custody::CustodyError;
use crate::pipe::tool_calls::{Looks, looks, mcp_read};

/// What a route's server is shown.
#[derive(Debug)]
pub struct Credential {
    pub(crate) header: (HeaderName, HeaderValue),
    /// The stored login, sealed, that it came from. A key has none, as it can't be renewed.
    pub(crate) login: Option<Vec<u8>>,
}

impl From<(HeaderName, HeaderValue)> for Credential {
    fn from(header: (HeaderName, HeaderValue)) -> Self {
        Self {
            header,
            login: None,
        }
    }
}

/// What to do once a request was rejected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Rejected {
    /// Renew the login and send the request again: it only reads.
    Resend,
    /// Renew the login for the next request, and pass on the server's answer.
    Renew,
    /// The same for a tool call, as in `latch mcp`: its caller is told to try again.
    Tell,
    /// The login was renewed for this request already.
    Keep,
}

impl Rejected {
    /// For a call that was judged, by a list read with a login `renewed` for that or not.
    pub(crate) fn for_call(renewed: bool) -> Self {
        if renewed { Self::Keep } else { Self::Tell }
    }

    /// For a request that was not taken for a call.
    pub(crate) fn for_request(frame: &RequestFrame<'_>) -> Self {
        let RequestTarget::Http { method, .. } = &frame.target else {
            return Self::Renew;
        };
        let (query, body) = (frame.query, frame.canonical_payload);
        let headers = frame.headers.iter().map(|(name, value)| {
            let name = HeaderName::from_bytes(name.as_bytes()).ok()?;
            Some((name, HeaderValue::from_bytes(value).ok()?))
        });
        let Some(headers) = headers.collect::<Option<HeaderMap>>() else {
            return Self::Renew;
        };
        // Some servers take the method from a header such as `x-http-method-override`.
        let other_method = |name: &HeaderName| {
            let name = name.as_str();
            name.contains("method-override") || name == "x-http-method"
        };
        let reads = match method {
            HttpMethod::Get | HttpMethod::Head | HttpMethod::Options => true,
            HttpMethod::Post => mcp_read(body),
            _ => false,
        };
        // It may name a tool call outside its body, too.
        let harmless = || looks(query, &headers, body) == Looks::Harmless;
        if reads && !headers.keys().any(other_method) && harmless() {
            Self::Resend
        } else {
            Self::Renew
        }
    }
}

/// Sends `request` to `route` with `auth`. `renew` gives the credential in place of a rejected
/// login, and where it gives none, the server's own answer stands.
pub(crate) async fn send<Renewing>(
    route: &str,
    mut reservation: Option<&mut BudgetReservation>,
    request: RequestBuilder,
    auth: Option<Credential>,
    rejected: Rejected,
    renew: impl FnOnce(Vec<u8>) -> Renewing,
) -> Result<Response, reqwest::Error>
where
    Renewing: Future<Output = Result<Option<Credential>, String>>,
{
    let (header, login) = auth.map_or((None, None), |auth| (Some(auth.header), auth.login));
    let login = login.filter(|_| rejected != Rejected::Keep);
    // The body is held in full, so it can be sent twice.
    let again = (login.is_some() && rejected == Rejected::Resend)
        .then(|| request.try_clone())
        .flatten();
    let first = with(request, header);
    let answer = BudgetReservation::send(reservation.as_deref_mut(), first).await?;
    let (StatusCode::UNAUTHORIZED, Some(login)) = (answer.status(), login) else {
        return Ok(answer);
    };
    let Ok(Some(renewed)) = renew(login).await else {
        return Ok(answer);
    };
    if let Some(again) = again {
        drop(answer);
        return BudgetReservation::send(reservation, with(again, Some(renewed.header))).await;
    }
    Ok(if rejected == Rejected::Tell {
        told_to_retry(route)
    } else {
        answer
    })
}

/// Stands in for the server's answer, with its status.
fn told_to_retry(route: &str) -> Response {
    let route_key = route.to_owned();
    let why = CustodyError::Renewed { route_key }.to_string();
    let body = serde_json::json!({ "error": why }).to_string();
    let mut answer = http::Response::new(body);
    *answer.status_mut() = StatusCode::UNAUTHORIZED;
    let json = HeaderValue::from_static("application/json");
    answer.headers_mut().insert(CONTENT_TYPE, json);
    answer.into()
}

fn with(request: RequestBuilder, header: Option<(HeaderName, HeaderValue)>) -> RequestBuilder {
    match header {
        Some((name, mut value)) => {
            value.set_sensitive(true);
            request.header(name, value)
        }
        None => request,
    }
}
