//! Laws for the shared upstream request shape: what is authorized is what is
//! signed is what is sent.
#![allow(clippy::unwrap_used)]

use latch_kernel::{AllowedHeaders, HttpMethod, RawPath, RawQuery, UpstreamHost, UpstreamRequest};
use proptest::prelude::*;

/// Path segments mixing ordinary text, escapes in both cases, an encoded `/`,
/// dots inside names and empty segments.
fn arb_segment() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(vec![
            "a",
            "B",
            "0",
            "-",
            "_",
            "~",
            ".",
            "%41",
            "%7e",
            "%2F",
            "%e2%82%ac",
            "%2B",
            "=",
            "@",
            ":",
            "!",
            "$",
            "'",
            "(",
            "*",
            ",",
            ";",
            "&",
        ]),
        0..5,
    )
    .prop_map(|parts| parts.concat())
}

fn arb_path() -> impl Strategy<Value = String> {
    prop::collection::vec(arb_segment(), 1..6).prop_map(|segs| format!("/{}", segs.join("/")))
}

/// Authority-shaped strings: names, numeric labels, hex, IPv6 pieces, ports.
fn arb_host() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(vec![
            "a", "B", "0", "1", "127", "255", "256", "0x7f", "00", ".", "-", "_", ":", "443",
            "8080", "[", "]", "::", "ffff", "db8", "@", "xn--",
        ]),
        1..9,
    )
    .prop_map(|parts| parts.concat())
}

fn arb_query() -> impl Strategy<Value = String> {
    let token = prop::collection::vec(
        prop::sample::select(vec![
            "a", "Z", "9", "%2F", "%20", "+", "/", "?", ":", "@", "-", ".",
        ]),
        1..4,
    )
    .prop_map(|p| p.concat());
    prop::collection::vec((token.clone(), prop::option::of(token)), 0..6).prop_map(|pairs| {
        pairs
            .into_iter()
            .map(|(n, v)| v.map_or_else(|| n.clone(), |v| format!("{n}={v}")))
            .collect::<Vec<_>>()
            .join("&")
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Every accepted path and query survives URL parsing byte-for-byte, so
    /// reqwest sends exactly what authorization saw and SigV4 signed.
    #[test]
    fn accepted_requests_survive_url_parsing_unchanged(p in arb_path(), q in arb_query()) {
        if let Ok(path) = RawPath::parse(&p) {
            prop_assert_eq!(path.as_str(), p.as_str());
            for base in ["https://s3.us-east-1.amazonaws.com", "https://api.example.com/v1"] {
                let base_path = url::Url::parse(base).unwrap().path().trim_end_matches('/').to_owned();
                let mut full = format!("{base}{p}");
                let query = RawQuery::parse(&q).unwrap();
                full.push('?');
                full.push_str(query.as_str());
                let parsed = url::Url::parse(&full).unwrap();
                prop_assert_eq!(parsed.path(), format!("{base_path}{p}"));
                prop_assert_eq!(parsed.query(), Some(q.as_str()));
            }
        }
    }

    /// Anything a URL parser would rewrite is rejected rather than accepted.
    #[test]
    fn rejected_or_unchanged(raw in "/[ -~]{0,24}") {
        if let Ok(path) = RawPath::parse(&raw) {
            let parsed = url::Url::parse(&format!("https://h{}", path.as_str())).unwrap();
            prop_assert_eq!(parsed.path(), raw.as_str());
        }
    }

    #[test]
    fn query_rejected_or_unchanged(raw in "[ -~]{0,24}") {
        if let Ok(query) = RawQuery::parse(&raw) {
            let parsed = url::Url::parse(&format!("https://h/?{}", query.as_str())).unwrap();
            prop_assert_eq!(parsed.query(), Some(raw.as_str()));
        }
    }

    /// Collapsing a `//` never yields a path that matches the uncollapsed one,
    /// in either direction. (`b` must name a non-empty last segment: when it
    /// does not, `/a/` is a directory prefix and rightly covers `/a//`.)
    #[test]
    fn collapsed_and_uncollapsed_paths_never_match(a in arb_segment(), b in arb_segment()) {
        prop_assume!(!b.is_empty() && !b.to_ascii_lowercase().ends_with("%2f"));
        let (Ok(split), Ok(joined)) = (
            RawPath::parse(&format!("/{a}//{b}")),
            RawPath::parse(&format!("/{a}/{b}")),
        ) else {
            return Ok(());
        };
        prop_assert!(!split.matches_prefix(&joined));
        prop_assert!(!joined.matches_prefix(&split));
    }

    /// Query parameters come back in order, duplicates kept, and re-joining
    /// them reproduces the raw query.
    #[test]
    fn query_order_round_trips(q in arb_query()) {
        let query = RawQuery::parse(&q).unwrap();
        let rejoined = query
            .params()
            .map(|p| p.value.map_or_else(|| p.name.to_owned(), |v| format!("{}={v}", p.name)))
            .collect::<Vec<_>>()
            .join("&");
        prop_assert_eq!(rejoined, q);
    }

    /// A path always matches itself and every ancestor made of its own segments.
    #[test]
    fn path_matches_its_own_prefixes(p in arb_path()) {
        let Ok(path) = RawPath::parse(&p) else { return Ok(()); };
        prop_assert!(path.matches_prefix(&path));
        prop_assert!(path.matches_prefix(&RawPath::parse("/").unwrap()));
        let mut cut = p.as_str();
        while let Some((head, _)) = cut.rsplit_once('/') {
            if head.is_empty() { break; }
            if let Ok(prefix) = RawPath::parse(head) {
                prop_assert!(path.matches_prefix(&prefix), "{} !~ {}", p, head);
            }
            cut = head;
        }
    }

    /// Every accepted authority survives URL parsing unchanged.
    #[test]
    fn accepted_hosts_survive_url_parsing_unchanged(h in arb_host()) {
        if let Ok(host) = UpstreamHost::parse(&h) {
            let url = url::Url::parse(&format!("https://{}/", host.as_str()));
            prop_assert!(url.is_ok(), "{} rejected by URL parsing", h);
            let url = url.unwrap();
            let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
            prop_assert_eq!(format!("{}{port}", url.host_str().unwrap()), host.as_str());
        }
    }

    /// The assembled request is exactly what a URL parser sends: joined path,
    /// and an empty query kept distinct from no query.
    #[test]
    fn assembled_requests_survive_url_parsing_unchanged(
        h in prop::sample::select(vec!["s3.us-east-1.amazonaws.com", "127.0.0.1:9000", "[::1]:8443"]),
        base in prop::sample::select(vec!["", "/v1", "/a//b"]),
        p in arb_path(),
        q in prop::option::of(arb_query()),
    ) {
        let (Ok(path), Ok(host)) = (RawPath::parse(&p), UpstreamHost::parse(h)) else {
            return Ok(());
        };
        let query = q.as_deref().map(|q| RawQuery::parse(q).unwrap());
        let Ok(req) = UpstreamRequest::new(
            HttpMethod::Get, host, base, path, query, AllowedHeaders::default(),
        ) else {
            return Ok(());
        };
        let url = url::Url::parse(&format!("https://{h}{}", req.path_and_query())).unwrap();
        prop_assert_eq!(url.path(), req.upstream_path());
        prop_assert_eq!(url.query(), q.as_deref());
        prop_assert!(RawPath::parse(url.path()).is_ok());
    }
}
