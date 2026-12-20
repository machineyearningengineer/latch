#![allow(clippy::unwrap_used)]

use super::*;

fn path(raw: &str) -> RawPath {
    RawPath::parse(raw).unwrap()
}

#[test]
fn raw_path_keeps_every_byte() {
    for raw in [
        "/",
        "/bucket//key",
        "/bucket/key/",
        "/bucket/a%2fb",
        "/bucket/%e2%82%AC",
        "/b/it's+(1),a=b;c:d@e!$*~",
        "/b/...",
        "/b/.hidden",
        "/b/a..b",
    ] {
        assert_eq!(path(raw).as_str(), raw);
    }
}

#[test]
fn raw_path_rejects_what_a_url_parser_would_rewrite() {
    for raw in [
        "/a/./b",
        "/a/../b",
        "/a/.",
        "/a/..",
        "/%2e",
        "/%2E%2e",
        "/.%2e/x",
        "/a%2f..%2fb",
        "/a%2F.",
        "/a\\b",
        "/a b",
        "/a\"b",
        "/a<b",
        "/a>b",
        "/a`b",
        "/a{b",
        "/a}b",
        "/a|b",
        "/a^b",
        "/a[b",
        "/a]b",
        "/a?b",
        "/a#b",
        "/é",
        "/a\tb",
    ] {
        assert!(RawPath::parse(raw).is_err(), "{raw} should be rejected");
    }
}

#[test]
fn raw_path_rejects_bad_escapes_and_shape() {
    assert_eq!(RawPath::parse(""), Err(RequestError::EmptyPath));
    assert_eq!(RawPath::parse("a"), Err(RequestError::MissingLeadingSlash));
    for raw in [
        "/%", "/%2", "/%zz", "/%00", "/%0a", "/%7f", "/%25", "/%5c", "/%5C",
    ] {
        assert_eq!(RawPath::parse(raw), Err(RequestError::PathEscape), "{raw}");
    }
    let long = format!("/{}", "a".repeat(MAX_PATH_BYTES));
    assert!(matches!(
        RawPath::parse(&long),
        Err(RequestError::PathTooLong { .. })
    ));
    let deep = "/a".repeat(MAX_PATH_SEGMENTS + 1);
    assert!(matches!(
        RawPath::parse(&deep),
        Err(RequestError::TooManySegments { .. })
    ));
    let encoded_deep = format!("/{}", "a%2F".repeat(MAX_PATH_SEGMENTS));
    assert!(matches!(
        RawPath::parse(&encoded_deep),
        Err(RequestError::TooManySegments { .. })
    ));
}

#[test]
fn segments_decode_and_split_on_encoded_slash_without_collapsing() {
    let seg = |raw: &str| path(raw).segments();
    assert_eq!(seg("/"), vec![b"".to_vec()]);
    assert_eq!(
        seg("/a//b/"),
        vec![b"a".to_vec(), b"".to_vec(), b"b".to_vec(), b"".to_vec()]
    );
    assert_eq!(seg("/%61%2Fb"), vec![b"a".to_vec(), b"b".to_vec()]);
}

#[test]
fn prefix_matching_is_segment_wise_and_never_collapses() {
    let m = |p: &str, prefix: &str| path(p).matches_prefix(&path(prefix));
    assert!(m("/b/a", "/b/a"));
    assert!(m("/b/a/x", "/b/a"));
    assert!(m("/b/key", "/b/"));
    assert!(m("/anything//x", "/"));
    assert!(!m("/b//a", "/b/a"));
    assert!(!m("/b/a", "/b//a"));
    assert!(m("/b//a", "/b//a"));
    assert!(!m("/v1/users_admin", "/v1/users"));
    assert!(!m("/b", "/b/a"));
    // Escapes match their decoded form, and an encoded slash cannot dodge a rule.
    assert!(m("/b/%61", "/b/a"));
    assert!(m("/b/a%2Fsecret", "/b/a"));
    assert!(m("/b/a%2fsecret", "/b/a/secret"));
}

#[test]
fn to_canonical_only_when_unchanged() {
    assert_eq!(
        path("/v1/chat/completions")
            .to_canonical()
            .unwrap()
            .as_str(),
        "/v1/chat/completions"
    );
    assert_eq!(path("/").to_canonical().unwrap().as_str(), "/");
    assert!(path("/b//k").to_canonical().is_none());
    assert!(path("/b/k/").to_canonical().is_none());
    assert!(path("/b/%e2%82%ac").to_canonical().is_none());
    assert!(path("/b/a%2Fb").to_canonical().is_none());
    assert!(path("/b/%41").to_canonical().is_some());
}

#[test]
fn query_keeps_order_duplicates_and_missing_values() {
    let q = RawQuery::parse("b=2&a=1&b=1&flag&x=").unwrap();
    let params: Vec<_> = q.params().map(|p| (p.name, p.value)).collect();
    assert_eq!(
        params,
        vec![
            ("b", Some("2")),
            ("a", Some("1")),
            ("b", Some("1")),
            ("flag", None),
            ("x", Some("")),
        ]
    );
    assert_eq!(q.as_str(), "b=2&a=1&b=1&flag&x=");
    let empty = RawQuery::parse("").unwrap();
    assert_eq!(empty.params().count(), 0);
    assert!(RawQuery::parse("prefix=a%2Fb&list-type=2&k=a/b?c").is_ok());
}

#[test]
fn query_rejects_rewritable_or_ambiguous_input() {
    for raw in [
        "a'b", "a b", "a\"b", "a<b", "a>b", "a#b", "a`b", "a{b", "a|b", "%", "%g0", "a=%2",
    ] {
        assert_eq!(
            RawQuery::parse(raw),
            Err(RequestError::QueryCharacter),
            "{raw}"
        );
    }
    for raw in ["a&&b", "&a", "a&", "=v", "a&=v"] {
        assert_eq!(
            RawQuery::parse(raw),
            Err(RequestError::EmptyQueryParam),
            "{raw}"
        );
    }
    let many = vec!["a=1"; MAX_QUERY_PARAMS + 1].join("&");
    assert!(matches!(
        RawQuery::parse(&many),
        Err(RequestError::TooManyQueryParams { .. })
    ));
}

#[test]
fn host_parses_names_ports_and_literals() {
    let h = UpstreamHost::parse("S3.US-East-1.amazonaws.com").unwrap();
    assert_eq!(h.as_str(), "s3.us-east-1.amazonaws.com");
    assert_eq!(h.port(), None);
    let h = UpstreamHost::parse("127.0.0.1:9000").unwrap();
    assert_eq!((h.name(), h.port()), ("127.0.0.1", Some(9000)));
    let h = UpstreamHost::parse("[::1]:8443").unwrap();
    assert_eq!((h.name(), h.port()), ("[::1]", Some(8443)));
    assert_eq!(UpstreamHost::parse("[::1]").unwrap().name(), "[::1]");
    for bad in [
        "",
        "user@host",
        "host:",
        "host:0",
        "host:65536",
        "host:080",
        "-a.com",
        "a-.com",
        "a..com",
        "::1",
        "[zz::1]",
        "host/path",
        "ho st",
    ] {
        assert_eq!(UpstreamHost::parse(bad), Err(RequestError::Host), "{bad}");
    }
}

#[test]
fn headers_strip_credentials_and_keep_order() {
    let caller: Vec<(&str, &[u8])> = vec![
        ("Content-Type", b"application/json"),
        ("Authorization", b"Bearer caller"),
        ("X-Amz-Security-Token", b"t"),
        ("x-amz-date", b"d"),
        ("X-Amz-Content-Sha256", b"UNSIGNED-PAYLOAD"),
        ("X-Latch-Obo-User", b"u"),
        ("DPoP", b"p"),
        ("x-api-key", b"k"),
        ("Cookie", b"c"),
        ("Host", b"evil"),
        ("x-amz-meta-a", b"1"),
        ("X-Amz-Meta-A", b"2"),
        ("accept", b"*/*"),
    ];
    let h = AllowedHeaders::from_caller(caller).unwrap();
    let kept: Vec<_> = h.iter().collect();
    assert_eq!(
        kept,
        vec![
            ("content-type", &b"application/json"[..]),
            ("x-amz-meta-a", &b"1"[..]),
            ("x-amz-meta-a", &b"2"[..]),
            ("accept", &b"*/*"[..]),
        ]
    );
}

#[test]
fn headers_reject_invalid_names_values_and_floods() {
    let bad_name: Vec<(&str, &[u8])> = vec![("bad name", b"v")];
    assert_eq!(
        AllowedHeaders::from_caller(bad_name),
        Err(RequestError::HeaderName)
    );
    let pseudo: Vec<(&str, &[u8])> = vec![(":authority", b"v")];
    assert_eq!(
        AllowedHeaders::from_caller(pseudo),
        Err(RequestError::HeaderName)
    );
    for value in [&b"a\r\nb"[..], b"a\0", b"a\x7f"] {
        let v: Vec<(&str, &[u8])> = vec![("x", value)];
        assert_eq!(
            AllowedHeaders::from_caller(v),
            Err(RequestError::HeaderValue)
        );
    }
    let tab: Vec<(&str, &[u8])> = vec![("x", b"a\tb")];
    assert!(AllowedHeaders::from_caller(tab).is_ok());
    let flood: Vec<(&str, &[u8])> = (0..=MAX_HEADERS).map(|_| ("x", &b"v"[..])).collect();
    assert_eq!(
        AllowedHeaders::from_caller(flood),
        Err(RequestError::TooManyHeaders)
    );
}

#[test]
fn request_joins_base_path_without_rewriting() {
    let req = UpstreamRequest::new(
        HttpMethod::Get,
        UpstreamHost::parse("api.example.com").unwrap(),
        "/v1",
        path("/b//k/"),
        Some(RawQuery::parse("b=2&a=1").unwrap()),
        AllowedHeaders::default(),
    )
    .unwrap();
    assert_eq!(req.upstream_path(), "/v1/b//k/");
    assert_eq!(req.path_and_query(), "/v1/b//k/?b=2&a=1");
    assert_eq!(req.path().as_str(), "/b//k/");

    let bare = UpstreamRequest::new(
        HttpMethod::Put,
        UpstreamHost::parse("s3.amazonaws.com").unwrap(),
        "",
        path("/bucket/key"),
        None,
        AllowedHeaders::default(),
    )
    .unwrap();
    assert_eq!(bare.path_and_query(), "/bucket/key");

    for base in ["/v1/", "v1", "/a/../b", "/a b"] {
        assert_eq!(
            UpstreamRequest::new(
                HttpMethod::Get,
                UpstreamHost::parse("h").unwrap(),
                base,
                path("/x"),
                None,
                AllowedHeaders::default(),
            ),
            Err(RequestError::BasePath),
            "{base}"
        );
    }
}
