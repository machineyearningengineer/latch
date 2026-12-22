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
        "/b/it's%2B(1),a=b;c:d@e!$*~",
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
        "/b/team+red/k",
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
    // A trailing separator on the prefix covers only what lies below it.
    assert!(m("/b/team/", "/b/team/"));
    assert!(m("/b/team/k", "/b/team/"));
    assert!(m("/b/team//", "/b/team/"));
    assert!(!m("/b/team", "/b/team/"));
    assert!(!m("/b/team/", "/b/team//"));
    assert!(!m("/b/team", "/b/team%2F"));
    assert!(m("/b/team/k", "/b/team%2f"));
    assert!(m("/b/team", "/b/team"));
    assert!(m("/b/team/", "/b/team"));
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
    assert!(path("/b/%41").to_canonical().is_none());
}

#[test]
fn to_canonical_never_hides_an_escaped_rule_match() {
    // Raw matching sees through the escape; the canonical bridge must not
    // hand policy a path that would miss the same rule.
    let rule = path("/bucket/admin");
    let escaped = path("/bucket/%61dmin/item");
    assert!(escaped.matches_prefix(&rule));
    assert!(escaped.to_canonical().is_none());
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
    assert!(
        !RawQuery::parse("prefix=x&x-id=GetObject")
            .unwrap()
            .has_reserved_param()
    );
    for raw in [
        "X-Amz-Signature=fake",
        "a=1&X-Amz-Security-Token=caller",
        "x-amz-credential=k",
        "%58-Amz-Signature=fake",
        "X%2dAMZ%2dDate=1",
        "AWSAccessKeyId=k&Signature=s",
        "X-Amz-S3session-Token",
    ] {
        assert!(RawQuery::parse(raw).unwrap().has_reserved_param(), "{raw}");
    }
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
    assert!(UpstreamHost::parse("[2001:db8::1]").is_ok());
    assert!(UpstreamHost::parse("my_host.internal").is_ok());
    for bad in [
        "127.1",
        "0x7f.0.0.1",
        "127.000.0.1",
        "foo.0x1",
        "foo.123",
        "[0:0:0:0:0:0:0:1]",
        "[:::]",
        "[::ffff:1.2.3.4]",
        "[2001:DB8::1]x",
        "host:443",
        "host:80",
        "xn--a.example",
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
        ("X-Amz-S3session-Token", b"s"),
        ("X-Amz-Region-Set", b"*"),
        ("Connection", b"keep-alive, X-Local"),
        ("x-local", b"example"),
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
    let nominations = "x,".repeat(MAX_HEADERS + 1);
    let v: Vec<(&str, &[u8])> = vec![("connection", nominations.as_bytes())];
    assert_eq!(
        AllowedHeaders::from_caller(v),
        Err(RequestError::TooManyHeaders)
    );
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

    let deep = UpstreamRequest::new(
        HttpMethod::Get,
        UpstreamHost::parse("h").unwrap(),
        "/v1",
        path(&"/a".repeat(MAX_PATH_SEGMENTS)),
        None,
        AllowedHeaders::default(),
    );
    assert!(matches!(deep, Err(RequestError::TooManySegments { .. })));
    let presigned = UpstreamRequest::new(
        HttpMethod::Get,
        UpstreamHost::parse("s3.amazonaws.com").unwrap(),
        "",
        path("/b/k"),
        Some(RawQuery::parse("X-Amz-Security-Token=caller&X-Amz-Signature=fake").unwrap()),
        AllowedHeaders::default(),
    );
    assert_eq!(presigned, Err(RequestError::ReservedQueryParam));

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

/// Every limit, written as a number: the limit itself passes, one more fails.
#[test]
fn limits_are_exact() {
    let path_of = |len: usize| format!("/{}", "a".repeat(len - 1));
    assert!(RawPath::parse(&path_of(MAX_PATH_BYTES)).is_ok());
    assert!(matches!(
        RawPath::parse(&path_of(MAX_PATH_BYTES + 1)),
        Err(RequestError::PathTooLong { .. })
    ));

    assert!(RawQuery::parse(&"a".repeat(8192)).is_ok());
    assert!(matches!(
        RawQuery::parse(&"a".repeat(8193)),
        Err(RequestError::QueryTooLong { .. })
    ));
    assert!(RawQuery::parse(&vec!["a=1"; 256].join("&")).is_ok());
    assert!(matches!(
        RawQuery::parse(&vec!["a=1"; 257].join("&")),
        Err(RequestError::TooManyQueryParams { .. })
    ));

    let headers = |count: usize, name: &'static str, value: &[u8]| {
        AllowedHeaders::from_caller((0..count).map(|_| (name, value)))
    };
    assert_eq!(headers(128, "x", b"v").unwrap().len(), 128);
    assert_eq!(headers(129, "x", b"v"), Err(RequestError::TooManyHeaders));
    // Names and values count together.
    assert!(headers(1, "x", &[b'v'; 65535]).is_ok());
    assert_eq!(
        headers(1, "x", &[b'v'; 65536]),
        Err(RequestError::TooManyHeaders)
    );
    // Headers that will be stripped are limited too, to one over twice 128.
    assert!(headers(257, "cookie", b"v").unwrap().is_empty());
    assert_eq!(
        headers(258, "cookie", b"v"),
        Err(RequestError::TooManyHeaders)
    );

    assert_eq!(UpstreamHost::parse("h:65535").unwrap().port(), Some(65535));
}

#[test]
fn raw_path_checks_the_byte_after_an_escape() {
    // 0x20 is the first byte that is not a control.
    assert_eq!(path("/aa%20b").as_str(), "/aa%20b");
    assert_eq!(RawPath::parse("/aa%1f"), Err(RequestError::PathEscape));
    assert_eq!(
        RawPath::parse("/aa%20\"bbbb"),
        Err(RequestError::PathCharacter)
    );
}

#[test]
fn accessors_report_what_was_parsed() {
    assert!(AllowedHeaders::empty().is_empty());
    let one = AllowedHeaders::from_caller([("accept", &b"*/*"[..])]).unwrap();
    assert!(!one.is_empty());
    let request = |query| {
        UpstreamRequest::new(
            HttpMethod::Get,
            UpstreamHost::parse("h").unwrap(),
            "",
            path("/x"),
            query,
            AllowedHeaders::empty(),
        )
        .unwrap()
    };
    let query = RawQuery::parse("a=1").unwrap();
    assert_eq!(request(Some(query.clone())).query(), Some(&query));
    assert_eq!(request(None).query(), None);
}
