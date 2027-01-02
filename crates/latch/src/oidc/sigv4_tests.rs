#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

// Known answers from AWS's "Signature Calculations for the Authorization
// Header: Transferring Payload in a Single Chunk" (S3 developer guide),
// fetched while writing this: example keys, 20130524T000000Z, us-east-1.
const AKID: &str = "AKIAIOSFODNN7EXAMPLE";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const T: u64 = 1_369_353_600;
const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const HOST: &str = "examplebucket.s3.amazonaws.com";

fn headers(list: &[(&str, &str)]) -> Vec<(String, Vec<u8>)> {
    list.iter()
        .map(|(n, v)| ((*n).to_owned(), v.as_bytes().to_vec()))
        .collect()
}

/// Signature of a canonical request, the way `sign` derives it.
fn signature(canonical: &str) -> (String, String) {
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let sts_hash = to_sign.rsplit('\n').next().unwrap().to_owned();
    let sig = hex(&hmac(
        &signing_key(SECRET, "20130524", "us-east-1"),
        to_sign.as_bytes(),
    ));
    (sts_hash, sig)
}

fn key() -> Key<'static> {
    Key {
        access_key_id: AKID,
        secret_access_key: SECRET,
        session_token: None,
    }
}

fn request(path: &str, query: Option<&str>) -> UpstreamRequest {
    UpstreamRequest::new(
        HttpMethod::parse("GET").unwrap(),
        UpstreamHost::parse(HOST).unwrap(),
        "",
        RawPath::parse(path).unwrap(),
        query.map(|q| RawQuery::parse(q).unwrap()),
        AllowedHeaders::default(),
    )
    .unwrap()
}

#[test]
fn the_date_is_formatted_for_the_scope() {
    assert_eq!(amz_date(T), "20130524T000000Z");
    assert_eq!(amz_date(1_798_761_599), "20261231T235959Z");
}

#[test]
fn aws_get_object_example() {
    let (canonical, names) = canonical_request(
        "GET",
        "/test.txt",
        None,
        &headers(&[
            ("host", HOST),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", EMPTY),
            ("x-amz-date", "20130524T000000Z"),
        ]),
        EMPTY,
    )
    .unwrap();
    assert_eq!(names, "host;range;x-amz-content-sha256;x-amz-date");
    let (sts, sig) = signature(&canonical);
    assert_eq!(
        sts,
        "7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972"
    );
    assert_eq!(
        sig,
        "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );
}

#[test]
fn aws_put_object_example() {
    let body = b"Welcome to Amazon S3.";
    let payload = hex(&Sha256::digest(body));
    assert_eq!(
        payload,
        "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
    );
    let (canonical, _) = canonical_request(
        "PUT",
        "/test$file.text",
        None,
        &headers(&[
            ("date", "Fri, 24 May 2013 00:00:00 GMT"),
            ("host", HOST),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ("x-amz-content-sha256", &payload),
        ]),
        &payload,
    )
    .unwrap();
    assert!(
        canonical.starts_with("PUT\n/test%24file.text\n\n"),
        "{canonical}"
    );
    let (sts, sig) = signature(&canonical);
    assert_eq!(
        sts,
        "9e0e90d9c76de8fa5b200d8c849cd5b8dc7a3be3951ddb7f6a76b4158342019d"
    );
    assert_eq!(
        sig,
        "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
    );
}

#[test]
fn aws_lifecycle_and_list_examples_through_sign() {
    for (query, want) in [
        (
            "lifecycle",
            "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
        ),
        (
            "max-keys=2&prefix=J",
            "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
        ),
    ] {
        let added = sign(&request("/", Some(query)), EMPTY, &key(), "us-east-1", T).unwrap();
        let names: Vec<&str> = added.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            ["x-amz-date", "x-amz-content-sha256", "authorization"]
        );
        assert_eq!(
            added[2].1,
            format!(
                "AWS4-HMAC-SHA256 Credential={AKID}/20130524/us-east-1/s3/aws4_request,\
                 SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature={want}"
            )
        );
    }
}

fn canonical_parts(path: &str, query: Option<&str>) -> (String, String) {
    let (c, _) = canonical_request("GET", path, query, &headers(&[("host", HOST)]), EMPTY).unwrap();
    let mut lines = c.lines();
    lines.next();
    (
        lines.next().unwrap().to_owned(),
        lines.next().unwrap().to_owned(),
    )
}

#[test]
fn canonical_uri_and_query_follow_s3_rules() {
    // S3 encodes once and never normalizes the path.
    assert_eq!(canonical_parts("/a~b", None).0, "/a~b");
    assert_eq!(canonical_parts("/a%7Eb", None).0, "/a~b");
    assert_eq!(canonical_parts("/a%20b", None).0, "/a%20b");
    assert_eq!(canonical_parts("/a//b/", None).0, "/a//b/");
    assert_eq!(canonical_parts("/a%2fb", None).0, "/a/b");
    // Query: decoded, encoded with '/' escaped, sorted by name then value.
    assert_eq!(
        canonical_parts("/", Some("prefix=a%2Fb&list-type=2")).1,
        "list-type=2&prefix=a%2Fb"
    );
    assert_eq!(
        canonical_parts("/", Some("prefix=a/b&x=%7e")).1,
        "prefix=a%2Fb&x=~"
    );
    assert_eq!(canonical_parts("/", Some("acl")).1, "acl=");
    assert_eq!(canonical_parts("/", Some("b=2&a=2&a=1")).1, "a=1&a=2&b=2");
    assert_eq!(canonical_parts("/", Some("")).1, "");
}

#[test]
fn header_values_are_trimmed_collapsed_and_joined() {
    let (c, names) = canonical_request(
        "GET",
        "/",
        None,
        &headers(&[
            ("x-amz-meta-a", "  one   two "),
            ("host", HOST),
            ("x-amz-meta-a", "three"),
        ]),
        EMPTY,
    )
    .unwrap();
    assert!(c.contains("\nx-amz-meta-a:one two,three\n"), "{c}");
    assert_eq!(names, "host;x-amz-meta-a");
    assert!(
        canonical_request("GET", "/", None, &headers(&[("x-amz-meta-a", "é")]), EMPTY).is_err()
    );
}

fn creds() -> AwsCredentials {
    AwsCredentials {
        access_key_id: Zeroizing::new("ASIAFAKE1".to_owned()),
        secret_access_key: Zeroizing::new("secret".to_owned()),
        session_token: Zeroizing::new("token".to_owned()),
    }
}

fn try_sign(
    base: &str,
    path: &str,
    query: Option<&str>,
    caller: &[(&str, &str)],
) -> Result<SignedRequest, String> {
    let base = Url::parse(base).unwrap();
    prepare(
        Destination {
            base: &base,
            region: "eu-west-2",
        },
        HttpMethod::parse("GET").unwrap(),
        path,
        query,
        caller.iter().map(|(n, v)| (*n, v.as_bytes())),
    )?
    .sign(b"", &creds(), T)
}

#[test]
fn a_signed_request_keeps_its_bytes_and_drops_caller_credentials() {
    let signed = try_sign(
        "https://s3.eu-west-2.amazonaws.com/bucket/",
        "/reports/q1.csv",
        Some("versionId=3&x=a%2Fb"),
        &[
            ("Authorization", "AWS4-HMAC-SHA256 Credential=CALLER"),
            ("X-Amz-Security-Token", "caller-token"),
            ("X-Amz-Date", "20000101T000000Z"),
            ("x-amz-meta-note", "kept"),
            ("accept", "*/*"),
        ],
    )
    .unwrap();
    assert_eq!(
        signed.url.as_str(),
        "https://s3.eu-west-2.amazonaws.com/bucket/reports/q1.csv?versionId=3&x=a%2Fb"
    );
    let get = |n: &str| -> Vec<String> {
        signed
            .headers
            .iter()
            .filter(|(k, _)| k.as_str() == n)
            .map(|(_, v)| v.to_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(get("x-amz-security-token"), ["token"]);
    assert_eq!(get("x-amz-date"), ["20130524T000000Z"]);
    assert_eq!(get("x-amz-meta-note"), ["kept"]);
    assert_eq!(get("accept"), ["*/*"]);
    let auth = get("authorization");
    assert_eq!(auth.len(), 1);
    assert!(auth[0].starts_with("AWS4-HMAC-SHA256 Credential=ASIAFAKE1/20130524/eu-west-2/s3/"));
    assert!(auth[0].contains(
        "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-meta-note;x-amz-security-token,"
    ));
    assert!(
        signed
            .headers
            .iter()
            .find(|(k, _)| k == http::header::AUTHORIZATION)
            .unwrap()
            .1
            .is_sensitive()
    );
}

#[test]
fn requests_policy_cannot_match_unchanged_are_refused() {
    let base = "https://s3.eu-west-2.amazonaws.com/bucket";
    for (path, query, caller) in [
        ("/a%7Eb", None, &[][..]),
        ("/a%20b", None, &[]),
        ("/b/%61dmin", None, &[]),
        ("/a//b", None, &[]),
        ("/a/", None, &[]),
        ("/a/../b", None, &[]),
        ("/a", Some("prefix=a+b"), &[]),
        ("/a", Some("X-Amz-Signature=x"), &[]),
        ("/a", Some("x-amz-credential=x"), &[]),
        ("/a", None, &[("x-amz-copy-source", "/other/secret")]),
        ("/a", None, &[("X-Amz-Copy-Source-Range", "bytes=0-9")]),
        ("/", Some("delete"), &[]),
        ("/", Some("%64elete="), &[]),
        ("/a", Some("x=1&Delete"), &[]),
        (
            "/a",
            None,
            &[("x-amz-server-side-encryption-customer-key", "a2V5")],
        ),
        ("/a", None, &[("x-amz-mfa", "serial 123456")]),
        ("/a", None, &[("x-amz-meta-a", "\u{e9}")]),
        ("/a", None, &[("if-match", "\u{e9}")]),
        ("/a", None, &[("if-range", "\u{e9}")]),
    ] {
        assert!(
            try_sign(base, path, query, caller).is_err(),
            "{path} {query:?} {caller:?}"
        );
    }
    for bad_base in [
        "https://user@s3.eu-west-2.amazonaws.com",
        "https://s3.eu-west-2.amazonaws.com/?x=1",
    ] {
        assert!(try_sign(bad_base, "/a", None, &[]).is_err(), "{bad_base}");
    }
}

#[test]
fn destination_limits() {
    let ok = |u: &str, loopback: bool| validate_destination(u, Some("eu-west-2"), loopback);
    ok("https://s3.eu-west-2.amazonaws.com", false).unwrap();
    ok("https://s3.eu-west-2.amazonaws.com/bucket", false).unwrap();
    ok("https://my.bucket.s3.eu-west-2.amazonaws.com", false).unwrap();
    ok("http://127.0.0.1:9000/bucket", true).unwrap();
    for (u, loopback) in [
        ("https://s3.us-east-1.amazonaws.com", false),
        ("http://s3.eu-west-2.amazonaws.com", false),
        ("https://s3.eu-west-2.amazonaws.com:8443", false),
        ("https://evils3.eu-west-2.amazonaws.com", false),
        ("https://s3.eu-west-2.amazonaws.com.evil.example", false),
        ("https://sts.eu-west-2.amazonaws.com", false),
        ("https://u:p@s3.eu-west-2.amazonaws.com", false),
        ("https://s3.eu-west-2.amazonaws.com/?a=1", false),
        ("http://127.0.0.1:9000", false),
        ("http://localhost:9000", true),
        ("ftp://127.0.0.1:9000/bucket", true),
        ("http://127.0.0.1:9000/a/%2e%2e/bucket", true),
        ("https://s3.eu-west-2.amazonaws.com/a/../bucket", false),
        ("https://s3.eu-west-2.amazonaws.com/b%75cket", false),
        ("https://s3.eu-west-2.amazonaws.com/bucket/a\\..\\b", false),
        ("https://s3.eu-west-2.amazonaws.com/bucket/a\t/b", false),
        ("https://s3.eu-west-2.amazonaws.com/bucket/a b", false),
    ] {
        assert!(ok(u, loopback).is_err(), "{u}");
    }
    assert!(validate_destination("https://s3.eu-west-2.amazonaws.com", None, false).is_err());
    assert!(validate_destination("https://s3.s3.amazonaws.com", Some("s3"), false).is_err());
}

#[test]
fn ranges_and_conditions_are_signed_and_debug_shows_no_values() {
    let signed = try_sign(
        "https://s3.eu-west-2.amazonaws.com/bucket",
        "/a",
        None,
        &[
            ("Range", "bytes=0-9"),
            ("If-Match", "\"e1\""),
            ("If-Range", "\"e1\""),
        ],
    )
    .unwrap();
    let auth = signed
        .headers
        .iter()
        .find(|(k, _)| k == http::header::AUTHORIZATION)
        .unwrap()
        .1
        .to_str()
        .unwrap();
    assert!(
        auth.contains(
            "SignedHeaders=host;if-match;if-range;range;x-amz-content-sha256;x-amz-date;x-amz-security-token,"
        ),
        "{auth}"
    );
    let debug = format!("{signed:?}");
    assert!(
        !debug.contains("\"token\"") && !debug.contains("ASIAFAKE1"),
        "{debug}"
    );
}

#[test]
fn s3_replies_keep_only_safe_parts() {
    let echo = "<Error><Code>SignatureDoesNotMatch</Code><AWSAccessKeyId>ASIAFAKE1</AWSAccessKeyId>\
                <CanonicalRequest>x-amz-security-token:secret-token</CanonicalRequest></Error>";
    let body = s3_error_body(echo.as_bytes());
    assert!(
        body.contains("<Code>SignatureDoesNotMatch</Code>"),
        "{body}"
    );
    assert!(!body.contains("ASIAFAKE1") && !body.contains("secret-token"));
    assert!(s3_error_body(b"<Code>a<b</Code>").contains("<Code>UpstreamError</Code>"));
    let keep =
        |n: &str| keep_s3_response_header(&http::HeaderName::from_bytes(n.as_bytes()).unwrap());
    assert!(keep("etag") && keep("x-amz-meta-note") && keep("content-type"));
    assert!(!keep("set-cookie") && !keep("x-amz-id-2") && !keep("x-amz-security-token"));
}

#[test]
fn s3_error_bodies_are_held_and_capped() {
    use http::StatusCode;
    assert!(HeldErrorBody::for_reply(true, false, false, StatusCode::OK).is_none());

    // A code past the first 64 KiB never reaches the reply.
    let mut held = HeldErrorBody::for_reply(true, false, false, StatusCode::FORBIDDEN).unwrap();
    held.push(&vec![b' '; 65_530]);
    held.push(b"<Error><Code>LeakedCode</Code></Error>");
    let body = held.finish();
    assert!(
        String::from_utf8_lossy(&body).contains("<Code>UpstreamError</Code>"),
        "{body:?}"
    );

    // Replies without a body stay empty.
    for (head, status) in [
        (true, StatusCode::NOT_FOUND),
        (false, StatusCode::NOT_MODIFIED),
    ] {
        let mut held = HeldErrorBody::for_reply(true, false, head, status).unwrap();
        held.push(b"<Error><Code>NoSuchKey</Code></Error>");
        assert!(held.finish().is_empty());
    }
}

#[test]
fn bearer_error_bodies_never_reach_the_caller() {
    use http::StatusCode;
    use http::header::{CONTENT_ENCODING, CONTENT_TYPE, ETAG, SERVER};
    assert!(HeldErrorBody::for_reply(false, false, false, StatusCode::FORBIDDEN).is_none());
    assert!(HeldErrorBody::for_reply(false, true, false, StatusCode::OK).is_none());

    let mut held = HeldErrorBody::for_reply(false, true, false, StatusCode::UNAUTHORIZED).unwrap();
    held.push(b"{\"error\":\"bad token ya29.SECRET\"}");
    assert!(held.drops(&CONTENT_ENCODING) && held.drops(&CONTENT_TYPE) && held.drops(&ETAG));
    assert!(!held.drops(&SERVER));
    assert_eq!(held.content_type().unwrap(), "application/json");
    let body = held.finish();
    let body = String::from_utf8_lossy(&body);
    assert!(
        body.contains("\"code\":401") && !body.contains("SECRET"),
        "{body}"
    );
}
