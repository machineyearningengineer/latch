use http::{HeaderName, HeaderValue};

use super::*;

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        let value = HeaderValue::from_str(value).unwrap();
        map.append(HeaderName::from_static(name), value);
    }
    map
}

fn with(body: impl Into<Vec<u8>>, care: Care) -> Result<Option<ToolCall>, Refused> {
    let json = headers(&[("content-type", "application/json")]);
    read(None, &json, &body.into().into(), care)
}

#[test]
fn a_call_is_read_and_written_anew() {
    for body in [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send","arguments":{"to":"a"}}}"#,
        r#" {"params":{"arguments":{"\u0074o":"a"},"name":"se\u006ed"},"method":"tools\/call","id":1,"jsonrpc":"2.0"} "#,
    ] {
        let call = with(body, Care::Plain).unwrap().unwrap();
        assert_eq!(call.tool.as_str(), "send");
        assert_eq!(call.arguments, json!({"to": "a"}));
        assert_eq!(
            call.message,
            r#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"to":"a"},"name":"send"}}"#
        );
    }
    let bare = r#"{"method":"tools/call","params":{"name":"send","_meta":{"k":1}}}"#;
    let call = with(bare, Care::Strict).unwrap().unwrap();
    assert_eq!(call.arguments, json!({}));
    let sent = String::from_utf8_lossy(&call.message);
    assert!(sent.contains(r#""_meta":{"k":1}"#) && sent.contains(r#""arguments":{}"#));
}

/// Whatever some parser may run as a call is refused, unless it has one reading.
#[test]
fn a_call_with_two_readings_is_refused() {
    let call = r#"{"method":"tools/call","params":{"name":"send"}}"#;
    for body in [
        format!("[{call}]"),
        format!("[1,{call}]"),
        format!("{{}}\n{{}}\n{call}"),
        format!("{call}{call}"),
        format!("{call} x"),
        format!("\u{feff}{call}"),
        format!("// note\n{call}"),
        format!(
            "{{\"deep\":{}0{},{}",
            "[".repeat(300),
            "]".repeat(300),
            &call[1..]
        ),
        format!("{{\"\\ud800\":1,{}", &call[1..]),
        format!("{{\"method\":5,{}", &call[1..]),
        r#"{"method":"ping","method":"tools/call","params":{"name":"send"}}"#.to_owned(),
        r#"{"method":"tools/call","method":"ping","params":{"name":"send"}}"#.to_owned(),
        r#"{"Method":"tools/call","params":{"name":"send"}}"#.to_owned(),
        r#"{"method":"ping","METHOD":"tools/call","params":{"name":"send"}}"#.to_owned(),
        r#"{"method":"Tools/Call","params":{"name":"send"}}"#.to_owned(),
        r#"{"method":"toolſ/call","params":{"name":"send"}}"#.to_owned(),
        r#"{"method":"tools/call ","params":{"name":"send"}}"#.to_owned(),
        r#"{"method":"tools/call","params":{"name":"look","name":"send"}}"#.to_owned(),
        r#"{"method":"tools/call","params":{"name":"look","Name":"send"}}"#.to_owned(),
        r#"{"method":"tools/call","params":{"name":"look"},"Params":{"name":"send"}}"#.to_owned(),
        r#"{"method":"tools/call","params":{"name":"send","Arguments":{"to":"b"}}}"#.to_owned(),
        r#"{"method":"tools/call","params":{"name":"send","arguments":{"a":1,"a":2}}}"#.to_owned(),
        r#"{"method":"tools/call","params":{"name":"send","arguments":[1]}}"#.to_owned(),
        r#"{"method":"tools/call","params":{"name":"two words"}}"#.to_owned(),
        r#"{"method":"tools/call","params":["send"]}"#.to_owned(),
        r#"{"method":"tools/call"}"#.to_owned(),
        r#"{"method":"tools/call","params":{"name":"send"},"extra":1}"#.to_owned(),
    ] {
        let err = with(body.clone(), Care::Strict).unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST, "{body}");
    }
    // So also where nothing says that the route has tools, if it is JSON-RPC.
    let call = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"send"}}"#;
    for body in [
        format!("[{call}]"),
        call.replace("}}", "},\"method\":\"ping\"}"),
        call.replace("}}", "},\"Params\":{}}"),
        call.replace("}}", ",\"name\":\"look\"}}"),
    ] {
        assert!(with(body.clone(), Care::Plain).is_err(), "{body}");
    }
    let mut bytes = br#"{"x":"?","method":"tools/call","params":{"name":"send"}}"#.to_vec();
    bytes[6] = 0xff;
    assert!(with(bytes, Care::Strict).is_err());
}

/// Another reader would round them, and then not run what was judged.
#[test]
fn a_call_with_a_number_that_would_change_is_refused() {
    let with = |n: &str| {
        let body = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"send","arguments":{"a":[N]}}}"#;
        with(body.replace('N', n), Care::Plain)
    };
    for n in ["18446744073709551616", "-9223372036854775809", "1e300"] {
        let (_, why) = with(n).unwrap_err();
        assert!(why.contains("too large to pass on exactly"), "{n}: {why}");
    }
    for n in ["18446744073709551615", "-9223372036854775808", "0.5"] {
        let sent = with(n).unwrap().unwrap().message;
        assert!(String::from_utf8_lossy(&sent).contains(n), "{n}");
    }
}

#[test]
fn a_call_is_refused_when_its_headers_say_otherwise() {
    let body: Bytes = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"send"}}"#.into();
    let json = ("content-type", "application/json");
    for good in [
        vec![json],
        vec![
            ("content-type", "Application/JSON; charset=UTF-8"),
            ("content-encoding", "identity"),
        ],
        vec![json, ("mcp-method", "tools/call"), ("mcp-name", "send")],
    ] {
        assert!(
            read(None, &headers(&good), &body, Care::Plain)
                .unwrap()
                .is_some()
        );
    }
    for bad in [
        vec![],
        vec![("content-type", "text/plain")],
        vec![("content-type", "application/json; charset=utf-16")],
        vec![json, json],
        vec![json, ("content-encoding", "gzip")],
        vec![json, ("mcp-method", "tools/list")],
        vec![json, ("mcp-name", "look")],
        vec![json, ("mcp-name", "send"), ("mcp-name", "look")],
    ] {
        assert!(
            read(None, &headers(&bad), &body, Care::Plain).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn what_is_no_call_passes_as_it_came() {
    for body in [
        "",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"model":"m","messages":[{"role":"user","content":"{\"method\":\"tools/call\"}"}]}"#,
        r#"{"params":{"method":"tools/call"}}"#,
    ] {
        for care in [Care::Plain, Care::Strict] {
            assert!(with(body, care).unwrap().is_none(), "{body}");
        }
    }
    // A plain API takes these, and no MCP server should.
    for body in [
        &b"[{\"a\":1}]"[..],
        b"a=1&b=2",
        b"\x1f\x8b\x08\x00",
        b"{\"a\":1,\"a\":2}",
        b"{\"a\":1} {\"a\":2}",
    ] {
        assert!(with(body, Care::Plain).unwrap().is_none(), "{body:?}");
        assert!(with(body, Care::Strict).is_err(), "{body:?}");
    }
    // Logs and documents that hold a call are not one.
    let log = r#"{"at":1,"method":"tools/call","params":{"name":"send"}}"#;
    let rpc = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"send"}}"#;
    for body in [
        log.to_owned(),
        format!("[{log},{log}]"),
        format!("{log}\n{rpc}\n"),
        format!("{{\"messages\":[{rpc}]}}"),
        rpc.replace("\"params\"", "\"at\""),
        rpc.replace("\"send\"", "5"),
        rpc.replace("{\"name\":\"send\"}", "[{\"name\":\"send\"}]"),
    ] {
        assert!(with(body.clone(), Care::Plain).unwrap().is_none(), "{body}");
    }
    let doc: Bytes = r#"Send {"method": "tools/call"} to it."#.into();
    let text = headers(&[("content-type", "text/markdown")]);
    assert!(read(None, &text, &doc, Care::Plain).unwrap().is_none());
    assert!(read(None, &text, &doc, Care::Strict).is_err());
}

#[test]
fn a_strict_route_refuses_a_call_outside_the_body() {
    let none = Bytes::new();
    let plain = HeaderMap::new();
    let named = headers(&[("mcp-method", "tools/call")]);
    for (query, headers) in [
        (
            Some("message=%7B%22method%22%3A%22tools%2Fcall%22%7D"),
            &plain,
        ),
        (None, &named),
    ] {
        assert!(read(query, headers, &none, Care::Strict).is_err());
        assert!(read(query, headers, &none, Care::Plain).unwrap().is_none());
    }
    assert!(
        read(Some("session=1"), &plain, &none, Care::Strict)
            .unwrap()
            .is_none()
    );
}

/// Without `jsonrpc` it is a call only if the sender may not make it, or the route has tools.
#[test]
fn a_call_without_jsonrpc_is_uncertain() {
    let bare = r#"{"method":"tools/call","params":{"name":"send"}}"#;
    let call = with(bare, Care::Plain).unwrap().unwrap();
    assert!(!call.certain && call.tool.as_str() == "send");
    assert!(with(bare, Care::Strict).unwrap().unwrap().certain);
}

/// Before its route is known, a request is harmless only if a strict route takes it for no call.
#[test]
fn what_a_strict_route_refuses_is_not_harmless() {
    let json = ("content-type", "application/json");
    let text = ("content-type", "text/plain");
    let gzip = ("content-encoding", "gzip");
    let rpc = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"send"}}"#;
    let bare = rpc.replace("\"jsonrpc\":\"2.0\",", "");
    let bom = format!("\u{feff}{rpc}");
    let wide: String = rpc.chars().flat_map(|c| [c, '\0']).collect();
    let named = ("mcp-method", "tools/call");
    let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    for (query, pairs, body, want) in [
        (None, vec![json], rpc, Looks::Call),
        (None, vec![], rpc, Looks::Call),
        (None, vec![json, gzip], rpc, Looks::Call),
        (None, vec![json], &*bare, Looks::Unsure),
        (None, vec![json, gzip], "zip", Looks::Unsure),
        (None, vec![json], "{'a':1}", Looks::Unsure),
        (None, vec![text], "[INFO] a", Looks::Unsure),
        (None, vec![text], &*bom, Looks::Unsure),
        (None, vec![text], &*wide, Looks::Unsure),
        (None, vec![], "method=tools%2Fcall&name=send", Looks::Unsure),
        (None, vec![named], "", Looks::Unsure),
        (Some("method=tools%2Fcall"), vec![], "", Looks::Unsure),
        (Some("method=tools/call"), vec![json], list, Looks::Unsure),
        (Some("session=1"), vec![], "", Looks::Harmless),
        (None, vec![json], list, Looks::Harmless),
        (
            None,
            vec![json],
            r#"{"input":"tools/call"}"#,
            Looks::Harmless,
        ),
        (None, vec![json, gzip], "", Looks::Harmless),
    ] {
        let (headers, bytes) = (headers(&pairs), Bytes::from(body.to_owned()));
        assert_eq!(
            looks(query, &headers, &bytes),
            want,
            "{query:?} {pairs:?} {body}"
        );
        let strict = read(query, &headers, &bytes, Care::Strict);
        assert_eq!(matches!(strict, Ok(None)), want == Looks::Harmless);
    }
}
