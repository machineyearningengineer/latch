#![allow(clippy::unwrap_used)]
use super::link::{CHUNK, Frame, read_frame, write_frame};
use super::ssh::{Hello, Role, destination};

#[test]
fn a_destination_is_never_an_option_or_a_command() {
    for good in [
        "me@box",
        "box",
        "me@box.tail.ts.net",
        "me@10.0.0.2",
        "me@[fe80::1%en0]",
        "ssh://me@box:2222",
    ] {
        assert_eq!(destination(good), Ok(good));
    }
    for bad in [
        "",
        "-oProxyCommand=x",
        "me@-oProxyCommand",
        "-l@box",
        "@box",
        "me@",
        "a@b@c",
        "me@box -v",
        "me@box;id",
        "me@$(id)",
        "me@box\n",
        "ssh://-x",
        "ssh://me@box/../x",
    ] {
        assert!(destination(bad).is_err(), "{bad}");
    }
}

/// The first line over SSH, which another version reads.
#[test]
fn a_hello_keeps_its_form() {
    let hello: Hello = serde_json::from_str(
        r#"{"latch_home":1,"role":"serve","machine_id":"m","version":"9.9.9","later":true}"#,
    )
    .unwrap();
    assert_eq!((hello.latch_home, hello.role), (1, Role::Serve));
    assert!(!hello.enrolled && hello.refused.is_none());
}

#[tokio::test]
async fn frames_keep_their_bytes_and_their_connection() {
    let mut wire = Vec::new();
    let frames = [
        (7, Frame::Data(b"a\0\n".to_vec())),
        (u32::MAX, Frame::Data(vec![1; CHUNK])),
        (7, Frame::Refused("no daemon".into())),
        (8, Frame::Open),
        (8, Frame::Opened),
        (7, Frame::Closed),
    ];
    for (id, frame) in &frames {
        write_frame(&mut wire, *id, frame).await.unwrap();
    }
    assert_eq!(wire.get(..12), Some(&b"\0\0\0\0\x07\0\0\0\x03a\0\n"[..]));
    let mut input = wire.as_slice();
    for frame in frames {
        assert_eq!(read_frame(&mut input).await, Some(frame));
    }
    assert_eq!(read_frame(&mut input).await, None);
    // Longer than any frame, of no known kind, or cut short.
    for bad in [
        &b"\0\0\0\0\x01\xff\xff\xff\xff"[..],
        b"\x09\0\0\0\x01\0\0\0\0",
        b"\0\0",
    ] {
        assert_eq!(read_frame(&mut &*bad).await, None);
    }
}

/// What the two ends of a move say. Another version reads these.
#[test]
fn the_steps_of_a_move_keep_their_form() {
    use super::end::{Ask, Said};
    let key = serde_json::to_string(&[7u8; 32]).unwrap();
    let sealed = r#"{"nonce_b64":"n","ciphertext_b64":"c"}"#;
    let (id, back) = (
        "00000000-0000-0000-0000-000000000001",
        "00000000-0000-0000-0000-000000000002",
    );
    let item = format!(
        r#"{{"what":"login","transfer":"{id}","back":"{back}","offered":false,"had":null,"arrived":null}}"#
    );
    let record = format!(
        r#"{{"id":"{id}","from":{{"id":"m","name":"a"}},"to":{{"id":"n","name":"b"}},"ssh":"me@b","phase":"begun","routes":{{"r":{item}}},"settings":{{"r":{{"url":"f"}}}}}}"#
    );
    let routes = ["nothing", r#"{"key":"f"}"#, r#"{"login":"f"}"#, "held"].map(|has| {
        let has = if has.starts_with('{') {
            has.to_owned()
        } else {
            format!("\"{has}\"")
        };
        format!(r#"{{"lists":true,"signs_in":true,"has":{has},"misfit":false}}"#)
    });
    let [a, b, c, d] = routes;
    let look = format!(
        r#""machine_id":"m","enrolled":false,"home":null,"moving":{record},"took":["r"],"routes":{{"a":{a},"b":{b},"c":{c},"d":{d}}},"settings":{{"a":{{"url":"f"}}}}"#
    );
    for text in [
        format!(r#"{{"ask":"look","key":{key}}}"#),
        r#"{"ask":"check","routes":["a"]}"#.to_owned(),
        format!(r#"{{"ask":"begin","key":{key},"record":{record},"seen":{{{look}}}}}"#),
        format!(r#"{{"ask":"offer","key":{key},"id":"{id}","routes":["a"],"logins":true}}"#),
        format!(r#"{{"ask":"settle","ack":{{"ok":true,"decided":{sealed}}}}}"#),
        format!(r#"{{"ask":"take","key":{key},"id":"{id}","sealed":{sealed}}}"#),
        format!(r#"{{"ask":"commit","id":"{id}"}}"#),
        format!(
            r#"{{"ask":"retire","id":"{id}","home":{{"home":"at","ssh":"me@b","machine_id":"n"}}}}"#
        ),
        format!(
            r#"{{"ask":"retire","id":"{id}","home":{{"home":"at","ssh":"me@b","machine_id":"n"}},"routes":["a"]}}"#
        ),
        format!(r#"{{"ask":"turn-back","id":"{id}"}}"#),
        format!(r#"{{"ask":"undo","id":"{id}","decided":{{"{id}":"took"}}}}"#),
        format!(r#"{{"ask":"finish","id":"{id}"}}"#),
    ] {
        let ask: Ask = serde_json::from_str(&text).unwrap();
        assert_eq!(serde_json::to_string(&ask).unwrap(), text);
    }
    let local = look.replace(r#""misfit":false}}"#, r#""misfit":false,"local":true}}"#);
    assert_ne!(local, look);
    for text in [
        format!(r#"{{"said":"looked",{look}}}"#),
        format!(r#"{{"said":"looked",{local}}}"#),
        r#"{"said":"checked","routes":{"a":"works","b":"no-login","c":{"fails":"why"}}}"#
            .to_owned(),
        format!(r#"{{"said":"offered","sealed":{sealed}}}"#),
        r#"{"said":"taken","ack":{"ok":false},"error":"why"}"#.to_owned(),
        format!(r#"{{"said":"decided","decided":{{"{id}":"refused"}}}}"#),
        r#"{"said":"retired","left":["a"]}"#.to_owned(),
        r#"{"said":"done"}"#.to_owned(),
        r#"{"said":"failed","why":"why"}"#.to_owned(),
    ] {
        let said: Said = serde_json::from_str(&text).unwrap();
        assert_eq!(serde_json::to_string(&said).unwrap(), text);
    }
}
