//! A mock push service, and the browser's side of Web Push.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use sha2::Sha256;

/// One request the mock push service received.
pub(crate) struct Pushed {
    pub(crate) head: String,
    pub(crate) original_head: String,
    pub(crate) body: Vec<u8>,
}

/// A mock push service on loopback: answers each request with the next status queued
/// (201 when none is) and hands what it received to the test.
pub(crate) async fn push_service(
    statuses: std::sync::Arc<std::sync::Mutex<Vec<u16>>>,
) -> (String, tokio::sync::mpsc::UnboundedReceiver<Pushed>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let split = loop {
                let n = socket.read(&mut chunk).await.unwrap();
                buf.extend_from_slice(&chunk[..n]);
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
            };
            let original_head = String::from_utf8_lossy(&buf[..split]).into_owned();
            let head = original_head.to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().unwrap());
            while buf.len() < split + length {
                let n = socket.read(&mut chunk).await.unwrap();
                buf.extend_from_slice(&chunk[..n]);
            }
            let status = statuses.lock().unwrap().pop().unwrap_or(201);
            let reply =
                format!("HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            socket.write_all(reply.as_bytes()).await.unwrap();
            let body = buf[split..split + length].to_vec();
            tx.send(Pushed {
                head,
                original_head,
                body,
            })
            .unwrap();
        }
    });
    (url, rx)
}

pub(crate) fn header<'a>(pushed: &'a Pushed, name: &str) -> &'a str {
    pushed
        .head
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}:")))
        .unwrap()
        .trim()
}

/// Decrypts an `aes128gcm` push as the browser would (RFC 8291).
pub(crate) fn open_push(
    key: &aws_lc_rs::agreement::PrivateKey,
    auth: &[u8],
    body: &[u8],
) -> Vec<u8> {
    use aws_lc_rs::{aead, agreement};
    let (salt, rest) = body.split_at(16);
    assert_eq!(rest[4], 65);
    let (sender, record) = rest[5..].split_at(65);
    let ua_public = key.compute_public_key().unwrap().as_ref().to_vec();
    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, sender);
    let ikm = agreement::agree(key, peer, (), |shared| {
        let mut info = b"WebPush: info\0".to_vec();
        info.extend_from_slice(&ua_public);
        info.extend_from_slice(sender);
        let mut ikm = [0u8; 32];
        hkdf::Hkdf::<Sha256>::new(Some(auth), shared)
            .expand(&info, &mut ikm)
            .unwrap();
        Ok(ikm)
    })
    .unwrap();
    let prk = hkdf::Hkdf::<Sha256>::new(Some(salt), &ikm);
    let (mut cek, mut nonce) = ([0u8; 16], [0u8; 12]);
    prk.expand(b"Content-Encoding: aes128gcm\0", &mut cek)
        .unwrap();
    prk.expand(b"Content-Encoding: nonce\0", &mut nonce)
        .unwrap();
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &cek).unwrap());
    let mut record = record.to_vec();
    let plain = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::empty(),
            &mut record,
        )
        .unwrap();
    assert_eq!(plain.last(), Some(&2), "one final record");
    plain[..plain.len() - 1].to_vec()
}

pub(crate) async fn next_push(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Pushed>) -> Pushed {
    tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("a push within 10 s")
        .unwrap()
}
