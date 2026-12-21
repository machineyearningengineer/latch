//! A loopback STS for tests: records each form it is sent.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

pub(crate) type Form = BTreeMap<String, String>;

/// A loopback STS: records each form and answers with `reply`.
pub(crate) struct MockSts {
    pub url: Url,
    seen: Arc<Mutex<Vec<Form>>>,
}

impl MockSts {
    pub async fn start(
        path: &str,
        reply: impl Fn(&Form, usize) -> (u16, String) + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}{path}", listener.local_addr().unwrap())).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let reply = Arc::new(reply);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let log = Arc::clone(&log);
                let reply = Arc::clone(&reply);
                tokio::spawn(async move {
                    let form = read_form(&mut stream).await;
                    let n = {
                        let mut log = log.lock().unwrap();
                        log.push(form.clone());
                        log.len()
                    };
                    let (status, body) = reply(&form, n);
                    let head = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: text/xml\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(head.as_bytes()).await.unwrap();
                    stream.write_all(body.as_bytes()).await.unwrap();
                });
            }
        });
        Self { url, seen }
    }

    pub fn calls(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    pub fn form(&self, i: usize) -> Form {
        self.seen.lock().unwrap()[i].clone()
    }
}

async fn read_form(stream: &mut tokio::net::TcpStream) -> Form {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let (head_end, length) = loop {
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "client closed early");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
            assert!(head.starts_with("post "), "{head}");
            assert!(!head.contains("\naccept: application/json"), "{head}");
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .unwrap()
                .trim()
                .parse::<usize>()
                .unwrap();
            break (i + 4, length);
        }
    };
    while buf.len() < head_end + length {
        let n = stream.read(&mut chunk).await.unwrap();
        buf.extend_from_slice(&chunk[..n]);
    }
    url::form_urlencoded::parse(&buf[head_end..head_end + length])
        .into_owned()
        .collect()
}

/// AWS's documented `AssumeRoleWithWebIdentity` reply, with fake values.
pub(crate) fn aws_reply(n: usize) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <SubjectFromWebIdentityToken>latch:hub-1:grant:s3-reports</SubjectFromWebIdentityToken>
    <Audience>sts.amazonaws.com</Audience>
    <AssumedRoleUser>
      <Arn>arn:aws:sts::123456789012:assumed-role/reports-reader/session</Arn>
      <AssumedRoleId>AROACLKWSDQRAOEXAMPLE:session</AssumedRoleId>
    </AssumedRoleUser>
    <Credentials>
      <SessionToken>FAKE+session/token=={n}</SessionToken>
      <SecretAccessKey>fakeSecret&amp;{n}</SecretAccessKey>
      <Expiration>2026-12-20T12:15:00Z</Expiration>
      <AccessKeyId>ASIAFAKE{n}</AccessKeyId>
    </Credentials>
    <SourceIdentity>latch</SourceIdentity>
    <Provider>issuer.example.com/latch</Provider>
  </AssumeRoleWithWebIdentityResult>
  <ResponseMetadata>
    <RequestId>ad4156e9-bce1-11e2-82e6-6b6efEXAMPLE</RequestId>
  </ResponseMetadata>
</AssumeRoleWithWebIdentityResponse>
"#
    )
}

/// Secret and session token `aws_reply(n)` issued for `ASIAFAKE{n}`.
pub(crate) fn aws_keys(akid: &str) -> Option<(String, String)> {
    let n = akid.strip_prefix("ASIAFAKE")?;
    Some((
        format!("fakeSecret&{n}"),
        format!("FAKE+session/token=={n}"),
    ))
}
