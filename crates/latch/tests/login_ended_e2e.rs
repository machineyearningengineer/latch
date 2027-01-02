//! A login that only a new sign-in helps is told on the paired phone, once, by the machine that
//! holds it. The machines, their `ssh`, the provider, the phone and its push service are
//! stand-ins: nothing here signs in for real or opens a browser.
#![allow(clippy::unwrap_used)]

#[path = "support/home.rs"]
mod support;

#[path = "support/inbox.rs"]
mod phone;

#[path = "support/push.rs"]
mod push;

use std::sync::atomic::Ordering;
use std::time::Duration;

use aws_lc_rs::agreement::{ECDH_P256, PrivateKey};
use base64::Engine as _;
use latch::pipe::tunnel::HubH2Client;
use serde_json::{Value, json};
use support::{Agent, Net};

const AUTH: [u8; 16] = [4; 16];

/// `home`'s paired phone, with notifications on.
struct Phone {
    inbox: phone::Hub,
    device: phone::Device,
    pem: String,
    key: PrivateKey,
    pushes: tokio::sync::mpsc::UnboundedReceiver<push::Pushed>,
}

impl Phone {
    async fn paired(net: &Net) -> Self {
        let (origin, pem) = net.inbox_over_tls().await;
        let mut inbox = phone::Hub {
            _dir: tempfile::tempdir().unwrap(),
            home: net.root.join("home/s"),
            client: HubH2Client::connect(&origin, Some(pem.as_bytes()))
                .await
                .unwrap(),
            origin,
            _child: tokio::process::Command::new("/usr/bin/true")
                .spawn()
                .unwrap(),
        };
        let said = net.ok("home", &["inbox", "pair"]);
        let code = said.split("Code: ").nth(1).unwrap();
        let code: String = code.chars().take(7).filter(char::is_ascii_digit).collect();
        let key = phone::SigningKey::from_bytes(&[1; 32]);
        let kid = phone::pair(&mut inbox, &code, &key, phone::Finish::Honest).await;
        let kid = kid.unwrap();
        let (service, pushes) = push::push_service(std::sync::Arc::default()).await;
        let mut phone = Self {
            inbox,
            device: phone::Device { key, kid },
            pem,
            key: PrivateKey::generate(&ECDH_P256).unwrap(),
            pushes,
        };
        let public = phone.key.compute_public_key().unwrap();
        let subscribe = json!({"type": "subscribe", "endpoint": format!("{service}/sub/1"),
            "p256dh": phone::B64.encode(public.as_ref()), "auth": phone::B64.encode(AUTH)});
        let (status, said) = phone::api(&mut phone.inbox, &phone.device, subscribe).await;
        assert_eq!(status, 200, "{said}");
        phone
    }

    /// What the page shows of ended logins.
    async fn logins(&mut self) -> Vec<Value> {
        let list = json!({"type": "list"});
        let (status, listed) = phone::api(&mut self.inbox, &self.device, list).await;
        assert_eq!(status, 200, "{listed}");
        // What a page from before this knows is as it was, so it shows no request to approve.
        assert_eq!(
            (&listed["items"], &listed["browser"]),
            (&json!([]), &json!([]))
        );
        listed["logins"].as_array().unwrap().clone()
    }

    /// The one ended login, which the next push names and nothing else.
    async fn told(&mut self) -> Value {
        let pushed = push::next_push(&mut self.pushes).await;
        assert_eq!(push::header(&pushed, "ttl"), "86400");
        let logins = self.logins().await;
        assert_eq!(logins.len(), 1, "{logins:?}");
        let plain = push::open_push(&self.key, &AUTH, &pushed.body);
        let plain: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(plain, json!({"item": logins[0]["id"]}));
        // The service worker of any version takes only such an ID.
        let id = logins[0]["id"].as_str().unwrap();
        assert!(id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        logins[0].clone()
    }

    async fn no_push(&mut self) {
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert!(self.pushes.try_recv().is_err(), "a push too many");
    }

    async fn reconnect(&mut self) {
        let client = HubH2Client::connect(&self.inbox.origin, Some(self.pem.as_bytes()));
        self.inbox.client = client.await.unwrap();
    }
}

/// The provider stops taking the access token, so the next call has to renew the login.
fn expire(net: &Net) {
    net.mail.taken.fetch_add(100, Ordering::SeqCst);
}

fn said() -> String {
    let name = rustix::system::uname();
    format!(
        "The login for 'mail' on {} was not renewed: the provider refused the refresh: HTTP 400, invalid_grant.",
        name.nodename().to_string_lossy()
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ended_login_is_told_once_until_someone_signs_in() {
    let net = Net::new();
    net.machine("home");
    net.with_logins("home");
    net.machine("away");
    net.ok("away", &["home", "me@home"]);
    let mut phone = Phone::paired(&net).await;
    let mut agent = Agent::start(&net, "away");

    // No answer worth the name from the provider: the login may be good.
    expire(&net);
    net.mail.down.store(true, Ordering::SeqCst);
    let reply = agent.call("send_mail").to_string();
    assert!(reply.contains("HTTP 503"), "{reply}");
    phone.no_push().await;
    assert_eq!(phone.logins().await, [] as [Value; 0]);

    // It ended. The agent, on another machine, tries again and again, and so does a process here.
    net.mail.down.store(false, Ordering::SeqCst);
    net.sign_in("home", "rt-hush-revoked");
    expire(&net);
    let reply = agent.call("send_mail").to_string();
    assert!(reply.contains("latch login mail"), "{reply}");
    let login = phone.told().await;
    assert_eq!(login["text"], said());
    assert_eq!(login["command"], "latch login mail");
    assert!(!login.to_string().contains("hush"), "{login}");
    for _ in 0..10 {
        agent.call("send_mail");
    }
    net.fails("home", &["mcp", "call", "mail.send"]);
    // Nor does the provider being down for a while make the login good.
    net.mail.down.store(true, Ordering::SeqCst);
    agent.call("send_mail");
    net.mail.down.store(false, Ordering::SeqCst);
    phone.no_push().await;
    assert_eq!(phone.logins().await, std::slice::from_ref(&login));
    let doctor = net.latch("home", &["doctor"]).1;
    assert!(
        doctor.contains("HTTP 400, invalid_grant (run: latch login mail)"),
        "{doctor}"
    );

    // Signed in again, there is nothing to tell. When that login ends too, it is another.
    net.sign_in("home", "rt-hush-revoked-too");
    assert_eq!(phone.logins().await, [] as [Value; 0]);
    expire(&net);
    agent.call("send_mail");
    assert_ne!(phone.told().await["id"], login["id"]);
    net.ok("home", &["revoke", "mail"]);
    assert_eq!(phone.logins().await, [] as [Value; 0]);
    phone.no_push().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_without_a_refresh_token_is_told_only_once_its_time_is_up() {
    let net = Net::new();
    net.machine("home");
    net.with_logins("home");
    let mut phone = Phone::paired(&net).await;
    let mut agent = Agent::start(&net, "home");

    // The server turns this call down, and perhaps no other: the provider was not asked.
    net.sign_in("home", "");
    expire(&net);
    let reply = agent.call("send_mail").to_string();
    assert!(reply.contains("latch login mail"), "{reply}");
    phone.no_push().await;
    assert_eq!(phone.logins().await, [] as [Value; 0]);
    let doctor = net.latch("home", &["doctor"]).1;
    assert!(
        doctor.contains("no refresh token (if this goes on, run: latch login mail)"),
        "{doctor}"
    );

    // Every other call still works with it.
    net.mail.taken.fetch_sub(100, Ordering::SeqCst);
    let reply = agent.call("send_mail").to_string();
    assert!(!reply.contains("latch login"), "{reply}");
    assert_eq!(phone.logins().await, [] as [Value; 0]);

    net.sign_in_for("home", "", 0);
    agent.call("send_mail");
    let text = phone.told().await["text"].to_string();
    assert!(text.contains("no refresh token"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_that_ended_without_a_daemon_is_told_once_one_starts() {
    let net = Net::new();
    net.machine("home");
    net.with_logins("home");
    let mut phone = Phone::paired(&net).await;
    net.ok("home", &["up", "--stop"]);
    net.sign_in("home", "rt-hush-revoked");
    expire(&net);
    for _ in 0..2 {
        let said = net.fails("home", &["mcp", "call", "mail.send"]);
        assert!(said.contains("latch login mail"), "{said}");
    }
    assert!(
        !net.paths("home").ctl_sock.exists(),
        "no daemon was started"
    );
    phone.no_push().await;

    net.ok("home", &["up"]);
    phone.reconnect().await;
    assert_eq!(phone.told().await["text"], said());
    net.ok("home", &["up", "--stop"]);
    net.ok("home", &["up"]);
    phone.reconnect().await;
    phone.no_push().await;
    assert_eq!(phone.logins().await.len(), 1);

    // Nobody need sign in to a route that is gone.
    let config = net.paths("home").config_file;
    let with = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, with.replace("[routes.mail]", "[routes.other]")).unwrap();
    assert_eq!(phone.logins().await, [] as [Value; 0]);
}
