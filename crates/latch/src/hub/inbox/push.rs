//! Web Push to paired devices: VAPID (RFC 8292) and `aes128gcm` message encryption
//! (RFC 8291, RFC 8188).
//!
//! A push only wakes the device. Its payload is the item's ID and nothing else, encrypted to
//! the device; the notification text is fixed in `sw.js`. Opening it shows the inbox, which
//! is the source of truth: a push that is lost, late or repeated changes nothing there, and
//! approving still needs the passkey ceremony.

use std::path::Path;
use std::time::Duration;

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use sha2::Sha256;

use crate::store::inbox::PushSubscription;

/// How long a push service keeps an undelivered push: about a gate's lifetime.
const TTL_SECS: u32 = 600;
/// The same for an ended login, which waits for a person and not for an agent.
const LOGIN_TTL_SECS: u32 = 24 * 60 * 60;
const RECORD_SIZE: u32 = 4096;
const VAPID_FILE: &str = "inbox-vapid.p8";

/// The Hub's VAPID key, created on first use and kept `0600` in the state directory. It
/// only lets the Hub send pushes to devices that subscribed with its public key.
pub(super) struct Vapid {
    key: EcdsaKeyPair,
    /// Keys the `Topic` header, so the push service sees an opaque tag, not the item's ID.
    topic_key: [u8; 32],
}

impl Vapid {
    pub(super) fn load_or_create(state_dir: &Path) -> Result<Self, String> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let path = state_dir.join(VAPID_FILE);
        let pkcs8 = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let doc = EcdsaKeyPair::generate_pkcs8(
                    &ECDSA_P256_SHA256_FIXED_SIGNING,
                    &SystemRandom::new(),
                )
                .map_err(|_| "could not create the push key".to_owned())?;
                let mut file = std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)
                    .map_err(|e| e.to_string())?;
                file.write_all(doc.as_ref()).map_err(|e| e.to_string())?;
                file.sync_all().map_err(|e| e.to_string())?;
                doc.as_ref().to_vec()
            }
            Err(e) => return Err(e.to_string()),
        };
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8)
            .map_err(|_| "the push key is unreadable".to_owned())?;
        let topic_key = blake3::derive_key("latch inbox push topic v1", &pkcs8);
        Ok(Self { key, topic_key })
    }

    /// A stable, opaque collapse tag for `item`: 32 base64url characters.
    fn topic(&self, item: &str) -> String {
        let tag = blake3::keyed_hash(&self.topic_key, item.as_bytes());
        URL_SAFE_NO_PAD.encode(&tag.as_bytes()[..24])
    }

    /// The public key a browser subscribes with (`applicationServerKey`).
    pub(super) fn public_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.key.public_key().as_ref())
    }

    /// `Authorization: vapid t=<JWT>, k=<key>` for `audience`, valid 12 hours.
    fn authorization(
        &self,
        audience: &str,
        subject: &str,
        now_secs: u64,
    ) -> Result<String, String> {
        let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
        let claims =
            serde_json::json!({"aud": audience, "exp": now_secs + 12 * 3600, "sub": subject});
        let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
        let input = format!("{header}.{claims}");
        let sig = self
            .key
            .sign(&SystemRandom::new(), input.as_bytes())
            .map_err(|_| "could not sign the push request".to_owned())?;
        Ok(format!(
            "vapid t={input}.{}, k={}",
            URL_SAFE_NO_PAD.encode(sig.as_ref()),
            self.public_b64()
        ))
    }
}

/// Encrypts `plaintext` to a subscription as one `aes128gcm` record (RFC 8291 section 3).
pub(crate) fn encrypt(p256dh: &[u8], auth: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let ephemeral = EphemeralPrivateKey::generate(&ECDH_P256, &rng).map_err(|_| "ecdh")?;
    let as_public = ephemeral.compute_public_key().map_err(|_| "ecdh")?;
    let as_public = as_public.as_ref().to_vec();
    let peer = UnparsedPublicKey::new(&ECDH_P256, p256dh);
    let ikm = agree_ephemeral(ephemeral, peer, "bad subscription key", |shared| {
        let mut info = b"WebPush: info\0".to_vec();
        info.extend_from_slice(p256dh);
        info.extend_from_slice(&as_public);
        let mut ikm = [0u8; 32];
        Hkdf::<Sha256>::new(Some(auth), shared)
            .expand(&info, &mut ikm)
            .map_err(|_| "hkdf")?;
        Ok(ikm)
    })?;
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    let prk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut cek = [0u8; 16];
    let mut nonce = [0u8; 12];
    prk.expand(b"Content-Encoding: aes128gcm\0", &mut cek)
        .map_err(|_| "hkdf")?;
    prk.expand(b"Content-Encoding: nonce\0", &mut nonce)
        .map_err(|_| "hkdf")?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &cek).map_err(|_| "aead")?);
    let mut record = plaintext.to_vec();
    record.push(2); // last-record delimiter, no padding
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::empty(),
        &mut record,
    )
    .map_err(|_| "aead")?;
    let mut body = salt.to_vec();
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(u8::try_from(as_public.len()).map_err(|_| "key")?);
    body.extend_from_slice(&as_public);
    body.extend_from_slice(&record);
    Ok(body)
}

/// What the push service said.
pub(super) enum Outcome {
    Sent,
    /// The subscription is gone (404 or 410); forget it.
    Gone,
    Failed,
}

/// The browsers' push services. A subscription naming any other host is refused, so a
/// paired device cannot point the Hub's requests somewhere else.
const PUSH_SERVICES: &[&str] = &[
    "web.push.apple.com",
    "fcm.googleapis.com",
    "android.googleapis.com",
    "push.services.mozilla.com",
    "notify.windows.com",
];

fn known_push_service(host: &str) -> bool {
    PUSH_SERVICES.iter().any(|known| {
        host == *known
            || host
                .strip_suffix(known)
                .is_some_and(|rest| rest.ends_with('.'))
    })
}

/// Checks a subscription a device submits. `allow_loopback` (tests only) also admits a push
/// service on this machine.
pub(super) async fn valid_subscription(sub: &PushSubscription, allow_loopback: bool) -> bool {
    let Ok(url) = url::Url::parse(&sub.endpoint) else {
        return false;
    };
    let host = url.host_str().unwrap_or_default();
    let local = allow_loopback && matches!(host, "127.0.0.1" | "localhost" | "[::1]");
    sub.endpoint.len() <= 2048
        && (local || (url.scheme() == "https" && known_push_service(host)))
        && sub.auth.len() == 16
        && super::spake::share(&sub.p256dh).is_ok()
        && url.username().is_empty()
        && url.password().is_none()
        && crate::custody::http::validate_outbound_url(&url, allow_loopback)
            .await
            .is_ok()
}

/// Sends one push carrying only `item`. The inbox keeps the item either way.
/// The connection goes only to the addresses checked here, so a changed DNS answer is never
/// used.
pub(super) async fn send(
    vapid: &Vapid,
    subject: &str,
    sub: &PushSubscription,
    item: &str,
    ttl_secs: u32,
    allow_loopback: bool,
) -> Outcome {
    let Ok(url) = url::Url::parse(&sub.endpoint) else {
        return Outcome::Gone;
    };
    let Some(host) = url.host_str().map(str::to_owned) else {
        return Outcome::Gone;
    };
    let Ok(addrs) = crate::custody::http::resolve_outbound_url(&url, allow_loopback).await else {
        return Outcome::Failed;
    };
    let Ok(client) =
        crate::custody::http::build_pinned_client(Duration::from_secs(10), &host, &addrs)
    else {
        return Outcome::Failed;
    };
    let audience = url.origin().ascii_serialization();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let payload = serde_json::json!({ "item": item }).to_string();
    let (Ok(body), Ok(authorization)) = (
        encrypt(&sub.p256dh, &sub.auth, payload.as_bytes()),
        vapid.authorization(&audience, subject, now),
    ) else {
        return Outcome::Failed;
    };
    let sent = client
        .post(url)
        .header("ttl", ttl_secs.to_string())
        .header("urgency", "high")
        // Lets the push service replace an undelivered push for the same item.
        .header("topic", vapid.topic(item))
        .header("content-encoding", "aes128gcm")
        .header("content-type", "application/octet-stream")
        .header("authorization", authorization)
        .body(body)
        .send()
        .await;
    match sent.map(|r| r.status().as_u16()) {
        Ok(200..=299) => Outcome::Sent,
        Ok(404 | 410) => Outcome::Gone,
        _ => Outcome::Failed,
    }
}

/// Most pushes in flight at once.
const CONCURRENT_PUSHES: usize = 8;

/// Announces each new waiting item once to every subscribed device, at most
/// [`CONCURRENT_PUSHES`] at a time; the next tick waits for this one. A push that fails is not
/// retried, unless it is about an ended login; the item waits in the inbox regardless.
pub(super) async fn announce_new(state: &dyn super::Host) {
    use crate::custody::oauth::now_unix_ms;
    use crate::store::inbox::Cursor;
    use futures_util::StreamExt as _;
    let Ok(store) = super::browser::open(state) else {
        return;
    };
    let now = now_unix_ms();
    let mut fresh = Vec::new();
    let mut after = Cursor::START;
    loop {
        let Ok(page) = store.list_inbox_gates(now, &after, 100) else {
            return;
        };
        let Some(last) = page.last() else { break };
        after = Cursor {
            at_ms: last.expires_at_ms,
            key: last.id.to_vec(),
        };
        for gate in &page {
            let id = crate::gate::format_gate_id(gate.id);
            if store.mark_inbox_notified(&id, now).unwrap_or(false) {
                fresh.push(id);
            }
        }
    }
    let Ok(browser) = store.list_pending_browser_gates(now) else {
        return;
    };
    for id in super::browser::to_announce(browser) {
        if store.mark_inbox_notified(&id, now).unwrap_or(false) {
            fresh.push(id);
        }
    }
    let Ok(subs) = store.list_push_subscriptions() else {
        return;
    };
    // These wait until a device asks for notifications.
    let logins = if subs.is_empty() {
        Vec::new()
    } else {
        super::logins::to_announce(state, &store, now).unwrap_or_default()
    };
    if fresh.is_empty() && logins.is_empty() {
        return;
    }
    let (Some(sender), Ok(subject)) = (super::sender(state), state.origin()) else {
        return;
    };
    let loopback = state.push_loopback();
    let fresh = fresh.into_iter().map(|item| (item, TTL_SECS));
    let logins = logins.into_iter().map(|item| (item, LOGIN_TTL_SECS));
    let jobs: Vec<(String, u32, PushSubscription)> = fresh
        .chain(logins)
        .flat_map(|(item, ttl)| subs.iter().map(move |sub| (item.clone(), ttl, sub.clone())))
        .collect();
    futures_util::stream::iter(jobs)
        .map(|(item, ttl, sub)| {
            let (sender, subject) = (std::sync::Arc::clone(&sender), subject.clone());
            async move {
                let outcome = send(&sender, &subject, &sub, &item, ttl, loopback).await;
                let Ok(store) = crate::store::Store::open(state.db_path()) else {
                    return;
                };
                let _ = match outcome {
                    Outcome::Gone => store.delete_push_subscription(&sub.kid, Some(&sub.endpoint)),
                    Outcome::Sent if ttl == LOGIN_TTL_SECS => store.login_notice_sent(&item),
                    _ => Ok(()),
                };
            }
        })
        .buffer_unordered(CONCURRENT_PUSHES)
        .collect::<Vec<()>>()
        .await;
}

#[cfg(test)]
mod tests {
    use super::known_push_service;

    #[test]
    fn only_browser_push_services_are_known() {
        for host in [
            "web.push.apple.com",
            "fcm.googleapis.com",
            "updates.push.services.mozilla.com",
            "wns2-par02p.notify.windows.com",
        ] {
            assert!(known_push_service(host), "{host}");
        }
        for host in [
            "evilweb.push.apple.com",
            "push.apple.com.evil.test",
            "example.com",
            "notify.windows.com.evil.test",
            "",
        ] {
            assert!(!known_push_service(host), "{host}");
        }
    }
}
