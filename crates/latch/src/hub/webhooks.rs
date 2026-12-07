//! Inbound HMAC-SHA256 signed webhook verifier and `events/subscribe` SSE event bus.

use std::collections::VecDeque;
use std::sync::Mutex;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::custody::oauth::now_unix_ms;
use crate::hub::config::HubWebhookConfig;

type HmacSha256 = Hmac<Sha256>;

const MAX_RECENT_WEBHOOK_EVENTS: usize = 256;

/// Errors returned when validating an inbound signed webhook.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WebhookError {
    #[error("unknown webhook route '{0}'")]
    UnknownWebhook(String),
    #[error("webhook secret is not configured")]
    MissingSecret,
    #[error("missing or malformed webhook signature header")]
    MissingSignature,
    #[error("webhook HMAC-SHA256 signature verification failed")]
    InvalidSignature,
}

/// Verified event published onto the Hub `events/subscribe` bus.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubEvent {
    pub id: String,
    pub topic: String,
    pub source: String,
    pub timestamp_ms: i64,
    pub payload: serde_json::Value,
}

/// Bounded in-memory event bus bridging verified inbound webhooks to SSE subscribers.
pub struct HubEventBus {
    tx: broadcast::Sender<HubEvent>,
    recent: Mutex<VecDeque<HubEvent>>,
}

impl Default for HubEventBus {
    fn default() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            tx,
            recent: Mutex::new(VecDeque::with_capacity(MAX_RECENT_WEBHOOK_EVENTS)),
        }
    }
}

impl HubEventBus {
    /// Publishes an event to the ring buffer and all live subscribers.
    pub fn publish(&self, topic: &str, source: &str, payload: serde_json::Value) -> HubEvent {
        let ev = HubEvent {
            id: Uuid::now_v7().to_string(),
            topic: topic.to_owned(),
            source: source.to_owned(),
            timestamp_ms: now_unix_ms(),
            payload,
        };
        let mut ring = self
            .recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if ring.len() >= MAX_RECENT_WEBHOOK_EVENTS {
            ring.pop_front();
        }
        ring.push_back(ev.clone());
        drop(ring);
        let _ = self.tx.send(ev.clone());
        ev
    }

    /// Subscribes to live published events.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<HubEvent> {
        self.tx.subscribe()
    }

    /// Lists recent events optionally filtered by `topic`.
    #[must_use]
    pub fn list_recent(&self, topic_filter: Option<&str>, limit: usize) -> Vec<HubEvent> {
        let ring = self
            .recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ring.iter()
            .rev()
            .filter(|e| topic_filter.is_none_or(|t| e.topic == t))
            .take(limit)
            .cloned()
            .collect()
    }
}

/// Computes `sha256=<hex>` HMAC-SHA256 webhook signature (used by callers/tests).
#[must_use]
pub fn sign_webhook_body(secret: &[u8], body: &[u8]) -> String {
    let mut mac = match HmacSha256::new_from_slice(secret) {
        Ok(m) => m,
        Err(_) => return String::new(),
    };
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(7 + bytes.len() * 2);
    hex.push_str("sha256=");
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Verifies an inbound webhook payload against `cfg`'s HMAC-SHA256 secret (constant-time).
pub fn verify_webhook_signature(
    cfg: &HubWebhookConfig,
    signature_header_value: Option<&str>,
    body: &[u8],
) -> Result<(), WebhookError> {
    let secret = if let Some(env_name) = cfg.secret_env.as_deref()
        && let Ok(val) = std::env::var(env_name)
        && !val.is_empty()
    {
        val
    } else if let Some(inline) = cfg.secret_inline.as_deref()
        && !inline.is_empty()
    {
        inline.to_owned()
    } else {
        return Err(WebhookError::MissingSecret);
    };

    let raw_sig = signature_header_value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(WebhookError::MissingSignature)?;
    let hex_part = raw_sig.strip_prefix("sha256=").unwrap_or(raw_sig);
    let provided = decode_hex(hex_part).ok_or(WebhookError::MissingSignature)?;

    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).map_err(|_| WebhookError::MissingSecret)?;
    mac.update(body);
    mac.verify_slice(&provided)
        .map_err(|_| WebhookError::InvalidSignature)
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_hmac_verifies_and_publishes_to_bus() {
        let cfg = HubWebhookConfig {
            name: "stripe".to_owned(),
            event_topic: "payments.webhook".to_owned(),
            signature_header: "x-hub-signature-256".to_owned(),
            secret_env: None,
            secret_inline: Some("whsec_test_12345".to_owned()),
        };
        let body = br#"{"type":"invoice.paid","id":"evt_1"}"#;
        let sig = sign_webhook_body(b"whsec_test_12345", body);

        assert!(verify_webhook_signature(&cfg, Some(&sig), body).is_ok());
        assert_eq!(
            verify_webhook_signature(&cfg, Some("sha256=deadbeef"), body).unwrap_err(),
            WebhookError::InvalidSignature
        );

        let bus = HubEventBus::default();
        let mut rx = bus.subscribe();
        let ev = bus.publish(
            &cfg.event_topic,
            &cfg.name,
            serde_json::from_slice(body).unwrap(),
        );
        let received = rx.try_recv().unwrap();
        assert_eq!(received.id, ev.id);
        assert_eq!(received.topic, "payments.webhook");
    }
}
