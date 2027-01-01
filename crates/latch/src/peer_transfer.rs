//! Ephemeral one-shot SPAKE2+ peer transfer (`latch send` / `latch receive <code>@<host:port>`).
//!
//! Uses Ristretto255 SPAKE2+ mutual key confirmation + ChaCha20-Poly1305 AEAD keyed directly by
//! the confirmed PAKE session key, with strict 5-attempt rate limiting. Zero cloud relay, zero
//! persistent listening port.
//!
//! With `--move-oauth` the receiver names itself as it confirms the code, and answers with what it
//! decided about each token (`custody/moving.rs`). An older one does neither, and gets no token.

use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use latch_kernel::brand::APP_NAME;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::config::StatePaths;
use crate::custody::crypto::MasterKey;
use crate::custody::moving::{Decisions, Moving, failed};
use crate::custody::oauth::now_unix_ms;
use crate::hub::spake2::{
    MAX_PAIRING_ATTEMPTS, SpakeClient, SpakeVerifier, generate_pairing_code,
    normalize_pairing_code, parse_pair_target,
};
use crate::local_clone::{
    Admit, ExportTo, LocalCloneBundle, LocalExportOptions, LocalExportReport, LocalRestoreReport,
    PreparedBundle, count_routes_in_toml, decide_local_bundle, exported_config,
    prepare_local_bundle,
};
use crate::store::Store;
use crate::store::custody_moves::Destination;

const NONCE_LEN: usize = 12;
const PEER_CONTEXT: &[u8] = b"latch-local-peer-transfer-v1";
const HELLO_AAD: &[u8] = b"latch-local-peer-transfer-v1/hello";
const ACK_AAD: &[u8] = b"latch-local-peer-transfer-v1/ack";
/// How long either side waits for the other to read or write one line.
const PEER_WAIT: Duration = Duration::from_secs(30);
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ACK_BYTES: usize = 64 * 1024;

/// Active one-shot SPAKE2+ peer transfer sender handle.
pub struct PeerTransferHandle {
    pub addr: SocketAddr,
    pub code: String,
    pub result_rx: oneshot::Receiver<Result<LocalExportReport, String>>,
}

#[derive(Serialize, Deserialize)]
struct PeerStartMsg {
    share_a_b64: String,
}

#[derive(Serialize, Deserialize)]
struct PeerChallengeMsg {
    share_b_b64: String,
    confirm_b_b64: String,
}

#[derive(Serialize, Deserialize)]
struct PeerConfirmMsg {
    confirm_a_b64: String,
    /// A sealed [`Hello`]. An older receiver has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hello: Option<PeerBundleMsg>,
}

/// Which laptop receives, so a repeated transfer goes to the same one.
#[derive(Serialize, Deserialize)]
struct Hello {
    machine_id: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PeerBundleMsg {
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct PeerAckMsg {
    ok: bool,
    /// The sealed [`Decisions`] about the tokens in the bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decided: Option<PeerBundleMsg>,
}

fn seal<T: Serialize>(key: &[u8; 32], aad: &[u8], value: &T) -> Result<PeerBundleMsg, String> {
    let plaintext =
        Zeroizing::new(serde_json::to_vec(value).map_err(|e| format!("encode failed: {e}"))?);
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|e| format!("nonce rng failed: {e}"))?;
    let cipher =
        ChaCha20Poly1305::new_from_slice(key).map_err(|_| "invalid session key".to_owned())?;
    let payload = Payload {
        msg: &plaintext,
        aad,
    };
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), payload)
        .map_err(|_| "peer bundle encryption failed".to_owned())?;
    Ok(PeerBundleMsg {
        nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
        ciphertext_b64: URL_SAFE_NO_PAD.encode(&ciphertext),
    })
}

fn unseal<T: DeserializeOwned>(
    key: &[u8; 32],
    aad: &[u8],
    sealed: &PeerBundleMsg,
) -> Result<T, String> {
    let nonce: [u8; NONCE_LEN] = URL_SAFE_NO_PAD
        .decode(&sealed.nonce_b64)
        .map_err(|_| "invalid nonce".to_owned())?
        .try_into()
        .map_err(|_| "nonce must be 12 bytes".to_owned())?;
    let ciphertext = URL_SAFE_NO_PAD
        .decode(&sealed.ciphertext_b64)
        .map_err(|_| "invalid ciphertext".to_owned())?;
    let cipher =
        ChaCha20Poly1305::new_from_slice(key).map_err(|_| "invalid session key".to_owned())?;
    let payload = Payload {
        msg: &ciphertext,
        aad,
    };
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), payload)
        .map_err(|_| "bundle decryption failed (tampered payload)".to_owned())?;
    let plaintext = Zeroizing::new(plaintext);
    serde_json::from_slice(&plaintext).map_err(|e| format!("corrupted bundle JSON: {e}"))
}

/// Starts a one-shot ephemeral SPAKE2+ peer transfer listener (self-destructs on transfer,
/// 5 failed guesses, or `ttl` expiration).
pub async fn start_peer_transfer_server(
    paths: StatePaths,
    master_key: MasterKey,
    bind_addr: SocketAddr,
    ttl: Duration,
    opts: LocalExportOptions,
    code_override: Option<&str>,
) -> Result<PeerTransferHandle, String> {
    // The bundle itself is read once a receiver has paired. What can't be sent fails now.
    exported_config(&paths, &opts)?;
    let code = match code_override {
        Some(c) => normalize_pairing_code(c).map_err(|e| e.to_string())?,
        None => generate_pairing_code().map_err(|e| e.to_string())?,
    };
    let (_, _, verifier) = SpakeVerifier::from_code(&code, PEER_CONTEXT);

    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed binding peer transfer on {bind_addr}: {e}"))?;
    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (tx, rx) = oneshot::channel();

    tokio::spawn(async move {
        let res = run_peer_sender_loop(listener, verifier, paths, master_key, opts, ttl).await;
        let _ = tx.send(res);
    });

    Ok(PeerTransferHandle {
        addr: local_addr,
        code,
        result_rx: rx,
    })
}

async fn run_peer_sender_loop(
    listener: TcpListener,
    verifier: SpakeVerifier,
    paths: StatePaths,
    master_key: MasterKey,
    opts: LocalExportOptions,
    ttl: Duration,
) -> Result<LocalExportReport, String> {
    let deadline = tokio::time::Instant::now() + ttl;
    let mut attempts: u32 = 0;

    loop {
        if attempts >= MAX_PAIRING_ATTEMPTS {
            return Err("too many failed transfer attempts; listener closed".to_owned());
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err("peer transfer timed out before a receiver connected".to_owned());
        }

        let accepted = tokio::time::timeout(remaining, listener.accept()).await;
        let Ok(Ok((mut stream, _peer))) = accepted else {
            return Err("peer transfer timed out before a receiver connected".to_owned());
        };

        let mut reader = BufReader::new(&mut stream);
        let Ok(start_line) = read_bounded_line(&mut reader, 16 * 1024).await else {
            attempts += 1;
            continue;
        };
        let Ok(start_msg) = serde_json::from_str::<PeerStartMsg>(&start_line) else {
            attempts += 1;
            continue;
        };
        let Ok(share_a_vec) = URL_SAFE_NO_PAD.decode(&start_msg.share_a_b64) else {
            attempts += 1;
            continue;
        };
        let Ok(share_a): Result<[u8; 32], _> = share_a_vec.try_into() else {
            attempts += 1;
            continue;
        };

        let Ok((share_b, session)) =
            crate::hub::spake2::respond_spake_once(&verifier, PEER_CONTEXT, &share_a)
        else {
            attempts += 1;
            continue;
        };

        let challenge = PeerChallengeMsg {
            share_b_b64: URL_SAFE_NO_PAD.encode(share_b),
            confirm_b_b64: URL_SAFE_NO_PAD.encode(session.confirm_b),
        };
        if write_json_line(reader.get_mut(), &challenge).await.is_err() {
            attempts += 1;
            continue;
        }

        let Ok(confirm_line) = read_bounded_line(&mut reader, 16 * 1024).await else {
            attempts += 1;
            continue;
        };
        let Ok(confirm_msg) = serde_json::from_str::<PeerConfirmMsg>(&confirm_line) else {
            attempts += 1;
            continue;
        };
        let Ok(confirm_a_vec) = URL_SAFE_NO_PAD.decode(&confirm_msg.confirm_a_b64) else {
            attempts += 1;
            continue;
        };
        let Ok(confirm_a): Result<[u8; 32], _> = confirm_a_vec.try_into() else {
            attempts += 1;
            continue;
        };
        if !crate::hub::spake2::ct_eq_32(&session.confirm_a, &confirm_a) {
            attempts += 1;
            continue;
        }

        let key = &session.session_key;
        let hello = confirm_msg.hello.as_ref();
        let hello = hello.and_then(|h| unseal::<Hello>(key, HELLO_AAD, h).ok());
        let receiver = hello.map(|h| Destination {
            id: h.machine_id,
            hub_alias: None,
        });
        let too_old = format!(
            "the other machine runs an older {APP_NAME}, which can't take a login safely. Update {APP_NAME} there, then send again"
        );
        let receiver = ExportTo::Peer(receiver.as_ref().ok_or(too_old.as_str()));
        let offer = Offer::prepare(&paths, &master_key, &opts, key, receiver).await?;
        let ack = async {
            write_json_line(reader.get_mut(), &offer.sealed)
                .await
                .map_err(|e| format!("failed sending encrypted bundle: {e}"))?;
            let ack_line = read_bounded_line(&mut reader, MAX_ACK_BYTES)
                .await
                .map_err(|e| format!("receiver did not acknowledge transfer: {e}"))?;
            serde_json::from_str(&ack_line).map_err(|e| format!("invalid receiver ack: {e}"))
        }
        .await;
        return offer.settle(&paths, ack);
    }
}

/// A bundle sealed for the receiver, and the tokens in it: locked until it is settled, and held
/// if it never is.
pub(crate) struct Offer {
    pub(crate) sealed: PeerBundleMsg,
    key: Zeroizing<[u8; 32]>,
    prepared: PreparedBundle,
    moving: Moving,
}

impl Offer {
    pub(crate) async fn prepare(
        paths: &StatePaths,
        master_key: &MasterKey,
        opts: &LocalExportOptions,
        key: &[u8; 32],
        to: ExportTo<'_>,
    ) -> Result<Self, String> {
        let (prepared, moving) = prepare_local_bundle(paths, master_key, opts, to).await?;
        match seal(key, PEER_CONTEXT, &prepared.bundle) {
            Ok(sealed) => Ok(Self {
                sealed,
                key: Zeroizing::new(*key),
                prepared,
                moving,
            }),
            Err(e) => {
                let unsent = moving.unsent();
                let (moved, not_moved) = moving.settle(paths, &unsent);
                Err(failed(&e, &moved, &not_moved))
            }
        }
    }

    /// Ends the offer by the receiver's answer, or by why there is none.
    pub(crate) fn settle(
        self,
        paths: &StatePaths,
        ack: Result<PeerAckMsg, String>,
    ) -> Result<LocalExportReport, String> {
        // Only what the receiver sealed counts for the tokens.
        let decisions = ack.as_ref().ok().and_then(|ack| {
            let decided = ack.decided.as_ref()?;
            unseal::<Decisions>(&self.key, ACK_AAD, decided).ok()
        });
        let decisions = decisions.unwrap_or_default();
        let (oauth_moved, oauth_not_moved) = self.moving.settle(paths, &decisions);
        match ack {
            Ok(ack) if ack.ok => {}
            Ok(_) => {
                let rejected = "receiver rejected transferred bundle";
                return Err(failed(rejected, &oauth_moved, &oauth_not_moved));
            }
            Err(e) => return Err(failed(&e, &oauth_moved, &oauth_not_moved)),
        }
        let bundle = &self.prepared.bundle;
        Ok(LocalExportReport {
            routes_exported: count_routes_in_toml(&bundle.config_toml),
            static_keys_exported: bundle.static_secrets.len(),
            oauth_moved,
            oauth_not_moved,
            oauth_skipped: self.prepared.oauth_skipped,
            keys_skipped: self.prepared.keys_skipped,
            presets_exported: bundle.presets.len(),
            bytes: self.sealed.ciphertext_b64.len() * 3 / 4,
        })
    }
}

/// Connects to an ephemeral `latch send` peer via `<code>@<host:port>`, verifies SPAKE2+,
/// decrypts the bundle, and re-seals all secrets under `target_paths`'s own master key.
pub async fn receive_peer_transfer(
    target: &str,
    target_paths: &StatePaths,
    target_master_key: &MasterKey,
    replace_config: bool,
) -> Result<LocalRestoreReport, String> {
    let (code, host_port) = parse_pair_target(target).ok_or_else(|| {
        "invalid target (expected <code>@<host:port>, e.g. 482-910@192.168.1.5:54321)".to_owned()
    })?;

    let (client, share_a) = SpakeClient::start(&code, PEER_CONTEXT).map_err(|e| e.to_string())?;
    let mut stream = TcpStream::connect(&host_port)
        .await
        .map_err(|e| format!("failed connecting to {host_port}: {e}"))?;
    let mut reader = BufReader::new(&mut stream);

    write_json_line(
        reader.get_mut(),
        &PeerStartMsg {
            share_a_b64: URL_SAFE_NO_PAD.encode(share_a),
        },
    )
    .await
    .map_err(|e| format!("failed sending SPAKE2 start: {e}"))?;

    let challenge_line = read_bounded_line(&mut reader, 16 * 1024)
        .await
        .map_err(|e| format!("failed reading peer challenge: {e}"))?;
    let challenge: PeerChallengeMsg = serde_json::from_str(&challenge_line)
        .map_err(|e| format!("invalid peer challenge: {e}"))?;
    let share_b: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&challenge.share_b_b64)
        .map_err(|_| "invalid share_b".to_owned())?
        .try_into()
        .map_err(|_| "share_b must be 32 bytes".to_owned())?;
    let confirm_b: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&challenge.confirm_b_b64)
        .map_err(|_| "invalid confirm_b".to_owned())?
        .try_into()
        .map_err(|_| "confirm_b must be 32 bytes".to_owned())?;

    let session = client
        .finish(&share_b, &confirm_b)
        .map_err(|_| "wrong transfer code (SPAKE2+ verification failed)".to_owned())?;

    target_paths.ensure_dirs().map_err(|e| e.to_string())?;
    let machine_id = Store::open(&target_paths.db_file)
        .and_then(|store| store.machine_id())
        .map_err(|e| e.to_string())?;
    let key = &session.session_key;
    let hello = seal(key, HELLO_AAD, &Hello { machine_id })?;
    write_json_line(
        reader.get_mut(),
        &PeerConfirmMsg {
            confirm_a_b64: URL_SAFE_NO_PAD.encode(session.confirm_a),
            hello: Some(hello),
        },
    )
    .await
    .map_err(|e| format!("failed sending SPAKE2 confirm: {e}"))?;

    let bundle_line = read_bounded_line(&mut reader, MAX_LINE_BYTES)
        .await
        .map_err(|e| format!("failed receiving encrypted bundle: {e}"))?;
    let bundle_msg: PeerBundleMsg =
        serde_json::from_str(&bundle_line).map_err(|e| format!("invalid bundle envelope: {e}"))?;
    let (applied, ack) = take(
        target_paths,
        target_master_key,
        key,
        &bundle_msg,
        replace_config,
        None,
    )?;
    let _ = write_json_line(reader.get_mut(), &ack).await;
    applied
}

/// Stores a sealed bundle under this machine's key. Returns what came of it, and the answer the
/// sender settles its tokens by. An error is from before anything was decided.
pub(crate) fn take(
    target_paths: &StatePaths,
    target_master_key: &MasterKey,
    key: &[u8; 32],
    sealed: &PeerBundleMsg,
    replace_config: bool,
    admit: Option<&dyn Admit>,
) -> Result<(Result<LocalRestoreReport, String>, PeerAckMsg), String> {
    let mut bundle = open_bundle(key, sealed)?;

    // An older sender names no transfer. Refusing its tokens, and saying so, makes it keep them.
    let mut refused = Vec::new();
    bundle.oauth_secrets.retain(|entry| {
        let named = bundle.transfers.contains_key(&entry.route_key);
        if !named {
            refused.push(entry.route_key.clone());
        }
        named
    });
    let transfers: Vec<_> = bundle.transfers.values().copied().collect();
    let applied = decide_local_bundle(
        target_paths,
        target_master_key,
        &bundle,
        replace_config,
        admit,
    );
    let (applied, decisions) = match applied {
        Ok((mut report, decisions)) => {
            report.oauth_refused = refused;
            (Ok(report), Some(decisions))
        }
        Err(e) => {
            // The sender gets its tokens back. Without this it holds them until it asks again.
            let decided = Store::open(&target_paths.db_file)
                .and_then(|mut store| store.refuse(&transfers, now_unix_ms()));
            let decided = decided.ok().map(|d| transfers.into_iter().zip(d).collect());
            (Err(e), decided)
        }
    };
    let ok = applied.as_ref().is_ok_and(|r| r.oauth_refused.is_empty());
    Ok((applied, acknowledge(key, ok, decisions)))
}

pub(crate) fn open_bundle(
    key: &[u8; 32],
    sealed: &PeerBundleMsg,
) -> Result<LocalCloneBundle, String> {
    unseal(key, PEER_CONTEXT, sealed)
}

/// The answer a sender settles its tokens by. Without decisions it goes on holding them.
pub(crate) fn acknowledge(key: &[u8; 32], ok: bool, decided: Option<Decisions>) -> PeerAckMsg {
    let decided = decided.and_then(|d| seal(key, ACK_AAD, &d).ok());
    PeerAckMsg { ok, decided }
}

async fn write_json_line<T: Serialize>(stream: &mut TcpStream, msg: &T) -> Result<(), String> {
    let mut bytes = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    // Bounded, as a token being sent can't be refreshed until this ends.
    let write = async {
        stream.write_all(&bytes).await?;
        stream.flush().await
    };
    tokio::time::timeout(PEER_WAIT, write)
        .await
        .map_err(|_| "peer write timeout".to_owned())?
        .map_err(|e| e.to_string())
}

async fn read_bounded_line(
    reader: &mut BufReader<&mut TcpStream>,
    limit: usize,
) -> Result<String, String> {
    let mut line = String::new();
    let n = tokio::time::timeout(PEER_WAIT, reader.read_line(&mut line))
        .await
        .map_err(|_| "peer read timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("peer closed connection".to_owned());
    }
    if line.len() > limit {
        return Err("peer frame exceeds size limit".to_owned());
    }
    Ok(line)
}

#[cfg(test)]
#[path = "peer_transfer_tests.rs"]
mod tests;
