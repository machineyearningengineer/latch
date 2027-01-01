//! The sockets Browser Relay connects to (SEAM C1).
//!
//! `lease.sock` is the direct path: a browser adapter that its agent started itself asks here
//! for a lease. It names the agent, and only a grant the person made direct covers it. Agents of
//! one OS user can name each other: the name attributes, it does not separate.
//!
//! `provider.sock` is where a relay host whose key a person pinned keeps its provider channel.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{RwLock, watch};

use crate::browser::provider::channel::Provider;
use crate::browser::provider::lease_wire::{Asker, answer};
use crate::browser::provider::{ProviderKey, leases::LeaseIssuer};
use crate::config::StatePaths;
use crate::gate::GateBroker;
use crate::process::{bind_private_socket, peer_pid};

/// How long a caller may take over its one lease request.
const WAIT: Duration = Duration::from_secs(30);

/// A socket, and the OS user that owns it: the only one it answers.
struct Listener(UnixListener, u32);

impl Listener {
    /// Binds `path`. Without it Browser Relay cannot connect, and everything else still runs.
    fn bind(path: &Path) -> Option<Self> {
        let bound = bind_private_socket(path).and_then(|listener| {
            let owner = path.metadata().map_err(|e| e.to_string())?.uid();
            Ok(Self(listener, owner))
        });
        bound
            .map_err(|e| eprintln!("warning: Browser Relay cannot connect: {e}"))
            .ok()
    }

    /// The next connection.
    async fn next(this: Option<&Self>) -> (UnixStream, u32) {
        let Some(Self(listener, owner)) = this else {
            return std::future::pending().await;
        };
        loop {
            if let Ok((stream, _)) = listener.accept().await {
                return (stream, *owner);
            }
        }
    }
}

/// Both sockets, bound.
pub(crate) struct Sockets {
    lease: Option<Listener>,
    provider: Option<Listener>,
}

impl Sockets {
    pub(crate) fn bind(paths: &StatePaths) -> Self {
        Self {
            lease: Listener::bind(&paths.lease_sock),
            provider: Listener::bind(&paths.provider_sock),
        }
    }

    /// Answers each connection until `stop`. A lease being written holds `replies`; a provider
    /// channel ends at once, and its relay host connects to the next daemon.
    pub(crate) async fn serve(
        self,
        key: ProviderKey,
        db: std::path::PathBuf,
        gates: GateBroker,
        mut stop: watch::Receiver<bool>,
        replies: Arc<RwLock<()>>,
    ) {
        let issuer = Arc::new(LeaseIssuer::new(db.clone(), key.clone()));
        let provider = Arc::new(Provider::new(db, key));
        loop {
            tokio::select! {
                _ = stop.changed() => return,
                (stream, owner) = Listener::next(self.lease.as_ref()) => {
                    // The agent that started this adapter may not approve what it asks for.
                    if let Some(pid) = peer_pid(&stream) {
                        gates.note_tool_caller(pid);
                    }
                    let issuer = Arc::clone(&issuer);
                    let replying = Arc::clone(&replies).try_read_owned();
                    tokio::spawn(async move {
                        let _replying = replying;
                        answer_user(stream, owner, issuer, WAIT).await;
                    });
                }
                (stream, owner) = Listener::next(self.provider.as_ref()) => {
                    if same_user(&stream, owner) {
                        tokio::spawn(Arc::clone(&provider).serve(stream, stop.clone()));
                    }
                }
            }
        }
    }
}

fn same_user(stream: &UnixStream, owner: u32) -> bool {
    stream.peer_cred().is_ok_and(|peer| peer.uid() == owner)
}

/// Answers one request from a process of the OS user `owner`, and hangs up on any other.
async fn answer_user(stream: UnixStream, owner: u32, issuer: Arc<LeaseIssuer>, wait: Duration) {
    if same_user(&stream, owner) {
        let asker = Arc::new(Asker::Direct(issuer));
        let _ = tokio::time::timeout(wait, answer(stream, asker)).await;
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::custody::crypto::MasterKey;

    /// What a caller hears after sending `line`, when `owner` owns the socket.
    async fn heard(owner: u32, line: &str) -> String {
        let key = ProviderKey::from_master(&MasterKey::generate().unwrap());
        let issuer = Arc::new(LeaseIssuer::new("/dev/null".into(), key));
        let (mut client, server) = UnixStream::pair().unwrap();
        // Its caller may already have been hung up on.
        let _ = client.write_all(line.as_bytes()).await;
        answer_user(server, owner, issuer, Duration::from_millis(200)).await;
        let mut heard = Vec::new();
        let _ = client.read_to_end(&mut heard).await;
        String::from_utf8(heard).unwrap()
    }

    #[tokio::test]
    async fn only_its_own_user_is_answered() {
        let dir = tempfile::tempdir().unwrap();
        let me = dir.path().metadata().unwrap().uid();
        assert!(heard(me, "{}\n").await.contains("schema.invalid"));
        assert_eq!(heard(me + 1, "{}\n").await, "");
    }

    #[tokio::test]
    async fn a_silent_caller_is_hung_up_on() {
        let dir = tempfile::tempdir().unwrap();
        let me = dir.path().metadata().unwrap().uid();
        let end = tokio::time::timeout(Duration::from_secs(10), heard(me, "")).await;
        assert_eq!(end.unwrap(), "");
    }
}
