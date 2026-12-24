//! `lease.sock` (SEAM C1, the direct path): where a browser adapter that its agent started
//! itself asks for a lease. It names the agent, and only a grant the person made direct covers
//! it. Agents of one OS user can name each other: the name attributes, it does not separate.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{RwLock, watch};

use crate::provider::lease_wire::{Asker, answer};
use crate::provider::leases::LeaseIssuer;

/// How long a caller may take over its one request.
const WAIT: Duration = Duration::from_secs(30);

/// The socket, and the OS user that owns it: the only one it answers.
pub(super) struct Listener(UnixListener, u32);

/// Binds `path`. Without it adapters get no lease, and everything else still runs.
pub(super) fn bind(path: &Path) -> Option<Listener> {
    let bound = super::bind_private_socket(path).and_then(|listener| {
        let owner = path.metadata().map_err(|e| e.to_string())?.uid();
        Ok(Listener(listener, owner))
    });
    bound
        .map_err(|e| eprintln!("warning: browser adapters cannot ask for a lease: {e}"))
        .ok()
}

/// Answers each connection until `stop`. A reply being written holds `replies`.
pub(super) async fn serve(
    Listener(listener, owner): Listener,
    issuer: Arc<LeaseIssuer>,
    mut stop: watch::Receiver<bool>,
    replies: Arc<RwLock<()>>,
) {
    loop {
        let accepted = tokio::select! {
            _ = stop.changed() => return,
            accepted = listener.accept() => accepted,
        };
        let Ok((stream, _)) = accepted else {
            continue;
        };
        let (issuer, replying) = (Arc::clone(&issuer), Arc::clone(&replies).try_read_owned());
        tokio::spawn(async move {
            let _replying = replying;
            answer_user(stream, owner, issuer, WAIT).await;
        });
    }
}

/// Answers one request from a process of the OS user `owner`, and hangs up on any other.
async fn answer_user(stream: UnixStream, owner: u32, issuer: Arc<LeaseIssuer>, wait: Duration) {
    if stream.peer_cred().is_ok_and(|peer| peer.uid() == owner) {
        let asker = Arc::new(Asker::Direct(issuer));
        let _ = tokio::time::timeout(wait, answer(stream, asker)).await;
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::custody::crypto::MasterKey;
    use crate::provider::ProviderKey;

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
