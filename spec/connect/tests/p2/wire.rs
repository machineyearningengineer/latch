//! What stands between latch and the network in the P2 replay (see
//! `../p2.rs`): an OAuth provider that rotates refresh tokens, and a relay
//! that holds a transfer's request or reply until the trace says.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};

/// How long the driver waits for a step latch must make.
pub(crate) const WAIT: Duration = Duration::from_secs(20);

/// The tokens the provider has issued: `rt-1` first, each refresh the next.
#[derive(Debug, Clone, Default)]
pub(crate) struct Issued {
    pub(crate) newest: i64,
    pub(crate) refused: bool,
}

/// A refresh the provider has decided and not yet answered. Sending answers.
pub(crate) type Held = oneshot::Sender<()>;

pub(crate) struct Provider {
    pub(crate) addr: SocketAddr,
    pub(crate) issued: Arc<Mutex<Issued>>,
    asked: mpsc::UnboundedReceiver<Held>,
}

impl Provider {
    pub(crate) async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issued = Arc::new(Mutex::new(Issued {
            newest: 1,
            refused: false,
        }));
        let (tell, asked) = mpsc::unbounded_channel();
        let state = issued.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                tokio::spawn(answer(sock, state.clone(), tell.clone()));
            }
        });
        Self {
            addr,
            issued,
            asked,
        }
    }

    /// Whether no refresh has reached the provider since the last one taken.
    pub(crate) fn idle(&self) -> bool {
        self.asked.is_empty()
    }

    /// The next refresh to reach the provider, already decided.
    pub(crate) async fn asked(&mut self) -> Held {
        tokio::time::timeout(WAIT, self.asked.recv())
            .await
            .expect("latch asks the provider for a refresh")
            .unwrap()
    }
}

/// One token request: rotates, or refuses a token that is not the newest,
/// at once; answers when told.
async fn answer(
    mut sock: TcpStream,
    issued: Arc<Mutex<Issued>>,
    tell: mpsc::UnboundedSender<Held>,
) {
    let body = read_request(&mut sock).await;
    let form: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    let field = |name: &str| form.iter().find(|(k, _)| k == name).unwrap().1.clone();
    assert_eq!(field("grant_type"), "refresh_token");
    let sent: i64 = field("refresh_token")
        .strip_prefix("rt-")
        .unwrap()
        .parse()
        .unwrap();
    let (status, reply) = {
        let mut issued = issued.lock().unwrap();
        if sent == issued.newest {
            issued.newest += 1;
            let n = issued.newest;
            let reply = format!(
                r#"{{"access_token":"at-{n}","refresh_token":"rt-{n}","expires_in":3600,"token_type":"Bearer"}}"#
            );
            ("200 OK", reply)
        } else {
            issued.refused = true;
            ("400 Bad Request", r#"{"error":"invalid_grant"}"#.to_owned())
        }
    };
    let (go, told) = oneshot::channel();
    tell.send(go).unwrap();
    if told.await.is_err() {
        return;
    }
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reply.len()
    );
    sock.write_all(format!("{head}{reply}").as_bytes())
        .await
        .unwrap();
}

/// The body of one HTTP/1.1 request with a content length.
async fn read_request(sock: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    loop {
        let mut chunk = [0u8; 4096];
        let n = sock.read(&mut chunk).await.unwrap();
        assert!(n > 0, "a whole token request");
        buf.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buf).into_owned();
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let length: usize = head
            .lines()
            .find_map(|l| {
                let (name, value) = l.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse().unwrap())
            })
            .expect("a content length");
        if body.len() >= length {
            return body.to_owned();
        }
    }
}

/// How far the relay lets one connection go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gate {
    /// Nothing passes to the Hub yet. To a laptop, the pairing passes and the bundle does not.
    Shut,
    /// The handshake passes, and the request behind it is held.
    Greet,
    /// All but the answer to it passes.
    Request,
    /// Everything passes.
    Open,
    /// The source's end is closed. What it offered is still held, for a later `Request`.
    Late,
    /// Both ends are closed.
    Cut,
}

/// Who offers the token over the relayed connection.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Source {
    /// The client, to a Hub. Over TLS the server's first bytes are its half of the handshake, and
    /// the client's next ones finish it and carry the request.
    Client,
    /// The server, to a laptop, as its second line. The client's third line is its answer.
    Server,
}

/// One relayed connection, as the driver holds it.
pub(crate) struct Conn {
    gate: watch::Sender<Gate>,
    held: watch::Receiver<bool>,
}

impl Conn {
    pub(crate) fn set(&self, gate: Gate) {
        // A connection that has ended needs no more of it.
        let _ = self.gate.send(gate);
    }

    /// Waits until the relay holds all of the offer.
    pub(crate) async fn held(&mut self) {
        tokio::time::timeout(WAIT, self.held.wait_for(|held| *held))
            .await
            .expect("latch offers a token")
            .expect("the connection stays open");
    }
}

/// Relays connections to a server. The driver holds them one by one.
pub(crate) struct Relay {
    pub(crate) addr: SocketAddr,
    conns: mpsc::UnboundedReceiver<Conn>,
}

impl Relay {
    pub(crate) async fn start(to: SocketAddr, source: Source) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tell, conns) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let (gate, gated) = watch::channel(Gate::Shut);
                let (holds, held) = watch::channel(false);
                let _ = tell.send(Conn { gate, held });
                tokio::spawn(carry(client, to, source, gated, holds));
            }
        });
        Self { addr, conns }
    }

    /// The next connection latch opens.
    pub(crate) async fn next(&mut self) -> Conn {
        tokio::time::timeout(WAIT, self.conns.recv())
            .await
            .expect("latch connects")
            .unwrap()
    }
}

/// A Hub's request is held whole once this much of it came, and no more for a while: its token
/// alone is longer than all that finishes the handshake.
const REQUEST_LEN: usize = 900;
const QUIET: Duration = Duration::from_millis(60);

/// Reads from a closed end never return.
async fn read(from: &mut Option<TcpStream>, buf: &mut [u8]) -> usize {
    match from {
        Some(stream) => stream.read(buf).await.unwrap_or(0),
        None => std::future::pending().await,
    }
}

/// Writes all, and closes an end that takes no more.
async fn write(to: &mut Option<TcpStream>, bytes: &mut Vec<u8>) {
    if let Some(stream) = to
        && !bytes.is_empty()
        && stream.write_all(bytes).await.is_err()
    {
        *to = None;
    }
    bytes.clear();
}

async fn carry(
    client: TcpStream,
    to: SocketAddr,
    source: Source,
    mut gate: watch::Receiver<Gate>,
    holds: watch::Sender<bool>,
) {
    let from_hub_client = matches!(source, Source::Client);
    if from_hub_client {
        let passed = gate.wait_for(|g| *g != Gate::Shut).await.map(|g| *g);
        if matches!(passed, Err(_) | Ok(Gate::Cut)) {
            return;
        }
    }
    let (mut client, mut server) = (Some(client), TcpStream::connect(to).await.ok());
    // Bytes on their way from the client, and from the server.
    let (mut up, mut down) = (Vec::new(), Vec::new());
    let (mut client_lines, mut server_lines) = (0, 0);
    // Whether the server has sent anything, and the client anything since.
    let (mut greeted, mut answered) = (false, false);
    let mut watched = true;
    let (mut a, mut b) = ([0u8; 16 * 1024], [0u8; 16 * 1024]);
    loop {
        let now = *gate.borrow_and_update();
        if now == Gate::Cut {
            return;
        }
        if now == Gate::Late {
            if from_hub_client {
                client = None;
            } else {
                server = None;
            }
        }
        let open = now == Gate::Open;
        let delivers = open || now == Gate::Request;
        if from_hub_client {
            if delivers || !greeted {
                write(&mut server, &mut up).await;
            }
            if open || !answered {
                write(&mut client, &mut down).await;
            }
        } else {
            if open || client_lines <= 2 {
                write(&mut server, &mut up).await;
            }
            if delivers || server_lines <= 1 {
                write(&mut client, &mut down).await;
            }
        }
        // Once either end is gone and nothing is held for the other, nothing more can happen.
        // The destination of a late offer still reads until it is done.
        if open && (client.is_none() || server.is_none()) {
            return;
        }
        let offered = if from_hub_client {
            now == Gate::Greet && up.len() >= REQUEST_LEN && !*holds.borrow()
        } else {
            false
        };
        tokio::select! {
            changed = gate.changed(), if watched => {
                // The driver drops a gate once it needs no more of the connection.
                watched = changed.is_ok();
                if !watched && !open {
                    return;
                }
            }
            n = read(&mut client, &mut a) => {
                if n == 0 {
                    client = None;
                } else {
                    answered |= greeted;
                    up.extend_from_slice(&a[..n]);
                    client_lines += a[..n].iter().filter(|c| **c == b'\n').count();
                }
            }
            n = read(&mut server, &mut b) => {
                if n == 0 {
                    server = None;
                } else {
                    greeted = true;
                    down.extend_from_slice(&b[..n]);
                    server_lines += b[..n].iter().filter(|c| **c == b'\n').count();
                    if !from_hub_client && server_lines >= 2 {
                        let _ = holds.send(true);
                    }
                }
            }
            () = tokio::time::sleep(QUIET), if offered => {
                let _ = holds.send(true);
            }
        }
    }
}
