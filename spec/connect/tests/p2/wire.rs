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
    /// The request, with the token in it, is still on its way.
    Shut,
    /// All but the confirmation passes.
    Request,
    /// Everything passes.
    Open,
    /// Both ends are closed.
    Cut,
}

/// Which bytes are the transfer's confirmation.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Confirms {
    /// All the server sends after the client has answered its first bytes.
    /// Over TLS the server's first bytes are its half of the handshake, and
    /// the client's next ones finish it and carry the request.
    ServerAfterHandshake,
    /// The client's third line: start, confirm, then the acknowledgement.
    /// The token comes the other way, as the server's second line.
    ClientThirdLine,
}

/// Relays connections to a server. The driver holds one at a time.
pub(crate) struct Relay {
    pub(crate) addr: SocketAddr,
    offered: mpsc::UnboundedReceiver<watch::Sender<Gate>>,
}

impl Relay {
    pub(crate) async fn start(to: SocketAddr, confirms: Confirms, gate: Gate) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tell, offered) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let (set, gate) = watch::channel(gate);
                let offer = Offer(tell.clone(), Some(set));
                tokio::spawn(carry(client, to, confirms, gate, offer));
            }
        });
        Self { addr, offered }
    }

    /// The gate of the next transfer, once its source has read the token.
    /// To a Hub it reads before it connects. To a laptop it reads once that
    /// has paired, and sends at once.
    pub(crate) async fn offered(&mut self) -> watch::Sender<Gate> {
        tokio::time::timeout(WAIT, self.offered.recv())
            .await
            .expect("latch sends a token")
            .unwrap()
    }

    pub(crate) fn nothing_offered(&self) -> bool {
        self.offered.is_empty()
    }
}

/// Gives the driver a connection's gate, once.
struct Offer(
    mpsc::UnboundedSender<watch::Sender<Gate>>,
    Option<watch::Sender<Gate>>,
);

impl Offer {
    fn tell(&mut self) {
        if let Some(gate) = self.1.take() {
            let _ = self.0.send(gate);
        }
    }
}

async fn carry(
    mut client: TcpStream,
    to: SocketAddr,
    confirms: Confirms,
    mut gate: watch::Receiver<Gate>,
    mut offer: Offer,
) {
    let laptop = matches!(confirms, Confirms::ClientThirdLine);
    if !laptop {
        offer.tell();
        let passed = gate.wait_for(|g| *g != Gate::Shut).await.map(|g| *g);
        if !matches!(passed, Ok(Gate::Request | Gate::Open)) {
            return;
        }
    }
    let mut server = TcpStream::connect(to).await.unwrap();
    let (mut held_up, mut held_down) = (Vec::new(), Vec::new());
    let (mut lines, mut server_lines) = (0, 0);
    // Whether the server has sent anything, and the client anything since.
    let (mut greeted, mut answered) = (false, false);
    let mut watched = true;
    let (mut up, mut down) = ([0u8; 16 * 1024], [0u8; 16 * 1024]);
    loop {
        let now = *gate.borrow_and_update();
        let open = now == Gate::Open;
        if laptop && now != Gate::Shut && !held_down.is_empty() {
            if client.write_all(&held_down).await.is_err() {
                return;
            }
            held_down.clear();
        }
        if open {
            if client.write_all(&held_down).await.is_err()
                || server.write_all(&held_up).await.is_err()
            {
                return;
            }
            held_down.clear();
            held_up.clear();
        }
        tokio::select! {
            changed = gate.changed(), if watched => {
                // The driver drops an open gate once it needs no more of it.
                // The connection still ends when latch ends it.
                watched = changed.is_ok();
                if *gate.borrow() == Gate::Cut || (!watched && !open) {
                    return;
                }
            }
            n = client.read(&mut up) => {
                let Ok(n @ 1..) = n else {
                    // The client is done writing: pass its end on.
                    if !open && !held_up.is_empty() {
                        // What it wrote last is still held; keep it.
                        let _ = gate.wait_for(|g| matches!(g, Gate::Open | Gate::Cut)).await;
                        if *gate.borrow() == Gate::Open {
                            let _ = server.write_all(&held_up).await;
                        }
                    }
                    return;
                };
                answered |= greeted;
                for &byte in &up[..n] {
                    if laptop && lines >= 2 && !open {
                        held_up.push(byte);
                    } else if server.write_all(&[byte]).await.is_err() {
                        return;
                    }
                    lines += usize::from(byte == b'\n');
                }
            }
            n = server.read(&mut down) => {
                let Ok(n @ 1..) = n else {
                    if open {
                        return;
                    }
                    let _ = gate.wait_for(|g| matches!(g, Gate::Open | Gate::Cut)).await;
                    continue;
                };
                let hold = if laptop {
                    now == Gate::Shut && server_lines >= 1
                } else {
                    answered && !open
                };
                greeted = true;
                server_lines += down[..n].iter().filter(|b| **b == b'\n').count();
                if laptop && server_lines >= 2 {
                    offer.tell();
                }
                if hold {
                    held_down.extend_from_slice(&down[..n]);
                } else if client.write_all(&down[..n]).await.is_err() {
                    return;
                }
            }
        }
    }
}
