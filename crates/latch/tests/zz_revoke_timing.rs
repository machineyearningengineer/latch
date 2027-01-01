//! Temporary: which part of a revoke is slow on a busy runner. Writes its numbers past the test
//! harness, which hides the output of a test that passes.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::io::Write as _;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use latch::add::{AddApiKeySpec, add_api_key_route};
use latch::config::StatePaths;
use latch::custody::crypto::MasterKey;
use latch::pipe::http_proxy::leases::PROBE;
use latch::pipe::http_proxy::{HttpProxyState, MintLeaseRequest, MintedLease, bind_http_proxy};
use latch::run::build_http_policy;
use latch::store::Store;
use latch_kernel::RouteKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::Zeroizing;

const ROUNDS: usize = 150;

fn mint(state: &HttpProxyState) -> MintedLease {
    let route = RouteKey::parse("myapi").unwrap();
    let routes = std::slice::from_ref(&route);
    let policy = build_http_policy(routes, &[], &[], &BTreeSet::new(), None, false).unwrap();
    let request = MintLeaseRequest {
        routes: vec![route.clone()],
        hub_alias: None,
        ephemeral_hub_session: None,
        policy,
        budget_micros: None,
        ttl_ms: 600_000,
        needs: BTreeSet::new(),
        repo_scope_id: None,
        repo_budget_micros: None,
        gate_wait_timeout: None,
    };
    state.mint_lease(request).unwrap()
}

fn say(name: &str, mut times: Vec<u64>) {
    times.sort_unstable();
    let at = |part: usize| times[(times.len() - 1) * part / 100] as f64 / 1000.0;
    let (half, most, max) = (at(50), at(95), at(100));
    let line = format!("TIMING {name:<42} half {half:>7.1} ms, 95% {most:>7.1}, max {max:>7.1}\n");
    std::io::stderr().write_all(line.as_bytes()).unwrap();
}

async fn measure(load: &str) {
    let dir = tempfile::tempdir().unwrap();
    let paths = StatePaths::from_root(dir.path().join("s"), Some(dir.path().join("k")));
    let key = MasterKey::generate().unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", upstream.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream.accept().await {
            tokio::spawn(async move {
                let _ = sock.read(&mut [0u8; 4096]).await;
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
                let _ = sock.write_all(head.as_bytes()).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });
    let spec = AddApiKeySpec {
        route_key: "myapi".to_owned(),
        url: Some(url),
        preset: None,
        header_name: None,
        header_prefix: None,
    };
    add_api_key_route(&paths, &key, &spec, Zeroizing::new("sk-fake".to_owned())).unwrap();
    let state = HttpProxyState::new(paths.clone(), key).unwrap();
    let (_stop, stopped) = watch::channel(false);
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let (proxy, _task) = bind_http_proxy(any, Arc::clone(&state), stopped)
        .await
        .unwrap();

    // The longest a thread that only wants to wake each millisecond was kept from it.
    let (done, pause) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
    );
    let (ended, longest) = (Arc::clone(&done), Arc::clone(&pause));
    std::thread::spawn(move || {
        while !ended.load(Ordering::Relaxed) {
            let start = Instant::now();
            std::thread::sleep(Duration::from_millis(1));
            let late = u64::try_from(start.elapsed().as_micros()).unwrap();
            longest.fetch_max(late, Ordering::Relaxed);
        }
    });

    let us = |since: Instant| u64::try_from(since.elapsed().as_micros()).unwrap();
    let client = reqwest::Client::new();
    let mut parts: [Vec<u64>; 10] = Default::default();
    for _ in 0..ROUNDS {
        let lease = mint(&state);
        let url = format!("http://{proxy}/l/{}/up/local/myapi/x", lease.token);
        let mut stream = client.get(url).send().await.unwrap();
        stream.chunk().await.unwrap().unwrap();
        pause.store(0, Ordering::Relaxed);
        *PROBE.lock().unwrap() = [None, None];
        let start = Instant::now();
        let revoke = async {
            assert!(state.revoke_lease(lease.lease_id).await.unwrap());
            us(start)
        };
        let end = async {
            while let Ok(Some(_)) = stream.chunk().await {}
            Instant::now()
        };
        let (stored, seen) = tokio::join!(revoke, end);
        let [signalled, ended] = PROBE.lock().unwrap().map(Option::unwrap);
        let between = |a: Instant, b: Instant| u64::try_from((b - a).as_micros()).unwrap();
        parts[0].push(stored);
        parts[1].push(between(start, seen));
        parts[2].push(pause.load(Ordering::Relaxed));
        parts[6].push(between(start, signalled));
        parts[7].push(between(signalled, ended));
        parts[8].push(between(ended, seen));

        // The same without latch: a task is told to close a connection, and its peer sees it.
        let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = tokio::net::TcpStream::connect(plain.local_addr().unwrap())
            .await
            .unwrap();
        let (mut sock, _) = plain.accept().await.unwrap();
        let (tell, mut told) = watch::channel(false);
        tokio::spawn(async move {
            sock.write_all(b"x").await.unwrap();
            told.changed().await.unwrap();
            drop(sock);
        });
        peer.read_exact(&mut [0u8; 1]).await.unwrap();
        let start = Instant::now();
        tell.send(true).unwrap();
        let _ = peer.read(&mut [0u8; 1]).await;
        parts[9].push(us(start));

        // What `revoke_lease` does with the store, step by step.
        let lease = mint(&state);
        let start = Instant::now();
        let store = Store::open(&paths.db_file).unwrap();
        parts[3].push(us(start));
        let start = Instant::now();
        store.revoke_lease_by_root(lease.lease_id, 1).unwrap();
        parts[4].push(us(start));
        let start = Instant::now();
        drop(store);
        parts[5].push(us(start));
    }
    done.store(true, Ordering::Relaxed);
    let names = [
        "revoke_lease is stored",
        "the client sees the end",
        "longest pause of a thread",
        "  opening the store",
        "  writing the revoke",
        "  closing the store",
        "  end: until the lease is signalled",
        "  end: until its body ends",
        "  end: until the client sees it",
        "a plain connection, without latch",
    ];
    for (name, times) in names.into_iter().zip(parts) {
        say(&format!("{load} {name}"), times);
    }
}

#[tokio::test]
async fn revoke_timing() {
    measure("idle").await;
    let done = Arc::new(AtomicBool::new(false));
    let busy: Vec<_> = (0..3)
        .map(|_| {
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    let mut latch = Command::new(env!("CARGO_BIN_EXE_latch"));
                    latch
                        .arg("--version")
                        .stdout(Stdio::null())
                        .status()
                        .unwrap();
                }
            })
        })
        .collect();
    measure("busy").await;
    done.store(true, Ordering::Relaxed);
    for thread in busy {
        thread.join().unwrap();
    }
}
