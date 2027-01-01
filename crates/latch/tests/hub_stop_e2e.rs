#![allow(clippy::unwrap_used, clippy::panic)]
//! What the real `latch hub` leaves on disk when it is stopped, or when a backup fails.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use http::{HeaderMap, Method};
use latch::config::StatePaths;
use latch::custody::OAuthTokenSet;
use latch::custody::crypto::MasterKey;
use latch::custody::oauth::now_unix_ms;
use latch::hub::server::send_hub_ctl;
use latch::hub::state::{HubCtlRequest, HubCtlResponse};
use latch::pipe::tunnel::{HubH2Client, load_sealed_hub_session, pair_with_hub};
use latch::store::{Store, UpsertAccount};

/// How long the provider takes to replace a refresh token.
const REFRESH: Duration = Duration::from_secs(3);

/// An OAuth provider that says when a refresh reaches it and answers after `REFRESH`.
fn slow_provider() -> (String, Receiver<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (started, refreshes) = channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut len = 0;
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 2 {
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                line.clear();
            }
            reader.read_exact(&mut vec![0; len]).unwrap();
            let _ = started.send(());
            std::thread::sleep(REFRESH);
            let body =
                r#"{"access_token":"access-1","refresh_token":"refresh-1","expires_in":3600}"#;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (origin, refreshes)
}

struct Hub {
    dir: PathBuf,
    key: MasterKey,
    child: Option<Child>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Hub {
    /// Short, because the control socket lives inside it.
    fn new() -> Self {
        let id = &uuid::Uuid::now_v7().simple().to_string()[24..];
        let dir = PathBuf::from(format!("/tmp/lhs-{id}"));
        std::fs::create_dir_all(dir.join("s")).unwrap();
        let key = MasterKey::generate().unwrap();
        std::fs::write(dir.join("k"), key.encode_hex().as_bytes()).unwrap();
        Self {
            dir,
            key,
            child: None,
        }
    }

    fn state(&self) -> PathBuf {
        self.dir.join("s")
    }

    /// Stores a login for the route `web` whose access token has expired.
    fn log_in(&self, origin: &str) -> [u8; 16] {
        let mut store = Store::open(&self.state().join("state.db")).unwrap();
        let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
        let account = store
            .upsert_account(&UpsertAccount {
                owner_id: owner,
                route_key: "web",
                kind: "oauth2",
                destination_origin: origin,
                issuer: Some(origin),
                token_origin: Some(origin),
                config_json: "{}",
                now_ms: now_unix_ms(),
            })
            .unwrap()
            .id;
        let tokens = OAuthTokenSet {
            access_token: "access-0".to_owned(),
            refresh_token: Some("refresh-0".to_owned()),
            expires_at_ms: Some(now_unix_ms() - 1),
            token_type: "Bearer".to_owned(),
            scope: None,
            client_id: "client".to_owned(),
            client_secret: None,
            token_endpoint: format!("{origin}/token"),
            token_endpoint_auth_method: "none".to_owned(),
            issuer: origin.to_owned(),
            resource: None,
        };
        let plain = serde_json::to_vec(&tokens).unwrap();
        let sealed = self.key.seal(&account, &plain).unwrap();
        store
            .put_or_cas_secret(account, None, &sealed, now_unix_ms())
            .unwrap()
            .stored()
            .unwrap();
        account
    }

    fn refresh_token(&self, account: [u8; 16]) -> String {
        let store = Store::open(&self.state().join("state.db")).unwrap();
        let row = store.get_secret(account).unwrap().unwrap();
        let raw = self.key.unseal(&account, &row.ciphertext).unwrap();
        let tokens: OAuthTokenSet = serde_json::from_slice(raw.as_slice()).unwrap();
        tokens.refresh_token.unwrap()
    }

    /// Serves the route `web`, and returns once a member's request has made it refresh.
    async fn serve_mid_refresh(&mut self) -> [u8; 16] {
        let (origin, refreshes) = slow_provider();
        let account = self.log_in(&origin);
        let config = self.dir.join("hub.toml");
        let toml = format!(
            r#"
[hub]
bind = "127.0.0.1:0"

[[members]]
subject = "alice"
role = "owner"
routes = ["*"]

[[routes]]
key = "web"
url = "{origin}"
allow_unpriced = true
allow_loopback = true
"#
        );
        std::fs::write(&config, toml).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_latch"))
            .args(["hub", "serve", "--state-dir"])
            .arg(self.state())
            .arg("--config")
            .arg(&config)
            .arg("--master-key-file")
            .arg(self.dir.join("k"))
            // The provider is on loopback, so no proxy of this machine's may carry the call.
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        self.child = Some(child);
        let lines: Vec<String> = BufReader::new(stdout)
            .lines()
            .take(3)
            .map(Result::unwrap)
            .collect();
        let port = lines[0].rsplit(':').next().unwrap();
        let sock = PathBuf::from(lines[2].strip_prefix("ctl_sock=").unwrap());

        let pair = HubCtlRequest::Pair {
            subject: "alice".to_owned(),
            role: "owner".to_owned(),
            role_from_config: false,
            code: None,
        };
        let HubCtlResponse::PairedSlot { code, .. } = send_hub_ctl(&sock, &pair).await.unwrap()
        else {
            panic!("expected PairedSlot");
        };
        let laptop_key = MasterKey::generate().unwrap();
        let key_file = self.dir.join("lk");
        std::fs::write(&key_file, laptop_key.encode_hex().as_bytes()).unwrap();
        let laptop = StatePaths::from_root(self.dir.join("l"), Some(key_file));
        let cert = std::fs::read(self.state().join("hub-tls.crt")).unwrap();
        let target = format!("{code}@127.0.0.1:{port}");
        pair_with_hub(&target, &laptop, Some("team"), Some(&cert))
            .await
            .unwrap();
        let session = load_sealed_hub_session(&laptop.root, &laptop_key, "team")
            .unwrap()
            .unwrap();
        let seed = URL_SAFE_NO_PAD.decode(&session.device_seed_b64).unwrap();
        let device = SigningKey::from_bytes(&seed.try_into().unwrap());
        let mut client = HubH2Client::connect(&session.endpoint, Some(&cert))
            .await
            .unwrap();
        tokio::spawn(async move {
            let chain = &session.lease_chain_b64;
            let (path, headers) = ("/v1/up/web/s", HeaderMap::new());
            let _ = client
                .send_dpop_request(&device, chain, Method::GET, path, None, headers)
                .await;
        });
        let refreshing =
            tokio::task::spawn_blocking(move || refreshes.recv_timeout(Duration::from_secs(20)));
        let refreshed = refreshing.await.unwrap();
        assert!(refreshed.is_ok(), "no refresh was made");
        account
    }

    fn terminate(&self) {
        let pid = self.child.as_ref().unwrap().id().to_string();
        let sent = Command::new("kill").args(["-TERM", &pid]).status();
        assert!(sent.unwrap().success());
    }

    fn exit_code(&mut self) -> Option<i32> {
        self.child.as_mut().unwrap().wait().unwrap().code()
    }

    /// Runs `latch hub backup` where no file may grow past `max_bytes`, as on a full disk.
    fn backup(&self, out: &Path, max_bytes: Option<u64>) -> Output {
        let limit = max_bytes.map_or("unlimited".to_owned(), |b| (b / 512).to_string());
        Command::new("/bin/sh")
            .args([
                "-c",
                r#"trap "" XFSZ; ulimit -f "$1"; shift; exec "$@""#,
                "sh",
            ])
            .args([&limit, env!("CARGO_BIN_EXE_latch"), "hub", "backup"])
            .arg("--state-dir")
            .arg(self.state())
            .arg("--master-key-file")
            .arg(self.dir.join("k"))
            .args(["--passphrase-env", "BACKUP_PASS", "--out"])
            .arg(out)
            .env("BACKUP_PASS", "made-up-backup-passphrase")
            .current_dir(&self.dir)
            .output()
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sigterm_mid_refresh_stores_the_new_token() {
    let mut hub = Hub::new();
    let account = hub.serve_mid_refresh().await;
    assert_eq!(hub.refresh_token(account), "refresh-0");
    hub.terminate();
    assert_eq!(hub.exit_code(), Some(0));
    assert_eq!(hub.refresh_token(account), "refresh-1");
    assert!(!hub.state().join("hub-ctl.sock").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_sigterm_stops_the_hub_at_once() {
    let mut hub = Hub::new();
    hub.serve_mid_refresh().await;
    let start = Instant::now();
    hub.terminate();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let running = hub.child.as_mut().unwrap().try_wait().unwrap();
    assert_eq!(running, None, "the first signal did not wait");
    hub.terminate();
    assert_eq!(hub.exit_code(), Some(1));
    assert!(start.elapsed() < REFRESH - Duration::from_secs(1));
}

/// Both commands name each file a Hub needs that the archive does not hold.
#[test]
fn backup_and_restore_say_what_the_archive_leaves_out() {
    let hub = Hub::new();
    hub.log_in("https://example.com");
    let made = [
        "hub.toml",
        "hub-tls.crt",
        "hub-tls.key",
        "inbox-vapid.p8",
        "presets/mine.toml",
    ];
    std::fs::create_dir(hub.state().join("presets")).unwrap();
    for name in made {
        std::fs::write(hub.state().join(name), "made-up").unwrap();
    }
    let out = hub.dir.join("hub.dr");
    let backup = hub.backup(&out, None);
    let into = hub.dir.join("r");
    let restore = Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(["hub", "restore", "--passphrase-env", "BACKUP_PASS", "--in"])
        .arg(&out)
        .arg("--state-dir")
        .arg(&into)
        .env("BACKUP_PASS", "made-up-backup-passphrase")
        .output()
        .unwrap();
    for done in [backup, restore] {
        assert!(done.status.success(), "{done:?}");
        let said = String::from_utf8(done.stdout).unwrap();
        for name in made {
            assert!(!into.join(name).exists(), "{name} was restored");
            let name = name.trim_end_matches("mine.toml");
            assert!(said.contains(name), "{name} is not in: {said}");
        }
        assert!(said.contains("external vault"), "{said}");
    }
}

#[test]
fn a_failed_backup_leaves_the_last_one_as_it_was() {
    let hub = Hub::new();
    hub.log_in("https://example.com");
    let db = std::fs::metadata(hub.state().join("state.db"))
        .unwrap()
        .len();
    let out = hub.dir.join("hub.dr");
    let link = hub.dir.join("latest.dr");
    std::os::unix::fs::symlink("hub.dr", &link).unwrap();

    // A bare file name and a link both name the archive.
    for name in ["hub.dr", "latest.dr"] {
        let done = hub.backup(Path::new(name), None);
        assert!(done.status.success(), "{done:?}");
        assert!(link.is_symlink());
    }
    let last = std::fs::read(&out).unwrap();

    // Room for a copy of the database but not for the archive, which is larger, then for neither.
    for room in [db, db / 2] {
        let failed = hub.backup(&out, Some(room));
        assert_eq!(failed.status.code(), Some(1), "{failed:?}");
        assert!(std::fs::read(&out).unwrap() == last, "the backup changed");
        for dir in [hub.dir.clone(), hub.state()] {
            for entry in std::fs::read_dir(dir).unwrap() {
                let name = entry.unwrap().file_name().into_string().unwrap();
                assert!(
                    !name.contains("dr-snap") && !name.contains(".tmp"),
                    "{name}"
                );
            }
        }
    }
}
