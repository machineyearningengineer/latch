//! Several machines, each with its own state and key, and an `ssh` that runs on them. Nothing
//! here reaches this machine's own latch, SSH setup or Keychain.
#![allow(dead_code, clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use latch::add::{AddApiKeySpec, add_api_key_route};
use latch::config::{StatePaths, UserConfig};
use latch::custody::OAuthTokenSet;
use latch::custody::crypto::{MasterKey, load_or_create_master_key};
use latch::custody::oauth::now_unix_ms;
use latch::store::{Store, UpsertAccount};
use serde_json::{Value, json};

pub const KEY: &str = "sk-hush-key";

/// `ssh`: runs the command on the machine the destination names. `down` there refuses the
/// connection, and `restricted` is a key that may run one command only. `cut` loses one step of a
/// move: the request, or the reply after the step was done. `hold` stops one machine's move before
/// a step until the file is gone.
const SSH: &str = r#"#!/usr/bin/python3
import json, os, subprocess, sys, time
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
args = sys.argv[1:]
with open(root + "/ssh.log", "a") as log:
    log.write(json.dumps({"args": args, "env": dict(os.environ)}) + "\n")
dest, command = args[args.index("--") + 1:]
machine = root + "/" + dest.split("@")[1]
if os.path.exists(machine + "/down"):
    sys.stderr.write("ssh: connect to host port 22: Connection refused\n")
    sys.exit(255)
env = {"HOME": machine, "PATH": machine + "/bin:" + root + "/bin:/usr/bin:/bin", "LATCH_HOME": machine + "/s",
       "LATCH_MASTER_KEY_FILE": machine + "/k", "LATCH_HTTP_PORT": "0"}
if os.path.exists(machine + "/restricted"):
    command = "latch home serve"
print("Welcome. {not json}", flush=True)
# As under sshd, no process of the calling machine is above the command.
alive, living = os.pipe()
if os.fork():
    os.close(living)
    os.read(alive, 1)
    os._exit(255)
if os.fork():
    os._exit(0)
if command.rstrip("'").endswith("home serve"):
    served = os.fork()
    if not served:
        os.close(living)
        os.execve("/bin/sh", ["sh", "-c", "exec " + command], env)
    with open(machine + "/serving", "a") as pids:
        pids.write("%d\n" % served)
    os.close(0)
    os.close(1)
    os.waitpid(served, 0)
    os._exit(0)
end = subprocess.Popen(["/bin/sh", "-c", "exec " + command], stdin=subprocess.PIPE,
                       stdout=subprocess.PIPE, env=env)
def leave():
    end.stdin.close()
    end.wait()
    sys.exit(255)
sys.stdout.buffer.write(end.stdout.readline())
sys.stdout.flush()
for line in sys.stdin.buffer:
    step, hit = json.loads(line)["ask"], None
    cut = json.load(open(root + "/cut")) if os.path.exists(root + "/cut") else None
    if cut and cut["step"] == step:
        if cut["after"] == 0:
            os.remove(root + "/cut")
            hit = cut["lose"]
        else:
            cut["after"] -= 1
            json.dump(cut, open(root + "/cut", "w"))
    if hit == "request":
        leave()
    hold = root + "/hold"
    if os.path.exists(hold):
        wanted = json.load(open(hold))
        if wanted["by"] == os.path.basename(os.environ["HOME"]) and wanted["step"] == step:
            if wanted["after"] == 0:
                open(root + "/holding", "w").close()
                while os.path.exists(hold):
                    time.sleep(0.02)
            else:
                wanted["after"] -= 1
                json.dump(wanted, open(hold, "w"))
    end.stdin.write(line)
    end.stdin.flush()
    reply = end.stdout.readline()
    if hit == "reply" or not reply:
        leave()
    sys.stdout.buffer.write(reply)
    sys.stdout.flush()
leave()
"#;

/// An MCP server without a key.
const FILES: &str = r#"import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    mid, method = msg.get("id"), msg.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "files", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": name, "inputSchema": {"type": "object"}} for name in ("read", "erase")]}
    elif method == "tools/call":
        open(sys.argv[1], "a").write(msg["params"]["name"] + "\n")
        result = {"content": [{"type": "text", "text": "files on " + sys.argv[2]}], "isError": False}
    else:
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}) + "\n")
    sys.stdout.flush()
"#;

/// The provider of the `mail` login: an MCP server that wants the newest access token, and the
/// token endpoint that retires a refresh token once it is used.
pub struct Mail {
    pub url: String,
    /// The number of the newest refresh token.
    pub newest: Arc<AtomicUsize>,
    /// The number of the access token it takes. A refresh makes it the newest.
    pub taken: Arc<AtomicUsize>,
    /// How many more times it lists its tools.
    pub lists: Arc<AtomicUsize>,
    /// Every refresh token used, and whether it was the newest.
    pub refreshed: Arc<Mutex<Vec<(String, bool)>>>,
    pub site: Arc<Site>,
}

/// An MCP server without a key, at `/site` of the same address.
pub struct Site {
    /// How many more times it lists its tools.
    pub lists: AtomicUsize,
    /// The tools that ran.
    pub ran: Mutex<Vec<String>>,
}

impl Mail {
    pub fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mail = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            newest: Arc::new(AtomicUsize::new(1)),
            taken: Arc::new(AtomicUsize::new(1)),
            lists: Arc::new(AtomicUsize::new(usize::MAX)),
            refreshed: Arc::default(),
            site: Arc::new(Site {
                lists: AtomicUsize::new(usize::MAX),
                ran: Mutex::default(),
            }),
        };
        let (newest, lists) = (Arc::clone(&mail.newest), Arc::clone(&mail.lists));
        let (refreshed, taken) = (Arc::clone(&mail.refreshed), Arc::clone(&mail.taken));
        let site = Arc::clone(&mail.site);
        std::thread::spawn(move || {
            for stream in listener.incoming().map_while(Result::ok) {
                let _ = serve_mail(stream, &newest, &taken, &lists, &refreshed, &site);
            }
        });
        mail
    }
}

fn serve_mail(
    stream: std::net::TcpStream,
    newest: &AtomicUsize,
    taken: &AtomicUsize,
    lists: &AtomicUsize,
    refreshed: &Mutex<Vec<(String, bool)>>,
    site: &Site,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let (mut head, mut length, mut auth) = (String::new(), 0, String::new());
    reader.read_line(&mut head)?;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let Some((name, value)) = line.split_once(':') else {
            break;
        };
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.trim().parse().unwrap_or(0),
            "authorization" => auth = value.trim().to_owned(),
            _ => {}
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let (status, answer) = if head.contains("/token") {
        let sent = url::form_urlencoded::parse(&body)
            .find(|(k, _)| k == "refresh_token")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        let good = sent == format!("rt-hush-{}", newest.load(Ordering::SeqCst));
        refreshed.lock().unwrap().push((sent, good));
        if good {
            let n = newest.fetch_add(1, Ordering::SeqCst) + 1;
            taken.store(n, Ordering::SeqCst);
            let tokens = json!({"access_token": format!("at-hush-{n}"), "refresh_token": format!("rt-hush-{n}"),
                "token_type": "Bearer", "expires_in": 3600});
            (200, tokens)
        } else {
            (400, json!({"error": "invalid_grant"}))
        }
    } else if head.contains("/site") {
        serve_site(&body, site)
    } else if auth != format!("Bearer at-hush-{}", taken.load(Ordering::SeqCst)) {
        (401, json!({}))
    } else {
        let msg: Value = serde_json::from_slice(&body).unwrap_or_default();
        let reply = |result: Value| json!({"jsonrpc": "2.0", "id": msg["id"], "result": result});
        match msg["method"].as_str().unwrap_or_default() {
            "initialize" => (
                200,
                reply(
                    json!({"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "mail", "version": "1"}}),
                ),
            ),
            "tools/list" => {
                let left = lists.load(Ordering::SeqCst);
                lists.store(left.saturating_sub(1), Ordering::SeqCst);
                if left == 0 {
                    (500, json!({}))
                } else {
                    (
                        200,
                        reply(
                            json!({"tools": [{"name": "send", "inputSchema": {"type": "object"}}]}),
                        ),
                    )
                }
            }
            "tools/call" => (
                200,
                reply(json!({"content": [{"type": "text", "text": "sent"}], "isError": false})),
            ),
            _ => (202, json!({})),
        }
    };
    let answer = answer.to_string();
    write!(
        reader.get_mut(),
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
        answer.len()
    )
}

fn serve_site(body: &[u8], site: &Site) -> (u16, Value) {
    let msg: Value = serde_json::from_slice(body).unwrap_or_default();
    let result = match msg["method"].as_str().unwrap_or_default() {
        "initialize" => {
            json!({"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "site", "version": "1"}})
        }
        "tools/list" => {
            let left = site.lists.load(Ordering::SeqCst);
            site.lists.store(left.saturating_sub(1), Ordering::SeqCst);
            if left == 0 {
                return (500, json!({}));
            }
            let tool = |name| json!({"name": name, "inputSchema": {"type": "object"}});
            json!({"tools": [tool("read"), tool("erase")]})
        }
        "tools/call" => {
            let tool = msg["params"]["name"].as_str().unwrap_or_default();
            site.ran.lock().unwrap().push(tool.to_owned());
            json!({"content": [{"type": "text", "text": "the site"}], "isError": false})
        }
        _ => return (202, json!({})),
    };
    (
        200,
        json!({"jsonrpc": "2.0", "id": msg["id"], "result": result}),
    )
}

pub struct Net {
    pub root: PathBuf,
    pub mail: Mail,
    machines: Mutex<Vec<String>>,
}

/// Where the `mail` login is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Login {
    None,
    Usable,
    Held,
}

impl Net {
    pub fn new() -> Self {
        // Short: a Unix socket's path in it has to fit.
        let id = uuid::Uuid::now_v7().simple().to_string();
        let root = PathBuf::from(format!("/tmp/lhome-{}", &id[24..]));
        std::fs::create_dir_all(root.join("bin")).unwrap();
        let ssh = root.join("bin/ssh");
        std::fs::write(&ssh, SSH).unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_latch"), root.join("bin/latch")).unwrap();
        std::fs::write(root.join("files.py"), FILES).unwrap();
        Self {
            root,
            mail: Mail::start(),
            machines: Mutex::default(),
        }
    }

    /// A machine with a running daemon and no routes. Over SSH it is `me@<name>`.
    pub fn machine(&self, name: &str) -> PathBuf {
        let dir = self.root.join(name);
        std::fs::create_dir_all(dir.join("s")).unwrap();
        self.machines.lock().unwrap().push(name.to_owned());
        self.ok(name, &["up"]);
        dir
    }

    pub fn paths(&self, name: &str) -> StatePaths {
        let dir = self.root.join(name);
        StatePaths::from_root(dir.join("s"), Some(dir.join("k")))
    }

    pub fn key(&self, name: &str) -> MasterKey {
        let paths = self.paths(name);
        load_or_create_master_key(&paths.root, paths.master_key_override.as_deref()).unwrap()
    }

    /// Gives `name` a server without a key (`files`), an API key (`api`) and a login (`mail`).
    pub fn with_logins(&self, name: &str) {
        let (paths, key) = (self.paths(name), self.key(name));
        let config = format!(
            "# mine\n[routes.files]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\nargs = [\"{}\", \"{}\", \"{name}\"]\nlifecycle = \"on-demand\"\ngate_tools = [\"erase\"]\n\n[routes.mail]\nkind = \"oauth2\"\nurl = \"{}/mcp\"\n\n[profiles.work]\nroutes = [\"files\", \"mail\"]\n",
            self.root.join("files.py").display(),
            self.root.join("ran").display(),
            self.mail.url,
        );
        std::fs::write(&paths.config_file, config).unwrap();
        let spec = AddApiKeySpec {
            route_key: "api".into(),
            url: Some("https://api.example.test".into()),
            preset: None,
            header_name: None,
            header_prefix: None,
        };
        add_api_key_route(&paths, &key, &spec, zeroize::Zeroizing::new(KEY.to_owned())).unwrap();
        self.sign_in(
            name,
            &format!("rt-hush-{}", self.mail.newest.load(Ordering::SeqCst)),
        );
        self.ok(name, &["up", "--reload"]);
    }

    /// Gives `name` a server without a key that is not on this machine (`site`), so that it moves.
    /// Only loopback can be reached without TLS, and there the `oauth` table says it is no local one.
    pub fn with_site(&self, name: &str) {
        let path = self.paths(name).config_file;
        let mut config = std::fs::read_to_string(&path).unwrap_or_default();
        config.push_str(&format!(
            "\n[routes.site]\nkind = \"http\"\nurl = \"{}/site\"\ngate_tools = [\"erase\"]\n\n[routes.site.oauth]\n",
            self.mail.url
        ));
        std::fs::write(&path, config).unwrap();
        self.ok(name, &["up", "--reload"]);
    }

    /// Signs in to `mail` on `name`. The refresh token tells this login from another.
    pub fn sign_in(&self, name: &str, refresh: &str) {
        let (paths, key) = (self.paths(name), self.key(name));
        let n = self.mail.taken.load(Ordering::SeqCst);
        let tokens = OAuthTokenSet {
            access_token: format!("at-hush-{n}"),
            refresh_token: Some(refresh.to_owned()),
            expires_at_ms: Some(now_unix_ms() + 3_600_000),
            token_type: "Bearer".into(),
            scope: None,
            client_id: "client".into(),
            client_secret: None,
            token_endpoint: format!("{}/token", self.mail.url),
            token_endpoint_auth_method: "none".into(),
            issuer: self.mail.url.clone(),
            resource: None,
        };
        let mut store = Store::open(&paths.db_file).unwrap();
        let owner_id = store.ensure_local_owner(now_unix_ms()).unwrap();
        let account = store
            .upsert_account(&UpsertAccount {
                owner_id,
                route_key: "mail",
                kind: "oauth2",
                destination_origin: &self.mail.url,
                issuer: Some(&self.mail.url),
                token_origin: Some(&self.mail.url),
                config_json: "{}",
                now_ms: now_unix_ms(),
            })
            .unwrap();
        let sealed = key
            .seal(&account.id, &serde_json::to_vec(&tokens).unwrap())
            .unwrap();
        let old = store.get_secret(account.id).unwrap();
        let stored = store.put_or_cas_secret(account.id, old.as_ref(), &sealed, now_unix_ms());
        stored.unwrap().stored().unwrap();
    }

    /// Gives `api` on `name` another key.
    pub fn set_key(&self, name: &str, value: &str) {
        let (paths, key) = (self.paths(name), self.key(name));
        let spec = AddApiKeySpec {
            route_key: "api".into(),
            url: Some("https://api.example.test".into()),
            preset: None,
            header_name: None,
            header_prefix: None,
        };
        add_api_key_route(
            &paths,
            &key,
            &spec,
            zeroize::Zeroizing::new(value.to_owned()),
        )
        .unwrap();
    }

    /// The refresh token of each `mail` login on `name`: usable, then held.
    pub fn logins(&self, name: &str) -> (Option<String>, Option<String>) {
        let store = Store::open(&self.paths(name).db_file).unwrap();
        let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
        let Some(account) = store.get_account(owner, "mail").unwrap() else {
            return (None, None);
        };
        let open = |sealed: &[u8]| {
            let secret = self.key(name).unseal(&account.id, sealed).unwrap();
            let secret: Value = serde_json::from_slice(secret.as_slice()).unwrap();
            secret["refresh_token"].as_str().unwrap().to_owned()
        };
        let stored = store.get_secret(account.id).unwrap();
        let held = store.fences(owner).unwrap().into_iter().next();
        (
            stored.map(|row| open(&row.ciphertext)),
            held.map(|(_, fence)| open(&fence.ciphertext)),
        )
    }

    /// Enrolls a key that approves on `name`.
    pub fn enroll(&self, name: &str) -> aws_lc_rs::signature::EcdsaKeyPair {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        let presence = self.root.join(name).join("s/state.db.presence");
        std::fs::create_dir(&presence).unwrap();
        let enrolled = json!({"Mac": {"public": key.public_key().as_ref(), "wrapped": [1]}});
        std::fs::write(presence.join("operator"), enrolled.to_string()).unwrap();
        key
    }

    /// Signs the approval of `gate` on `name` with the key enrolled there.
    pub fn sign(
        &self,
        name: &str,
        key: &aws_lc_rs::signature::EcdsaKeyPair,
        gate: &latch::store::m2::GateRow,
    ) {
        let mut challenge = blake3::Hasher::new_derive_key("Latch approval v1");
        challenge
            .update(&gate.id)
            .update(&gate.lease_id)
            .update(&gate.request_digest)
            .update(&gate.expires_at_ms.to_be_bytes())
            .update(&0u64.to_be_bytes());
        let random = aws_lc_rs::rand::SystemRandom::new();
        let signed = key.sign(&random, challenge.finalize().as_bytes()).unwrap();
        let id = uuid::Uuid::from_bytes(gate.id).to_string();
        let presence = self.root.join(name).join("s/state.db.presence").join(id);
        std::fs::write(presence, json!({"Mac": signed.as_ref()}).to_string()).unwrap();
    }

    /// Stops `by`'s next move before `step`, after that many of its kind, until [`Self::release`].
    pub fn hold(&self, by: &str, step: &str, after: usize) {
        let hold = json!({"by": by, "step": step, "after": after});
        std::fs::write(self.root.join("hold"), hold.to_string()).unwrap();
    }

    pub fn wait_held(&self) {
        let end = Instant::now() + Duration::from_secs(30);
        while !self.root.join("holding").exists() {
            assert!(Instant::now() < end, "never held");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn release(&self) {
        std::fs::remove_file(self.root.join("hold")).unwrap();
    }

    /// What `name` is set to be, apart from its logins: where its home is, and who must approve.
    pub fn settings(&self, name: &str) -> Vec<Option<Vec<u8>>> {
        let root = self.paths(name).root;
        ["home.json", "home-shared", "config.toml"]
            .map(|file| std::fs::read(root.join(file)).ok())
            .to_vec()
    }

    pub fn command(&self, name: &str, program: &str) -> Command {
        let dir = self.root.join(name);
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("HOME", &dir)
            .env("PATH", format!("{}/bin:/usr/bin:/bin", self.root.display()))
            .env("LATCH_HOME", dir.join("s"))
            .env("LATCH_MASTER_KEY_FILE", dir.join("k"))
            .env("LATCH_HTTP_PORT", "0")
            .current_dir(&self.root);
        command
    }

    /// The latch of `name`: this build, or the one [`Self::install`] put there.
    pub fn program(&self, name: &str) -> String {
        let other = self.root.join(name).join("bin/latch");
        if other.exists() {
            other.to_str().unwrap().to_owned()
        } else {
            env!("CARGO_BIN_EXE_latch").to_owned()
        }
    }

    /// Gives `name`, before it starts, another build of latch.
    pub fn install(&self, name: &str, latch: &str) {
        let bin = self.root.join(name).join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(latch, bin.join("latch")).unwrap();
    }

    /// Runs `latch` on `name`. Returns whether it worked, and all it said.
    pub fn latch(&self, name: &str, args: &[&str]) -> (bool, String) {
        let out = self
            .command(name, &self.program(name))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let mut said = out.stdout;
        said.extend(out.stderr);
        (out.status.success(), String::from_utf8(said).unwrap())
    }

    pub fn ok(&self, name: &str, args: &[&str]) -> String {
        let (ok, said) = self.latch(name, args);
        assert!(ok, "{name}: {args:?}: {said}");
        said
    }

    pub fn fails(&self, name: &str, args: &[&str]) -> String {
        let (ok, said) = self.latch(name, args);
        assert!(!ok, "{name}: {args:?}: {said}");
        said
    }

    pub fn login(&self, name: &str) -> Login {
        let store = Store::open(&self.paths(name).db_file).unwrap();
        let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
        let held = !store.fences(owner).unwrap().is_empty();
        let account = store.get_account(owner, "mail").unwrap();
        let stored = account.is_some_and(|a| store.get_secret(a.id).unwrap().is_some());
        match (stored, held) {
            (true, false) => Login::Usable,
            (false, true) => Login::Held,
            (false, false) => Login::None,
            (true, true) => unreachable!("a login that is stored and held"),
        }
    }

    pub fn api_key(&self, name: &str) -> Option<String> {
        let store = Store::open(&self.paths(name).db_file).unwrap();
        let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
        let account = store.get_account(owner, "api").unwrap()?;
        let row = store.get_secret(account.id).unwrap()?;
        let secret = self.key(name).unseal(&account.id, &row.ciphertext).unwrap();
        let secret: Value = serde_json::from_slice(secret.as_slice()).unwrap();
        Some(secret["value"].as_str().unwrap().to_owned())
    }

    /// The names of all credentials stored on the machine, held ones too.
    pub fn stored(&self, name: &str) -> Vec<String> {
        let store = Store::open(&self.paths(name).db_file).unwrap();
        let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
        let mut names: Vec<_> = store
            .list_accounts(owner)
            .unwrap()
            .into_iter()
            .filter(|a| store.get_secret(a.id).unwrap().is_some())
            .map(|a| a.route_key)
            .collect();
        names.extend(store.fences(owner).unwrap().into_iter().map(|(r, _)| r));
        names
    }

    pub fn routes(&self, name: &str) -> Vec<String> {
        let config = UserConfig::load(&self.paths(name).config_file).unwrap();
        config.routes.into_keys().collect()
    }

    /// Loses `step` of the next move, after that many of its kind went well.
    pub fn cut(&self, step: &str, after: usize, lose: &str) {
        let cut = json!({"step": step, "after": after, "lose": lose});
        std::fs::write(self.root.join("cut"), cut.to_string()).unwrap();
    }

    pub fn was_cut(&self) -> bool {
        !self.root.join("cut").exists()
    }

    /// Ends the SSH connections other machines have to `name`, by the PIDs this test started.
    pub fn drop_links(&self, name: &str) {
        let pids = self.root.join(name).join("serving");
        for pid in std::fs::read_to_string(&pids).unwrap_or_default().lines() {
            let _ = Command::new("/bin/kill").arg(pid).output();
        }
        let _ = std::fs::remove_file(pids);
        // A call made before the other machine notices has an unknown outcome.
        std::thread::sleep(Duration::from_millis(500));
    }

    pub fn down(&self, name: &str) {
        std::fs::write(self.root.join(name).join("down"), "").unwrap();
        self.drop_links(name);
    }

    /// Fails if a file under `dir` has a secret in the clear.
    pub fn assert_no_secret_in(&self, dir: &Path) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                self.assert_no_secret_in(&path);
            } else if path.is_file() {
                let raw = std::fs::read(&path).unwrap();
                let found = raw.windows(5).any(|w| w == b"-hush");
                assert!(!found, "{} has a secret", path.display());
            }
        }
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        for name in self.machines.lock().unwrap().iter() {
            let _ = self.latch(name, &["up", "--stop"]);
        }
        if std::thread::panicking() && std::env::var_os("KEEP").is_some() {
            return;
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// An agent on one machine: `latch mcp serve`, driven over stdio.
pub struct Agent {
    child: Child,
    lines: std::sync::mpsc::Receiver<Value>,
    next: u64,
    /// The `_meta` of its requests.
    meta: Value,
}

impl Agent {
    pub fn start(net: &Net, name: &str) -> Self {
        Self::with(net, name, &[])
    }

    pub fn with(net: &Net, name: &str, args: &[&str]) -> Self {
        Self::run(net.command(name, &net.program(name)), args)
    }

    /// As a program of its own, so that this test is no part of the agent and may approve.
    pub fn apart(net: &Net, name: &str) -> Self {
        let mut host = net.command(name, "/bin/sh");
        // A shell that names latch counts as its launcher, and not as the agent.
        host.env("BIN", net.program(name));
        host.args(["-c", "\"$BIN\" \"$@\"; true", "agent"]);
        Self::run(host, &[])
    }

    /// A client of MCP 2026-07-28, which says on each request what it can do, and no hello.
    pub fn modern(net: &Net, name: &str) -> Self {
        let mut agent = Self::spawn(net.command(name, &net.program(name)), &[]);
        agent.meta = json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {"extensions": {"io.modelcontextprotocol/tasks": {}}}});
        agent
    }

    fn run(command: Command, args: &[&str]) -> Self {
        let mut agent = Self::spawn(command, args);
        let hello = json!({"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}});
        assert!(agent.ask("initialize", hello)["result"].is_object());
        agent
    }

    fn spawn(mut command: Command, args: &[&str]) -> Self {
        let mut child = command
            .args(["mcp", "serve"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (tx, lines) = std::sync::mpsc::channel();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                let _ = tx.send(serde_json::from_str(&line).unwrap());
            }
        });
        Self {
            child,
            lines,
            next: 0,
            meta: Value::Null,
        }
    }

    pub fn send(&mut self, method: &str, mut params: Value) {
        self.next += 1;
        if self.meta.is_object() && params["_meta"].is_null() {
            params["_meta"] = self.meta.clone();
        }
        let request =
            json!({"jsonrpc": "2.0", "id": self.next, "method": method, "params": params});
        writeln!(self.child.stdin.as_mut().unwrap(), "{request}").unwrap();
    }

    /// Sends a notification.
    pub fn tell(&mut self, method: &str, params: Value) {
        let note = json!({"jsonrpc": "2.0", "method": method, "params": params});
        writeln!(self.child.stdin.as_mut().unwrap(), "{note}").unwrap();
    }

    /// The ID of the request sent last.
    pub fn last(&self) -> u64 {
        self.next
    }

    /// The next message, whatever it is.
    pub fn message(&self) -> Value {
        self.lines.recv_timeout(Duration::from_secs(30)).unwrap()
    }

    pub fn reply(&self) -> Value {
        self.reply_in(Duration::from_secs(30))
    }

    pub fn reply_in(&self, limit: Duration) -> Value {
        let end = Instant::now() + limit;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let message = self.lines.recv_timeout(left).unwrap();
            if message["id"] == self.next {
                return message;
            }
        }
    }

    pub fn ask(&mut self, method: &str, params: Value) -> Value {
        self.send(method, params);
        self.reply()
    }

    pub fn call(&mut self, tool: &str) -> Value {
        self.ask("tools/call", json!({"name": tool, "arguments": {}}))
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        // It waits for a call in flight, which a failed test leaves.
        if std::thread::panicking() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}
