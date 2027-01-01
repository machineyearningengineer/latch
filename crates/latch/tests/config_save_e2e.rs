#![cfg(unix)]
#![allow(clippy::unwrap_used)]
//! Real-binary checks of commands that save `config.toml` and then store keys: once the config has
//! a new URL, the key stored must be the one given for it.

use std::io::Write as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use latch::config::{StatePaths, UserConfig};
use latch::custody::crypto::load_or_create_master_key;
use latch::store::Store;
use latch_kernel::brand;

const OLD: &str = "https://old.example/v1";
const NEW: &str = "https://new.example/v1";

/// A home whose `config.toml` is a link into the folder `dotfiles`.
struct Home {
    dir: tempfile::TempDir,
    paths: StatePaths,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let state = dir.path().join("s");
        let paths = StatePaths::from_root(state.clone(), Some(state.join("k")));
        paths.ensure_dirs().unwrap();
        let home = Self { dir, paths };
        std::fs::create_dir(home.dotfiles()).unwrap();
        std::fs::write(home.dotfiles().join("latch.toml"), "# mine\n").unwrap();
        symlink(home.dotfiles().join("latch.toml"), &home.paths.config_file).unwrap();
        home
    }

    fn dotfiles(&self) -> PathBuf {
        self.dir.path().join("dotfiles")
    }

    /// Lets files in `dotfiles` be replaced, but not the folder be read, so it can't be synced.
    /// False for a user it does not stop, such as root.
    fn close_folder(&self) -> bool {
        let mode = std::fs::Permissions::from_mode(0o300);
        std::fs::set_permissions(self.dotfiles(), mode).unwrap();
        std::fs::File::open(self.dotfiles()).is_err()
    }

    fn latch(&self, args: &[&str], input: &str) -> (i32, String) {
        let app = brand::APP_NAME.to_ascii_uppercase();
        let mut child = Command::new(env!("CARGO_BIN_EXE_latch"))
            .args(args)
            .env(format!("{app}_HOME"), &self.paths.root)
            .env(format!("{app}_MASTER_KEY_FILE"), self.paths.root.join("k"))
            .env("TEST_PASSPHRASE", "correct horse battery")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A command that reads nothing may have ended already.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let out = child.wait_with_output().unwrap();
        let text = [out.stdout, out.stderr].concat();
        (out.status.code().unwrap(), String::from_utf8(text).unwrap())
    }

    fn add(&self, url: &str, key: &str) -> (i32, String) {
        self.latch(&["add", "myapi", "--url", url, "--api-key-stdin"], key)
    }

    /// The URL in the config, and the key stored for the route.
    fn url_and_key(&self) -> (String, String) {
        let config = UserConfig::load(&self.paths.config_file).unwrap();
        let store = Store::open(&self.paths.db_file).unwrap();
        let owner = store.ensure_local_owner(1).unwrap();
        let account = store.get_account(owner, "myapi").unwrap().unwrap().id;
        let sealed = store.get_secret(account).unwrap().unwrap().ciphertext;
        let file = self.paths.root.join("k");
        let master = load_or_create_master_key(&self.paths.root, Some(&file)).unwrap();
        let key = master.unseal(&account, &sealed).unwrap();
        let key: serde_json::Value = serde_json::from_slice(key.as_slice()).unwrap();
        let url = config.routes["myapi"].url.clone().unwrap();
        (url, key["value"].as_str().unwrap().to_owned())
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let mode = std::fs::Permissions::from_mode(0o700);
        let _ = std::fs::set_permissions(self.dotfiles(), mode);
    }
}

fn warned((code, said): (i32, String), file: &Path) {
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("warning: "), "{said}");
    assert!(said.contains(&file.display().to_string()), "{said}");
}

/// The config has the new URL by then, so stopping would send the old key there.
#[test]
fn a_new_key_is_stored_though_the_configs_folder_cannot_be_synced() {
    let home = Home::new();
    let (code, said) = home.add(OLD, "old-key");
    assert!(code == 0 && !said.contains("warning"), "{said}");
    if !home.close_folder() {
        return;
    }
    warned(home.add(NEW, "new-key"), &home.dotfiles());
    assert_eq!(home.url_and_key(), (NEW.to_owned(), "new-key".to_owned()));
}

/// `latch receive` applies what it is sent in the same way.
#[test]
fn restored_keys_are_stored_though_the_configs_folder_cannot_be_synced() {
    let from = Home::new();
    let (code, said) = from.add(NEW, "new-key");
    assert_eq!(code, 0, "{said}");
    let archive = from.dir.path().join("out.latch").display().to_string();
    let pass = ["--passphrase-env", "TEST_PASSPHRASE"];
    let (code, said) = from.latch(&["backup", &archive, pass[0], pass[1]], "");
    assert_eq!(code, 0, "{said}");

    for replace in [&[][..], &["--replace"]] {
        let home = Home::new();
        let (code, said) = home.add(OLD, "old-key");
        assert_eq!(code, 0, "{said}");
        if !home.close_folder() {
            return;
        }
        let args = [&["restore", &archive, pass[0], pass[1]], replace].concat();
        warned(home.latch(&args, ""), &home.dotfiles());
        assert_eq!(home.url_and_key(), (NEW.to_owned(), "new-key".to_owned()));
    }
}

/// A URL that is refused can have a login or a token in it.
#[test]
fn a_refused_url_is_not_repeated() {
    let home = Home::new();
    for url in [
        "hush",
        "https://me:hush@x.example:hush/",
        "ftp://me:hush@x.example/?key=hush",
    ] {
        let (code, said) = home.add(url, "key");
        assert!(code != 0 && said.contains("invalid URL: "), "{said}");
        assert!(!said.contains("hush"), "{said}");
    }
}
