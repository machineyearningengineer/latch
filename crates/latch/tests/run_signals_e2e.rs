//! `latch run` outlives its command whatever signal comes, and leaves no lease behind.
#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use latch_kernel::brand;
use rustix::process::{Pid, Signal, kill_process, kill_process_group};

struct Env {
    bin: &'static str,
    tmp: PathBuf,
}

impl Env {
    /// A daemon with one HTTP route, so `latch run` can mint a lease; nothing calls it.
    fn new() -> Self {
        let short_id = &uuid::Uuid::now_v7().simple().to_string()[24..];
        let env = Self {
            bin: env!("CARGO_BIN_EXE_latch"),
            // Unix socket paths must stay short.
            tmp: PathBuf::from(format!("/tmp/lt-run-{short_id}")),
        };
        std::fs::create_dir_all(&env.tmp).unwrap();
        let mut add = env
            .cmd(env.bin)
            .args(["add", "myapi", "--api-key-stdin"])
            .args(["--url", "http://127.0.0.1:9"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        add.stdin.take().unwrap().write_all(b"sk-test\n").unwrap();
        assert!(add.wait().unwrap().success(), "add failed");
        assert!(env.latch(&["up"]).status.success(), "up failed");
        env
    }

    fn cmd(&self, program: &str) -> Command {
        let app = brand::APP_NAME.to_ascii_uppercase();
        let mut cmd = Command::new(program);
        cmd.env(format!("{app}_HOME"), self.tmp.join("s"))
            .env(format!("{app}_MASTER_KEY_FILE"), self.tmp.join("k"))
            .env_remove(brand::LEASE_ENV);
        cmd
    }

    fn latch(&self, args: &[&str]) -> std::process::Output {
        self.cmd(self.bin).args(args).output().unwrap()
    }

    /// Starts `sh -c script` under `latch run`, itself started by `sh -c "<before> exec ..."`, in
    /// a process group of its own as from a terminal. Returns once the script made `$DIR/ready`.
    fn run(&self, before: &str, script: &str) -> Run {
        let run = self
            .cmd("/bin/sh")
            .args(["-c", &format!("{before} exec \"$@\""), "sh", self.bin])
            .args(["run", "--route", "myapi", "--", "/bin/sh", "-c"])
            // `latch run` clears the command's env.
            .arg(format!("DIR='{}'; {script}", self.tmp.display()))
            .process_group(0)
            .spawn()
            .unwrap();
        let run = Run(run);
        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.tmp.join("ready").exists() {
            assert!(Instant::now() < deadline, "the command never started");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(self.leases(), 1, "the run has a lease");
        run
    }

    fn leases(&self) -> usize {
        let top = self.latch(&["top", "--json"]).stdout;
        let top: serde_json::Value = serde_json::from_slice(&top).unwrap();
        top["active_leases"].as_array().unwrap().len()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.latch(&["up", "--stop"]);
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

/// A `latch run`; its whole group is stopped if the test fails first.
struct Run(Child);

impl Run {
    fn pid(&self) -> Pid {
        Pid::from_raw(i32::try_from(self.0.id()).unwrap()).unwrap()
    }

    fn code(&mut self) -> Option<i32> {
        self.0.wait().unwrap().code()
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = kill_process_group(self.pid(), Signal::KILL);
        let _ = self.0.wait();
    }
}

#[test]
fn ctrl_c_leaves_no_lease_and_waits_for_the_command_to_clean_up() {
    let env = Env::new();
    let mut run = env.run(
        "",
        "trap 'sleep 1; touch \"$DIR/cleaned\"; exit 7' INT
         touch \"$DIR/ready\"; while :; do sleep 0.1; done",
    );
    kill_process_group(run.pid(), Signal::INT).unwrap();
    let code = run.code();
    assert_eq!(env.leases(), 0, "a leftover lease");
    assert!(env.tmp.join("cleaned").exists(), "latch left first");
    assert_eq!(code, Some(7));
}

#[test]
fn a_signal_sent_to_latch_alone_ends_the_command_and_the_lease() {
    let env = Env::new();
    for (signal, code) in [(Signal::TERM, 143), (Signal::HUP, 129)] {
        let _ = std::fs::remove_file(env.tmp.join("ready"));
        let mut run = env.run("", "touch \"$DIR/ready\"; exec sleep 60");
        kill_process(run.pid(), signal).unwrap();
        let got = run.code();
        assert_eq!(env.leases(), 0, "a leftover lease after {signal:?}");
        assert_eq!(got, Some(code));
    }
}

#[test]
fn a_command_that_cannot_start_leaves_no_lease() {
    let env = Env::new();
    let run = env.latch(&["run", "--route", "myapi", "--", "/nonexistent/command"]);
    assert_eq!(run.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&run.stderr).contains("failed running"));
    assert_eq!(env.leases(), 0, "a leftover lease");
}

/// A command started under `nohup` still ignores a closed terminal.
#[test]
fn a_command_keeps_the_signals_it_was_told_to_ignore() {
    let env = Env::new();
    let mut run = env.run(
        "trap '' HUP;",
        "touch \"$DIR/ready\"; while [ ! -e \"$DIR/go\" ]; do sleep 0.1; done; exit 5",
    );
    kill_process_group(run.pid(), Signal::HUP).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    std::fs::write(env.tmp.join("go"), "").unwrap();
    assert_eq!(run.code(), Some(5));
    assert_eq!(env.leases(), 0, "a leftover lease");
}
