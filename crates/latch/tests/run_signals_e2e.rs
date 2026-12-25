//! Whatever signal ends `latch run`, it leaves no lease behind, its command gets the signal once,
//! and its caller sees it.
#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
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

    /// Runs `caller` in bash, in a process group of its own as from a terminal. Its `"$@"` is
    /// `latch run` of `sh -c script`. Returns once the script made `$DIR/ready`.
    fn run(&self, caller: &str, script: &str) -> Run {
        let _ = std::fs::remove_file(self.tmp.join("ready"));
        let run = self
            .cmd("/bin/bash")
            .args(["-c", caller, "bash", self.bin])
            .args(["run", "--route", "myapi", "--", "/bin/sh", "-c"])
            // `latch run` clears the command's env.
            .arg(format!("DIR='{}'; {script}", self.tmp.display()))
            .env("DIR", &self.tmp)
            .process_group(0)
            .spawn()
            .unwrap();
        let run = Run(run);
        self.wait_for("ready");
        assert_eq!(self.leases(), 1, "the run has a lease");
        run
    }

    fn wait_for(&self, file: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.tmp.join(file).exists() {
            assert!(Instant::now() < deadline, "no {file}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn top(&self) -> serde_json::Value {
        serde_json::from_slice(&self.latch(&["top", "--json"]).stdout).unwrap()
    }

    fn leases(&self) -> usize {
        self.top()["active_leases"].as_array().unwrap().len()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.latch(&["up", "--stop"]);
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

/// A `latch run`; its whole group is stopped when the test is over.
struct Run(Child);

impl Run {
    fn pid(&self) -> Pid {
        Pid::from_raw(i32::try_from(self.0.id()).unwrap()).unwrap()
    }

    fn wait(&mut self) -> ExitStatus {
        self.0.wait().unwrap()
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = kill_process_group(self.pid(), Signal::KILL);
        let _ = self.0.wait();
    }
}

const LATCH: &str = "exec \"$@\"";
const SLEEP: &str = "touch \"$DIR/ready\"; exec sleep 60";

#[test]
fn ctrl_c_leaves_no_lease_and_waits_for_the_command_to_clean_up() {
    let env = Env::new();
    let mut run = env.run(
        LATCH,
        "trap 'sleep 1; touch \"$DIR/cleaned\"; exit 7' INT
         touch \"$DIR/ready\"; while :; do sleep 0.1; done",
    );
    kill_process_group(run.pid(), Signal::INT).unwrap();
    let status = run.wait();
    assert_eq!(env.leases(), 0, "a leftover lease");
    assert!(env.tmp.join("cleaned").exists(), "latch left first");
    assert_eq!(status.signal(), Some(Signal::INT.as_raw()), "{status}");
}

/// Bash goes on with a script after a command that Ctrl-C did not end.
#[test]
fn ctrl_c_stops_a_script_that_calls_latch_run() {
    let env = Env::new();
    let mut run = env.run("\"$@\"; touch \"$DIR/went-on\"", SLEEP);
    kill_process_group(run.pid(), Signal::INT).unwrap();
    let status = run.wait();
    assert!(!env.tmp.join("went-on").exists(), "the script went on");
    assert_eq!(status.signal(), Some(Signal::INT.as_raw()), "{status}");
    assert_eq!(env.leases(), 0, "a leftover lease");
}

#[test]
fn latch_ends_by_the_signal_it_got_and_leaves_no_lease() {
    let env = Env::new();
    for signal in [Signal::INT, Signal::QUIT, Signal::TERM, Signal::HUP] {
        let mut run = env.run(LATCH, SLEEP);
        kill_process_group(run.pid(), signal).unwrap();
        let status = run.wait();
        assert_eq!(status.signal(), Some(signal.as_raw()), "{status}");
        assert_eq!(env.leases(), 0, "a leftover lease after {signal:?}");
    }
}

/// `timeout` and `kill -- -PGID` signal the whole group.
#[test]
fn a_signal_to_the_group_reaches_the_command_once() {
    let env = Env::new();
    let program = env.tmp.join("count.py");
    std::fs::write(&program, COUNT).unwrap();
    for (signal, name) in [(Signal::TERM, "TERM"), (Signal::HUP, "HUP")] {
        let got = env.tmp.join(name);
        let count = format!("exec /usr/bin/python3 \"$DIR/count.py\" \"$DIR\" {name}");
        let mut run = env.run(LATCH, &count);
        kill_process_group(run.pid(), signal).unwrap();
        let status = run.wait();
        assert_eq!(status.signal(), Some(signal.as_raw()), "{status}");
        assert_eq!(env.leases(), 0, "a leftover lease after {signal:?}");
        env.wait_for(name);
        assert_eq!(std::fs::read_to_string(got).unwrap(), "1", "{signal:?}");
    }
}

/// Writes how often the signal came to a file of its name, a second after the first.
const COUNT: &str = r#"
import os, signal, sys, time
folder, name = sys.argv[1:]
count = 0
def came(*_):
    global count
    count += 1
signal.signal(getattr(signal, "SIG" + name), came)
open(folder + "/ready", "w").close()
while not count:
    time.sleep(0.01)
end = time.monotonic() + 1
while time.monotonic() < end:
    time.sleep(0.01)
with open(folder + "/part", "w") as f:
    f.write(str(count))
os.rename(folder + "/part", folder + "/" + name)
"#;

#[test]
fn a_signal_to_latch_alone_ends_latch_and_the_lease_at_once() {
    let env = Env::new();
    for signal in [Signal::TERM, Signal::HUP] {
        let mut run = env.run(LATCH, SLEEP);
        let start = Instant::now();
        kill_process(run.pid(), signal).unwrap();
        let status = run.wait();
        assert!(start.elapsed() < Duration::from_secs(30), "{signal:?}");
        assert_eq!(status.signal(), Some(signal.as_raw()), "{status}");
        assert_eq!(env.leases(), 0, "a leftover lease after {signal:?}");
    }
}

/// The daemon ends the lease once it runs again.
#[test]
fn a_stuck_daemon_does_not_keep_latch() {
    let env = Env::new();
    let daemon = i32::try_from(env.top()["pid"].as_i64().unwrap()).unwrap();
    let daemon = Pid::from_raw(daemon).unwrap();
    let mut run = env.run(LATCH, SLEEP);
    kill_process(daemon, Signal::STOP).unwrap();
    let start = Instant::now();
    kill_process(run.pid(), Signal::TERM).unwrap();
    while run.0.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let took = start.elapsed();
    kill_process(daemon, Signal::CONT).unwrap();
    assert!(took < Duration::from_secs(30), "latch waited for it");
    let deadline = Instant::now() + Duration::from_secs(10);
    while env.leases() > 0 {
        assert!(Instant::now() < deadline, "a leftover lease");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_command_that_another_signal_ended_reports_it() {
    let env = Env::new();
    let run = env.latch(&[
        "run",
        "--route",
        "myapi",
        "--",
        "/bin/sh",
        "-c",
        "kill -9 $$",
    ]);
    assert_eq!(run.status.code(), Some(137));
}

#[test]
fn a_command_that_cannot_start_leaves_no_lease() {
    let env = Env::new();
    let run = env.latch(&["run", "--route", "myapi", "--", "/nonexistent/command"]);
    assert_eq!(run.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&run.stderr).contains("failed running"));
    assert_eq!(env.leases(), 0, "a leftover lease");
}

/// Under `nohup`, neither latch nor its command ends with the terminal.
#[test]
fn a_signal_latch_was_told_to_ignore_ends_nothing() {
    let env = Env::new();
    let mut run = env.run(
        "trap '' HUP; exec \"$@\"",
        "touch \"$DIR/ready\"; while [ ! -e \"$DIR/go\" ]; do sleep 0.1; done; exit 5",
    );
    kill_process_group(run.pid(), Signal::HUP).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    std::fs::write(env.tmp.join("go"), "").unwrap();
    assert_eq!(run.wait().code(), Some(5));
    assert_eq!(env.leases(), 0, "a leftover lease");
}
