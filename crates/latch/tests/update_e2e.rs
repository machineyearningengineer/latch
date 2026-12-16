//! Exercise the installed binary, including a real exec and a connection kept
//! open across the first idle check. No connection to the user's daemon.
#![allow(clippy::unwrap_used)]
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::{
    fs::{DirBuilderExt, MetadataExt},
    net::UnixStream,
};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn replacement_waits_for_connection_and_execs_in_place() {
    let root = std::path::Path::new("/tmp").join(format!("la-{}", uuid::Uuid::now_v7()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let bin = root.join("latch");
    fs::copy(env!("CARGO_BIN_EXE_latch"), &bin).unwrap();
    let socket = root.join("data.sock");
    let mut daemon = Daemon(
        Command::new(&bin)
            .args(["up", "--foreground"])
            .env("LATCH_HOME", &root)
            .env("LATCH_MASTER_KEY_FILE", root.join("key"))
            .env("LATCH_HTTP_PORT", "0")
            .env("LATCH_AUTO_RESTART", "1")
            .spawn()
            .unwrap(),
    );
    let wait = |ready: &dyn Fn() -> bool| {
        let start = Instant::now();
        while !ready() {
            assert!(start.elapsed() < Duration::from_secs(25));
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    wait(&|| socket.exists());
    let mut connection = UnixStream::connect(&socket).unwrap();
    connection
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    connection.write_all(b"{\"op\":\"top\"}\n").unwrap();
    let mut line = String::new();
    BufReader::new(&connection).read_line(&mut line).unwrap();
    let top: serde_json::Value = serde_json::from_str(&line).unwrap();
    let addr = top["snapshot"]["http_addr"].as_str().unwrap();
    let mut idle = std::net::TcpStream::connect(addr).unwrap();
    idle.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(idle, "GET / HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
    line.clear();
    BufReader::new(&idle).read_line(&mut line).unwrap();
    assert!(line.starts_with("HTTP/1.1"));
    // The data socket handles one RPC per connection. Hold a new one
    // across the first update check, alongside the idle HTTP pool.
    drop(connection);
    let mut connection = UnixStream::connect(&socket).unwrap();
    connection
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let identity = |m: fs::Metadata| (m.ino(), m.ctime(), m.ctime_nsec());
    let old = identity(socket.metadata().unwrap());
    fs::copy(&bin, root.join("new")).unwrap();
    fs::rename(root.join("new"), &bin).unwrap();
    std::thread::sleep(Duration::from_secs(12));
    assert_eq!(identity(socket.metadata().unwrap()), old);
    let ping = |stream: &mut UnixStream| {
        stream.write_all(b"{\"op\":\"ping\"}\n").unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let response: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["pid"], daemon.0.id());
        assert_eq!(response["schema"], latch::store::schema::SCHEMA_VERSION);
    };
    ping(&mut connection);
    drop(connection);
    wait(&|| socket.metadata().is_ok_and(|m| identity(m) != old));
    ping(&mut UnixStream::connect(&socket).unwrap());
    let mut ctl = UnixStream::connect(root.join("ctl.sock")).unwrap();
    ctl.write_all(b"{\"op\":\"shutdown\"}\n").unwrap();
    assert!(daemon.0.wait().unwrap().success());
    fs::remove_dir_all(root).unwrap();
}
