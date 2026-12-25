//! What a stdio child writes to stderr, kept for `latch logs`.

use std::collections::VecDeque;
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader};
use tokio::process::ChildStderr;
use tokio::sync::Mutex;

/// Most lines kept for one route.
pub(super) const RING_CAPACITY: usize = 200;

/// Longest line kept whole. A longer one is kept in pieces.
const LINE_BYTES: u64 = 64 * 1024;

/// Keeps the child's last lines in `ring` until it closes stderr. Bytes that are not UTF-8 are
/// replaced, never an end: a child that logs to a pipe closed on it may die.
pub(super) async fn keep(stderr: ChildStderr, ring: Arc<Mutex<VecDeque<String>>>) {
    let mut stderr = BufReader::new(stderr);
    let mut line = Vec::new();
    while let Ok(1..) = (&mut stderr)
        .take(LINE_BYTES)
        .read_until(b'\n', &mut line)
        .await
    {
        let text = String::from_utf8_lossy(&line);
        let text = text.strip_suffix('\n').unwrap_or(&text);
        let text = text.strip_suffix('\r').unwrap_or(text).to_owned();
        line.clear();
        let mut ring = ring.lock().await;
        if ring.len() >= RING_CAPACITY {
            ring.pop_front();
        }
        ring.push_back(text);
    }
}
