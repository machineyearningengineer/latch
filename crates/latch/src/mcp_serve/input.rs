//! Lines from stdin, read so that reading can stop with nothing lost.

use std::collections::VecDeque;
use std::io::{PipeReader, PipeWriter};
use std::os::fd::AsFd;
use std::sync::Arc;

use rustix::event::{PollFd, PollFlags, poll};
use tokio::sync::mpsc;

/// The client's lines, read on a plain thread: a read still blocked when `serve` stops must not
/// keep the process alive, as one on tokio's blocking pool would.
pub(super) struct Input<F = std::io::Stdin> {
    from: Arc<F>,
    /// Lines read before a pause, still to be handed out.
    kept: VecDeque<String>,
    reader: Option<Reader>,
    /// Stdin can be waited on without reading it. False for what `poll` does not take, such as
    /// a macOS terminal: its reader cannot be stopped.
    pausable: bool,
}

struct Reader {
    lines: mpsc::Receiver<String>,
    /// Dropped to stop the thread.
    stop: PipeWriter,
    thread: std::thread::JoinHandle<Rest>,
}

/// What a stopped reader leaves.
#[derive(Default)]
struct Rest {
    /// Bytes read after the last whole line.
    partial: Vec<u8>,
    /// Stdin ended, or gave something that is no line.
    ended: bool,
}

impl Input {
    pub(super) fn start() -> std::io::Result<Self> {
        Self::from(std::io::stdin())
    }
}

impl<F: AsFd + Send + Sync + 'static> Input<F> {
    fn from(from: F) -> std::io::Result<Self> {
        let mut fds = [PollFd::new(&from, PollFlags::IN)];
        let now = rustix::time::Timespec::default();
        let pausable =
            poll(&mut fds, Some(&now)).is_ok() && !fds[0].revents().contains(PollFlags::NVAL);
        let mut input = Self {
            from: Arc::new(from),
            kept: VecDeque::new(),
            reader: None,
            pausable,
        };
        input.read_on(Vec::new())?;
        Ok(input)
    }

    pub(super) fn pausable(&self) -> bool {
        self.pausable
    }

    fn read_on(&mut self, partial: Vec<u8>) -> std::io::Result<()> {
        let (stopped, stop) = std::io::pipe()?;
        let (tx, lines) = mpsc::channel(1);
        let (from, pausable) = (Arc::clone(&self.from), self.pausable);
        let thread =
            std::thread::spawn(move || read(&*from, partial, &tx, pausable.then_some(&stopped)));
        self.reader = Some(Reader {
            lines,
            stop,
            thread,
        });
        Ok(())
    }

    /// The next line; `None` once stdin has ended.
    pub(super) async fn next(&mut self) -> Option<String> {
        if let Some(line) = self.kept.pop_front() {
            return Some(line);
        }
        self.reader.as_mut()?.lines.recv().await
    }

    /// Stops reading, if the client has sent nothing that is still unhandled, and says whether
    /// it did. What arrives from then on stays in stdin. Otherwise reading goes on.
    pub(super) async fn pause(&mut self) -> std::io::Result<bool> {
        if !self.pausable || !self.kept.is_empty() {
            return Ok(false);
        }
        let Some(Reader {
            mut lines,
            stop,
            thread,
        }) = self.reader.take()
        else {
            return Ok(false);
        };
        drop(stop);
        while let Some(line) = lines.recv().await {
            self.kept.push_back(line);
        }
        // Its last act was to close the channel. A panic reads as the end of stdin.
        let rest = thread.join().unwrap_or(Rest {
            partial: Vec::new(),
            ended: true,
        });
        if rest.ended {
            return Ok(false);
        }
        if self.kept.is_empty() && rest.partial.is_empty() {
            return Ok(true);
        }
        self.read_on(rest.partial)?;
        Ok(false)
    }

    /// Reads on after a pause.
    pub(super) fn resume(&mut self) -> std::io::Result<()> {
        self.read_on(Vec::new())
    }
}

/// Sends whole lines until stdin ends, nobody takes them, or `stopped` hangs up.
fn read(
    from: &impl AsFd,
    mut buf: Vec<u8>,
    lines: &mpsc::Sender<String>,
    stopped: Option<&PipeReader>,
) -> Rest {
    let ended = Rest {
        partial: Vec::new(),
        ended: true,
    };
    let send =
        |line: Vec<u8>| String::from_utf8(line).is_ok_and(|line| lines.blocking_send(line).is_ok());
    let mut chunk = vec![0; 64 * 1024];
    // Where the search for a line's end goes on, so a long line is searched once.
    let mut searched = 0;
    loop {
        while let Some(at) = buf[searched..].iter().position(|b| *b == b'\n') {
            let rest = buf.split_off(searched + at + 1);
            buf.pop();
            searched = 0;
            if !send(std::mem::replace(&mut buf, rest)) {
                return ended;
            }
        }
        searched = buf.len();
        if let Some(stopped) = stopped {
            let mut fds = [
                PollFd::from_borrowed_fd(stopped.as_fd(), PollFlags::IN),
                PollFd::new(from, PollFlags::IN),
            ];
            match poll(&mut fds, None) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return ended,
            }
            if !fds[0].revents().is_empty() {
                return Rest {
                    partial: buf,
                    ended: false,
                };
            }
        }
        match rustix::io::read(from, &mut chunk) {
            // A last line may come without its newline.
            Ok(0) => {
                if !buf.is_empty() {
                    send(buf);
                }
                return ended;
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => return ended,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::io::Write as _;
    use std::time::Duration;

    use super::*;

    /// A pause succeeds only with nothing read and unhandled, and loses nothing either way.
    #[tokio::test]
    async fn a_pause_keeps_what_was_read() {
        let (from, mut client) = std::io::pipe().unwrap();
        let mut input = Input::from(from).unwrap();
        client.write_all(b"one\ntw").unwrap();
        assert_eq!(input.next().await.unwrap(), "one");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!input.pause().await.unwrap(), "half a line is unread");
        client.write_all(b"o\nthree\nfour\n").unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!input.pause().await.unwrap(), "whole lines are unread");
        assert!(!input.pause().await.unwrap(), "they still are");
        for line in ["two", "three", "four"] {
            assert_eq!(input.next().await.unwrap(), line);
        }
        assert!(input.pause().await.unwrap());
        client.write_all(b"five\nlast").unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        input.resume().unwrap();
        assert_eq!(input.next().await.unwrap(), "five");
        drop(client);
        assert_eq!(input.next().await.unwrap(), "last");
        assert!(!input.pause().await.unwrap(), "stdin has ended");
        assert_eq!(input.next().await, None);
    }

    /// What arrives during a pause stays where the next build reads it.
    #[tokio::test]
    async fn a_paused_reader_takes_nothing() {
        let (from, mut client) = std::io::pipe().unwrap();
        let mut next = from.try_clone().unwrap();
        let mut input = Input::from(from).unwrap();
        assert!(input.pause().await.unwrap());
        client.write_all(b"later\n").unwrap();
        drop(client);
        let mut left = String::new();
        std::io::Read::read_to_string(&mut next, &mut left).unwrap();
        assert_eq!(left, "later\n");
    }
}
