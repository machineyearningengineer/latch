//! Runs one latch command on another machine over SSH, and reads who answered.

use std::process::Stdio;
use std::time::Duration;

use latch_kernel::brand::APP_NAME;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};

use crate::action_card::escape_controls;
use crate::process::scrubbed_command;

/// Longest a machine takes to answer an agent's connection.
const ANSWER: Duration = Duration::from_secs(30);
/// Longest a person has to answer SSH's own questions.
const PERSON: Duration = Duration::from_secs(300);
/// A login banner can come before the answer.
const MAX_BANNER: u64 = 64 * 1024;
/// What SSH needs to find an agent's keys, or to ask for a passphrase.
const SSH_ENV: &[&str] = &[
    "SSH_AUTH_SOCK",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "DISPLAY",
    "WAYLAND_DISPLAY",
];

/// Who runs `ssh`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum By {
    /// An agent's call: nobody can answer a question, and a new host key is refused.
    Agent,
    /// A person, who may be asked to accept a host key or type a passphrase.
    Person,
}

/// The command to run there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Role {
    /// `latch home serve`: uses the logins.
    Serve,
    /// `latch home end`: one end of a move.
    End,
}

impl Role {
    fn word(self) -> &'static str {
        match self {
            Self::Serve => "serve",
            Self::End => "end",
        }
    }
}

/// The first line either command writes. Fields may be added: an older one ignores them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Hello {
    /// The generation of what follows.
    pub(crate) latch_home: u16,
    pub(crate) role: Role,
    pub(crate) machine_id: String,
    pub(crate) version: String,
    /// Whether a key that approves is enrolled there.
    #[serde(default)]
    pub(crate) enrolled: bool,
    /// Why nothing follows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) refused: Option<String>,
}

pub(crate) const GENERATION: u16 = 1;

/// An SSH destination (`user@host`, a name from the SSH config, or `ssh://user@host:port`).
/// Nothing `ssh` or a shell could read as an option or a command passes.
pub(crate) fn destination(raw: &str) -> Result<&str, String> {
    let rest = raw.strip_prefix("ssh://").unwrap_or(raw);
    let plain = |c: char| c.is_ascii_alphanumeric() || "._-:[]%@".contains(c);
    let parts: Vec<&str> = rest.split('@').collect();
    let fits = raw.len() <= 255
        && rest.chars().all(plain)
        && parts.len() <= 2
        && parts.iter().all(|p| !p.is_empty() && !p.starts_with('-'));
    fits.then_some(raw).ok_or_else(|| {
        format!(
            "'{}' is not an SSH destination (user@host)",
            escape_controls(raw)
        )
    })
}

/// A running command there. Dropping it ends `ssh`.
pub(crate) struct Remote {
    pub(crate) hello: Hello,
    pub(crate) input: ChildStdin,
    pub(crate) output: BufReader<ChildStdout>,
    pub(crate) child: Child,
}

/// Runs `role`'s command on `dest` and reads its first line. An error names `dest`. What `hello`
/// refuses is for the caller to read.
pub(crate) async fn connect(dest: &str, role: Role, by: By) -> Result<Remote, String> {
    let dest = destination(dest)?;
    let env: Vec<_> = SSH_ENV
        .iter()
        .filter_map(|key| Some((*key, std::env::var_os(key)?)))
        .collect();
    let mut command = scrubbed_command("ssh", env).map_err(|e| e.to_string())?;
    let (batch, unknown_host) = match by {
        By::Agent => ("BatchMode=yes", "StrictHostKeyChecking=yes"),
        By::Person => ("BatchMode=no", "StrictHostKeyChecking=ask"),
    };
    command.arg("-T");
    for option in [
        batch,
        unknown_host,
        "ConnectTimeout=10",
        "ServerAliveInterval=5",
        "ServerAliveCountMax=3",
        "ControlPath=none",
        "ForwardAgent=no",
        "ForwardX11=no",
        "ClearAllForwardings=yes",
        "PermitLocalCommand=no",
    ] {
        command.args(["-o", option]);
    }
    // A constant: `dest` is the only word here from outside. A command's PATH is short over SSH.
    command.args(["--", dest]).arg(format!(
        "sh -c 'PATH=\"$PATH:$HOME/.local/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/home/linuxbrew/.linuxbrew/bin\"; export PATH; exec {APP_NAME} home {}'",
        role.word()
    ));
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    let mut child = tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("cannot run ssh: {e}"))?;
    let (Some(input), Some(output), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        return Err("cannot run ssh: no pipes".to_owned());
    };
    let said = tokio::spawn(last_line(stderr));
    let mut output = BufReader::new(output);
    let limit = if by == By::Agent { ANSWER } else { PERSON };
    let hello = match tokio::time::timeout(limit, hello(&mut output)).await {
        Err(_) => {
            return Err(format!(
                "cannot reach {dest}: no answer in {} seconds",
                limit.as_secs()
            ));
        }
        Ok(Some(hello)) => hello,
        Ok(None) => {
            let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
            let code = status.ok().and_then(Result::ok).and_then(|s| s.code());
            let said = tokio::time::timeout(Duration::from_secs(1), said).await;
            let said = said.ok().and_then(Result::ok).unwrap_or_default();
            return Err(match code {
                Some(127) => format!("{APP_NAME} is not installed on {dest}"),
                Some(2) => format!("{APP_NAME} on {dest} is too old for this. Update it there"),
                _ if said.is_empty() => format!("cannot reach {dest}"),
                _ => format!("cannot reach {dest}: {said}"),
            });
        }
    };
    if hello.latch_home != GENERATION {
        return Err(format!(
            "{APP_NAME} on {dest} ({}) and here do not understand each other. Update the older one",
            escape_controls(&hello.version)
        ));
    }
    if hello.role != role {
        return Err(format!(
            "the SSH key for {dest} may only use the logins there. Run the move on {dest} itself, or use an SSH login that has a shell there"
        ));
    }
    Ok(Remote {
        hello,
        input,
        output,
        child,
    })
}

/// The first line that is a [`Hello`]: a login can print before it.
async fn hello(output: &mut BufReader<ChildStdout>) -> Option<Hello> {
    let mut banner = output.take(MAX_BANNER);
    let mut line = Vec::new();
    loop {
        line.clear();
        if banner.read_until(b'\n', &mut line).await.ok()? == 0 {
            return None;
        }
        if let Ok(hello) = serde_json::from_slice(&line) {
            return Some(hello);
        }
    }
}

/// What `ssh` said last. Read to the end, so it never blocks.
async fn last_line(stderr: tokio::process::ChildStderr) -> String {
    let mut reader = BufReader::new(stderr);
    let (mut line, mut last) = (Vec::new(), String::new());
    loop {
        line.clear();
        match (&mut reader).take(4096).read_until(b'\n', &mut line).await {
            Ok(n) if n > 0 => {}
            _ => return last,
        }
        let text = String::from_utf8_lossy(&line);
        if !text.trim().is_empty() {
            last = escape_controls(text.trim());
        }
    }
}
