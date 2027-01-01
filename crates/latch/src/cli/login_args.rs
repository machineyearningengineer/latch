//! Arguments of `latch login`, and the client secret it reads. A secret typed where it does not
//! belong is refused without being repeated.

use std::io::{IsTerminal, Read};

use latch_kernel::brand;
use zeroize::Zeroizing;

use crate::custody::read_hidden_tty;

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct LoginArgs {
    pub(super) route: String,
    pub(super) hub: Option<String>,
    pub(super) url: Option<String>,
    pub(super) client_secret_stdin: bool,
}

pub(super) fn usage() -> String {
    format!(
        "usage: {} login <server> [--hub <alias>] [--url <https://...>] [--client-secret-stdin]",
        brand::APP_NAME
    )
}

pub(super) fn parse(args: &[String]) -> Result<LoginArgs, String> {
    let mut out = LoginArgs::default();
    let mut route = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            flag @ ("--hub" | "--url") => {
                let value = it
                    .next()
                    .filter(|v| !v.starts_with('-'))
                    .ok_or_else(|| format!("{flag} requires a value"))?;
                if flag == "--hub" {
                    out.hub = Some(value.clone());
                } else {
                    out.url = Some(value.clone());
                }
            }
            "--client-secret-stdin" => out.client_secret_stdin = true,
            other if other.starts_with("--client-secret") => {
                return Err(
                    "a client secret is never an argument: use --client-secret-stdin, which asks for it or reads it from a pipe"
                        .to_owned(),
                );
            }
            other if other.starts_with('-') || route.is_some() => {
                return Err(format!("unexpected argument\n{}", usage()));
            }
            other => route = Some(other.to_owned()),
        }
    }
    out.route = route.ok_or_else(usage)?;
    Ok(out)
}

/// Reads the client secret from a pipe, or asks for it with echo off on a terminal.
pub(super) fn read_client_secret(route: &str) -> Result<Zeroizing<String>, String> {
    let raw = if std::io::stdin().is_terminal() {
        read_hidden_tty(&format!("Client secret for {route}")).map_err(|e| e.to_string())?
    } else {
        let mut buf = Zeroizing::new(String::new());
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed reading the client secret: {e}"))?;
        buf
    };
    let secret = Zeroizing::new(raw.trim().to_owned());
    if secret.is_empty() {
        return Err("empty client secret".to_owned());
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_flags_in_any_order() {
        let got = parse(&args(&[
            "--hub",
            "team",
            "google",
            "--client-secret-stdin",
            "--url",
            "https://example.com/mcp",
        ]))
        .unwrap();
        assert_eq!(got.route, "google");
        assert_eq!(got.hub.as_deref(), Some("team"));
        assert_eq!(got.url.as_deref(), Some("https://example.com/mcp"));
        assert!(got.client_secret_stdin);
        assert_eq!(parse(&args(&["google"])).unwrap().route, "google");
        assert!(parse(&args(&[])).is_err());
        assert!(parse(&args(&["google", "--hub"])).is_err());
    }

    #[test]
    fn a_secret_given_as_an_argument_is_refused_and_not_repeated() {
        for raw in [
            &["google", "--client-secret", "hush-1"][..],
            &["--client-secret", "hush-1"],
            &["google", "--client-secret=hush-1"],
            &["google", "--client-secret-stdin", "hush-1"],
            &["google", "--clientsecret=hush-1"],
        ] {
            let err = parse(&args(raw)).unwrap_err();
            assert!(!err.contains("hush-1"), "{err}");
        }
    }
}
