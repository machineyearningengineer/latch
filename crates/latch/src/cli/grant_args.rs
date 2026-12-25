//! The flags of `latch grant`. A flag it does not know, or a value it cannot read, is an error:
//! ignoring one would hand out a wider grant than was asked for.

use std::collections::BTreeSet;

use latch_kernel::{RouteKey, parse_money_micros};

const DEFAULT_TTL_SECS: u64 = 3_600;
const VALUES: [&str; 6] = [
    "--hub",
    "--route",
    "--budget",
    "--ttl",
    "--holder-pk",
    "--save-as",
];

#[derive(Debug, Default)]
pub struct GrantArgs {
    pub hub: String,
    pub routes: BTreeSet<RouteKey>,
    pub budget_micros: Option<u64>,
    pub read_only: bool,
    pub ttl_secs: u64,
    pub holder_pk: Option<[u8; 32]>,
    pub save_as: Option<String>,
}

pub fn parse(args: &[String]) -> Result<GrantArgs, String> {
    let mut out = GrantArgs::default();
    let (mut hub, mut budget, mut ttl) = (None, None, None);
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        let placeholder = match flag.as_str() {
            "--read-only" => {
                out.read_only = true;
                continue;
            }
            "--hub" | "--save-as" => "<alias>",
            "--route" => "<route>",
            "--budget" => "<amount>",
            "--ttl" => "<seconds>",
            "--holder-pk" => "<public key>",
            other => return Err(unknown(other, &VALUES, "--read-only")),
        };
        let value = value(rest.next(), flag, placeholder)?;
        let invalid = |e: &dyn std::fmt::Display| format!("invalid {flag} '{value}': {e}");
        // Of a repeated flag, the first counts; `--route` adds up.
        match flag.as_str() {
            "--hub" => _ = hub.get_or_insert_with(|| value.clone()),
            "--save-as" => _ = out.save_as.get_or_insert_with(|| value.clone()),
            "--route" => {
                _ = out
                    .routes
                    .insert(RouteKey::parse(value).map_err(|e| invalid(&e))?)
            }
            "--budget" => {
                let amount = parse_money_micros(value).map_err(|e| invalid(&e))?;
                budget.get_or_insert(amount.micros);
            }
            "--ttl" => match value.parse::<u64>() {
                Ok(secs) if secs > 0 => _ = ttl.get_or_insert(secs),
                _ => return Err(invalid(&"expected a whole number of seconds, such as 3600")),
            },
            _ => {
                let pk = crate::grant_bundle::decode_ed25519_32(value, flag)?;
                out.holder_pk.get_or_insert(pk);
            }
        }
    }
    if out.holder_pk.is_some() && out.save_as.is_some() {
        return Err(
            "--holder-pk cannot be combined with --save-as (private key lives in target VM)".into(),
        );
    }
    out.hub = hub.ok_or("--hub <alias> is required")?;
    out.budget_micros = budget;
    out.ttl_secs = ttl.unwrap_or(DEFAULT_TTL_SECS);
    Ok(out)
}

/// The value after `flag`, or an error if there is none.
pub fn value<'a>(
    next: Option<&'a String>,
    flag: &str,
    placeholder: &str,
) -> Result<&'a String, String> {
    // A base64url key may start with a dash. No other value does.
    next.filter(|v| !v.is_empty() && (flag == "--holder-pk" || !v.starts_with('-')))
        .ok_or_else(|| format!("{flag} needs a value: {flag} {placeholder}"))
}

/// The error for `arg`, with a hint if it is a flag written with `=`. `values` are the flags
/// that take a value, and `switch` is the one that does not.
pub fn unknown(arg: &str, values: &[&str], switch: &str) -> String {
    match arg.split_once('=') {
        Some((flag, _)) if flag == switch => format!("{switch} takes no value"),
        Some((flag, value)) if values.contains(&flag) => {
            format!("unknown argument '{arg}': write it as {flag} {value}")
        }
        _ => format!("unknown argument '{arg}'"),
    }
}
