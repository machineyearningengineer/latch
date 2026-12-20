//! `latch oidc`: set up and rotate this machine's OIDC issuer.
//!
//! There is deliberately no command that prints or exports a token.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use latch_kernel::brand;
use url::Url;

use super::hub::{flag_value, resolve_hub_state_dir};
use crate::config::StatePaths;
use crate::custody::crypto::{MasterKey, load_hub_master_key, load_or_create_master_key};
use crate::custody::http::{build_safe_client, validate_outbound_url};
use crate::oidc::{Issuer, IssuerKey, KeyBackend, KeyState, OidcError, validate_issuer_url};
use crate::process::ensure_not_inside_lease;

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// Largest JWKS document `rotate --activate` reads.
const MAX_JWKS_BYTES: usize = 64 * 1024;

pub(super) async fn cmd_oidc(args: &[String]) -> ExitCode {
    let result = match args.first().map(String::as_str) {
        Some("init") => init(args),
        Some("publish") => publish(args),
        Some("rotate") => rotate(args).await,
        Some("status") => status(args),
        _ => {
            eprintln!(
                "usage: {app} oidc init --issuer <https-url> [--id <name>] [--key auto|enclave|software]\n       \
                 {app} oidc publish --out <dir>\n       \
                 {app} oidc rotate --prepare [--key auto|enclave|software] | --activate\n       \
                 {app} oidc status\n\
                 Each takes --hub [--state-dir <dir>] [--master-key-file <path>] to act on a Hub's issuer.",
                app = brand::APP_NAME
            );
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Where the issuer state lives and the master key that seals it.
struct Custody {
    state_dir: PathBuf,
    master: MasterKey,
}

fn custody(args: &[String]) -> Result<Custody, Box<dyn std::error::Error>> {
    ensure_not_inside_lease()?;
    if args.iter().any(|a| a == "--hub") {
        let state_dir = resolve_hub_state_dir(args);
        let key_file = flag_value(args, "--master-key-file").map(PathBuf::from);
        let master = load_hub_master_key(&state_dir, key_file.as_deref())?;
        return Ok(Custody { state_dir, master });
    }
    let paths = StatePaths::resolve()?;
    let master = load_or_create_master_key(&paths.root, paths.master_key_override.as_deref())?;
    Ok(Custody {
        state_dir: paths.root,
        master,
    })
}

fn load(custody: &Custody) -> Result<Issuer, OidcError> {
    Issuer::load(&custody.state_dir)?.ok_or(OidcError::NotInitialized)
}

fn init(args: &[String]) -> CliResult {
    let issuer_url = flag_value(args, "--issuer").ok_or("provide --issuer <https-url>")?;
    validate_issuer_url(&issuer_url)?;
    let custody = custody(args)?;
    if Issuer::load(&custody.state_dir)?.is_some() {
        return Err(OidcError::AlreadyInitialized.into());
    }
    let instance = match flag_value(args, "--id") {
        Some(id) => id,
        None => new_instance_id()?,
    };
    let key = new_key(args, &custody.master)?;
    let issuer = Issuer::new(&issuer_url, &instance, key, now())?;
    issuer.save(&custody.state_dir)?;
    print_status(&issuer);
    println!(
        "next: {} oidc publish --out <dir>, then host <dir> at {}",
        brand::APP_NAME,
        issuer.issuer()
    );
    Ok(())
}

fn publish(args: &[String]) -> CliResult {
    let out = flag_value(args, "--out").ok_or("provide --out <dir>")?;
    let custody = custody(args)?;
    let mut issuer = load(&custody)?;
    let written = issuer.publish(std::path::Path::new(&out), now())?;
    issuer.save(&custody.state_dir)?;
    for path in written {
        println!("wrote {}", path.display());
    }
    Ok(())
}

async fn rotate(args: &[String]) -> CliResult {
    let prepare = args.iter().any(|a| a == "--prepare");
    let activate = args.iter().any(|a| a == "--activate");
    if prepare == activate {
        return Err("provide one of --prepare or --activate".into());
    }
    let custody = custody(args)?;
    let mut issuer = load(&custody)?;
    if prepare {
        let key = new_key(args, &custody.master)?;
        let kid = key.kid().to_owned();
        issuer.prepare(key, now())?;
        issuer.save(&custody.state_dir)?;
        println!("prepared {kid}");
        println!(
            "next: {app} oidc publish, upload the files, then {app} oidc rotate --activate",
            app = brand::APP_NAME
        );
        return Ok(());
    }
    let live = fetch_jwks(&issuer.jwks_uri()).await?;
    let kid = issuer.activate(&live, now())?;
    issuer.save(&custody.state_dir)?;
    println!("signing with {kid}");
    println!(
        "next: {} oidc publish after the old key retires, to drop it",
        brand::APP_NAME
    );
    Ok(())
}

fn status(args: &[String]) -> CliResult {
    let custody = custody(args)?;
    print_status(&load(&custody)?);
    Ok(())
}

fn print_status(issuer: &Issuer) {
    println!("issuer   {}", issuer.issuer());
    println!("jwks     {}", issuer.jwks_uri());
    println!(
        "subject  {}:{}:grant:<grant>",
        brand::APP_NAME,
        issuer.instance()
    );
    for (key, state) in issuer.keys() {
        let state = match state {
            KeyState::Active => "active".to_owned(),
            KeyState::Next => "next".to_owned(),
            KeyState::Retired { until } => format!("retired until {until}"),
        };
        println!("key      {}  {state}  {}", key.kid(), key.backend());
    }
}

fn new_key(args: &[String], master: &MasterKey) -> Result<IssuerKey, OidcError> {
    match flag_value(args, "--key").as_deref().unwrap_or("auto") {
        "enclave" => IssuerKey::create(KeyBackend::Enclave, master),
        "software" => IssuerKey::create(KeyBackend::Software, master),
        "auto" if cfg!(target_os = "macos") => IssuerKey::create(KeyBackend::Enclave, master)
            .or_else(|e| {
                eprintln!("secure enclave unavailable ({e}); using a software key");
                IssuerKey::create(KeyBackend::Software, master)
            }),
        "auto" => IssuerKey::create(KeyBackend::Software, master),
        other => Err(OidcError::Invalid(format!(
            "--key must be auto, enclave or software, not '{other}'"
        ))),
    }
}

/// Reads the live JWKS from the public host, the way a provider would.
async fn fetch_jwks(uri: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let url = Url::parse(uri)?;
    validate_outbound_url(&url, false).await?;
    let client = build_safe_client(Duration::from_secs(15))?;
    let mut response = client.get(url).send().await?;
    if !response.status().is_success() {
        return Err(format!("{uri} returned {}", response.status()).into());
    }
    let too_large = || format!("{uri} is larger than {MAX_JWKS_BYTES} bytes");
    if response
        .content_length()
        .is_some_and(|n| n > MAX_JWKS_BYTES as u64)
    {
        return Err(too_large().into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_JWKS_BYTES {
            return Err(too_large().into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&body)?)
}

/// Twelve random hex characters, so two machines never share a `sub` prefix.
fn new_instance_id() -> Result<String, OidcError> {
    let mut bytes = [0u8; 6];
    getrandom::fill(&mut bytes).map_err(|_| OidcError::Key("rng failed".to_owned()))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
