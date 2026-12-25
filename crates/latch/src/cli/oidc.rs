//! `latch oidc`: set up and rotate this machine's OIDC issuer.
//!
//! There is deliberately no command that prints or exports a token, and
//! none that changes IAM: `trust` and `revoke-role-sessions` print policy
//! documents for a person to apply.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use latch_kernel::brand;
use url::Url;

use super::hub::{flag_value, resolve_hub_state_dir};
use crate::config::StatePaths;
use crate::custody::CustodyError;
use crate::custody::crypto::{MasterKey, load_hub_master_key, load_or_create_master_key};
use crate::custody::http::{build_safe_client, validate_outbound_url};
use crate::oidc::{
    Issuer, IssuerKey, KeyBackend, KeyState, OidcError, REVOKE_POLICY_NAME, RoleArn,
    aws_revoke_sessions_policy, aws_trust_policy, validate_audience, validate_issuer_url,
};
use crate::process::ensure_not_inside_lease;

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// Largest JWKS document `rotate --activate` reads.
const MAX_JWKS_BYTES: usize = 64 * 1024;

pub(super) async fn cmd_oidc(args: &[String]) -> ExitCode {
    // Refused, not answered with success: a script may read what `trust` prints.
    let action = args.first().filter(|_| !super::asks_for_help(args));
    let result = match action.map(String::as_str) {
        Some("init") => init(args),
        Some("publish") => publish(args),
        Some("rotate") => rotate(args).await,
        Some("status") => status(args),
        Some("trust") => trust(args),
        Some("retire-grant") => retire_grant(args),
        Some("revoke-role-sessions") => revoke_role_sessions(args),
        _ => {
            eprintln!(
                "usage: {app} oidc init --issuer <https-url> [--id <name>] [--key auto|enclave|software]\n       \
                 {app} oidc publish --out <dir>\n       \
                 {app} oidc rotate --prepare [--key auto|enclave|software] [--replace-next] | --activate\n       \
                 {app} oidc status\n       \
                 {app} oidc trust aws --role <arn> --grant <name> [--audience <aud>]\n       \
                 {app} oidc retire-grant --grant <name>\n       \
                 {app} oidc revoke-role-sessions --role <arn>\n\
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

/// Where the issuer state lives, and where its master key comes from. The
/// master key is loaded only by commands that create or use a private key.
struct Target {
    state_dir: PathBuf,
    hub: bool,
    key_file: Option<PathBuf>,
}

impl Target {
    fn resolve(args: &[String]) -> Result<Self, Box<dyn std::error::Error>> {
        ensure_not_inside_lease()?;
        if args.iter().any(|a| a == "--hub") {
            return Ok(Self {
                state_dir: resolve_hub_state_dir(args),
                hub: true,
                key_file: flag_value(args, "--master-key-file").map(PathBuf::from),
            });
        }
        let paths = StatePaths::resolve()?;
        Ok(Self {
            state_dir: paths.root,
            hub: false,
            key_file: paths.master_key_override,
        })
    }

    fn master(&self) -> Result<MasterKey, CustodyError> {
        if self.hub {
            load_hub_master_key(&self.state_dir, self.key_file.as_deref())
        } else {
            load_or_create_master_key(&self.state_dir, self.key_file.as_deref())
        }
    }
}

fn loaded(issuer: Option<Issuer>) -> Result<Issuer, OidcError> {
    issuer.ok_or(OidcError::NotInitialized)
}

fn init(args: &[String]) -> CliResult {
    let issuer_url = flag_value(args, "--issuer").ok_or("provide --issuer <https-url>")?;
    validate_issuer_url(&issuer_url)?;
    let target = Target::resolve(args)?;
    let lock = Issuer::lock(&target.state_dir)?;
    if lock.load()?.is_some() {
        return Err(OidcError::AlreadyInitialized.into());
    }
    let instance = match flag_value(args, "--id") {
        Some(id) => id,
        None => new_instance_id()?,
    };
    let key = new_key(args, &target.master()?)?;
    let issuer = Issuer::new(&issuer_url, &instance, key, now())?;
    lock.save(&issuer)?;
    print_status(&issuer);
    println!(
        "next: {app} oidc publish --out <dir>, host <dir> at {url}, then {app} oidc rotate --activate",
        app = brand::APP_NAME,
        url = issuer.issuer()
    );
    Ok(())
}

fn publish(args: &[String]) -> CliResult {
    let out = flag_value(args, "--out").ok_or("provide --out <dir>")?;
    let target = Target::resolve(args)?;
    let lock = Issuer::lock(&target.state_dir)?;
    let mut issuer = loaded(lock.load()?)?;
    let written = issuer.publish(std::path::Path::new(&out), now())?;
    lock.save(&issuer)?;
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
    let target = Target::resolve(args)?;
    if prepare {
        let lock = Issuer::lock(&target.state_dir)?;
        let mut issuer = loaded(lock.load()?)?;
        let master = target.master()?;
        let key = new_key(args, &master)?;
        let kid = key.kid().to_owned();
        let replace = args.iter().any(|a| a == "--replace-next");
        if let Some(old) = issuer.prepare(&master, key, now(), replace)? {
            println!("replaced next key {old}, which cannot sign on this machine");
        }
        lock.save(&issuer)?;
        println!("prepared {kid}");
        println!(
            "next: {app} oidc publish, upload the files, then {app} oidc rotate --activate",
            app = brand::APP_NAME
        );
        return Ok(());
    }
    // Fetch before locking; the live JWKS is checked against the state
    // re-read under the lock.
    let jwks_uri = loaded(Issuer::load(&target.state_dir)?)?.jwks_uri();
    let live = fetch_jwks(&jwks_uri).await?;
    let master = target.master()?;
    let lock = Issuer::lock(&target.state_dir)?;
    let mut issuer = loaded(lock.load()?)?;
    let kid = issuer.activate(&master, &live, now())?;
    lock.save(&issuer)?;
    println!("signing with {kid}");
    if issuer
        .keys()
        .any(|(_, s)| matches!(s, KeyState::Retired { .. }))
    {
        println!(
            "next: {} oidc publish after the old key retires, to drop it",
            brand::APP_NAME
        );
    }
    Ok(())
}

fn status(args: &[String]) -> CliResult {
    let target = Target::resolve(args)?;
    print_status(&loaded(Issuer::load(&target.state_dir)?)?);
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
    for (name, record) in issuer.grants() {
        match record.retired {
            Some(_) => println!("grant    {name}  retired"),
            None => println!("grant    {name}  {}", record.binding),
        }
    }
}

/// Prints the IAM trust policy for one grant. Never calls IAM.
fn trust(args: &[String]) -> CliResult {
    if args.get(1).map(String::as_str) != Some("aws") {
        return Err("usage: oidc trust aws --role <arn> --grant <name> [--audience <aud>]".into());
    }
    check_args(&args[2..], &["--role", "--grant", "--audience"])?;
    let raw_role = flag_value(args, "--role").ok_or("provide --role <arn>")?;
    let role = RoleArn::parse(&raw_role)?;
    let grant = flag_value(args, "--grant").ok_or("provide --grant <name>")?;
    let audience = flag_value(args, "--audience").unwrap_or_else(|| "sts.amazonaws.com".to_owned());
    validate_audience(&audience)?;
    let target = Target::resolve(args)?;
    let issuer = loaded(Issuer::load(&target.state_dir)?)?;
    issuer.check_grant(&grant, &format!("aws:{raw_role}"))?;
    let policy = aws_trust_policy(issuer.issuer(), &role, &audience, &issuer.subject(&grant)?);
    println!("{}", serde_json::to_string_pretty(&policy)?);
    eprintln!(
        "latch changes no IAM. Once: aws iam create-open-id-connect-provider --url {} --client-id-list {}",
        sh_quote(issuer.issuer()),
        sh_quote(&audience)
    );
    eprintln!(
        "then: aws iam create-role --role-name {} --path {} --assume-role-policy-document file://trust.json",
        sh_quote(&role.name),
        sh_quote(&role.path)
    );
    Ok(())
}

/// Retires a grant name for good.
fn retire_grant(args: &[String]) -> CliResult {
    check_args(&args[1..], &["--grant"])?;
    let grant = flag_value(args, "--grant").ok_or("provide --grant <name>")?;
    let target = Target::resolve(args)?;
    let lock = Issuer::lock(&target.state_dir)?;
    let mut issuer = loaded(lock.load()?)?;
    issuer.retire_grant(&grant, now())?;
    lock.save(&issuer)?;
    println!("retired grant {grant}; the name stays reserved");
    println!(
        "credentials latch already holds for it stop at their next use; the cloud session itself ends on its own (15 minutes on AWS, up to an hour on Google Cloud), and only latch held it"
    );
    Ok(())
}

/// The emergency stop AWS offers for a role. It is not latch's revoke: it
/// ends every older session of the role, latch's or not, so it says so and
/// asks first, then prints the policy for the person to attach.
fn revoke_role_sessions(args: &[String]) -> CliResult {
    check_args(&args[1..], &["--role"])?;
    let raw_role = flag_value(args, "--role").ok_or("provide --role <arn>")?;
    let role = RoleArn::parse(&raw_role)?;
    ensure_not_inside_lease()?;
    eprintln!(
        "This denies every session of role {} issued before now: every machine, tool and person using it, not only latch.",
        role.name
    );
    eprintln!(
        "To stop one agent, use `{} revoke` instead. latch changes no IAM; it prints the policy for you to attach.",
        brand::APP_NAME
    );
    eprint!("Type the role name to continue: ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if answer.trim() != role.name {
        return Err("aborted".into());
    }
    let policy = aws_revoke_sessions_policy(now());
    println!("{}", serde_json::to_string_pretty(&policy)?);
    eprintln!(
        "then: aws iam put-role-policy --role-name {} --policy-name {REVOKE_POLICY_NAME} --policy-document file://revoke.json",
        role.name
    );
    Ok(())
}

/// Refuses anything but `valued` flags with a value and the Hub flags,
/// before a command changes anything (`--help` included).
fn check_args(args: &[String], valued: &[&str]) -> CliResult {
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let arg = arg.as_str();
        if arg == "--hub" {
            continue;
        }
        if !valued.contains(&arg) && !matches!(arg, "--state-dir" | "--master-key-file") {
            return Err(format!("unexpected argument '{arg}'").into());
        }
        if rest.next().is_none_or(|v| v.starts_with('-')) {
            return Err(format!("{arg} needs a value").into());
        }
    }
    Ok(())
}

/// Single-quotes `s` for a shell.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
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
