//! `latch add <service>`: makes a route from an entry of a catalogue, and signs in to it.
//!
//! This is the only file that reads a catalogue. What the route needs is copied into the config, so
//! nothing looks an entry up again.

use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

use latch_kernel::RouteKey;
use latch_kernel::brand::APP_NAME;
use url::Url;

use super::relay::person;
use crate::action_card::escape_controls;
use crate::catalogue::{self, Service, SignIn, Source};
use crate::config::{RouteConfig, StatePaths, UserConfig};
use crate::custody::new_url::ConfigLock;
use crate::custody::oauth::{discover_login, now_unix_ms};
use crate::custody::{OAuthStaticConfig, is_yes};
use crate::presets::PresetRegistry;
use crate::safe_http::validate_outbound_url;
use crate::store::Store;

/// Adds the service `name` as the route `given`, or one named after it. None if no catalogue has
/// it, or a preset has the name, which then means what it did before there were catalogues.
pub(super) async fn add(
    paths: &StatePaths,
    name: &str,
    given: Option<&str>,
    no_open: bool,
) -> Option<ExitCode> {
    let presets = PresetRegistry::load(Some(&paths.root.join("presets")), None);
    if presets.provider(name).is_some() {
        return None;
    }
    let added = async {
        // Before anything is asked for over the network.
        let asked = person();
        if catalogue::in_registry(name) && !asked {
            return Err(nobody_to_ask());
        }
        let Some(service) = catalogue::find(paths, name).await? else {
            return Ok(None);
        };
        let own = name.rsplit('/').next().unwrap_or(name);
        let route = given.unwrap_or(own);
        add_route(paths, &service, name, route, &presets, asked)
            .await
            .map(|sign_in| Some((route.to_owned(), sign_in)))
    };
    let (route, sign_in) = match added.await {
        Ok(Some(added)) => added,
        Ok(None) => return None,
        Err(why) => {
            eprintln!("error: {why}");
            return Some(ExitCode::from(1));
        }
    };
    println!("added route '{route}'");
    if sign_in == SignIn::None {
        return Some(ExitCode::SUCCESS);
    }
    let code = super::sign_in(std::slice::from_ref(&route), no_open).await;
    if code != ExitCode::SUCCESS {
        eprintln!("'{route}' is added, but not signed in. Run: {APP_NAME} login {route}");
    }
    Some(code)
}

/// What `latch add` can add by name, for its usage.
pub(super) fn listed(paths: &StatePaths) -> String {
    catalogue::names(paths).join(", ")
}

fn nobody_to_ask() -> String {
    "this service does not come with latch, so a person has to agree to its address, and nobody is here to ask. Run this in a terminal".to_owned()
}

async fn add_route(
    paths: &StatePaths,
    service: &Service,
    name: &str,
    route: &str,
    presets: &PresetRegistry,
    asked: bool,
) -> Result<SignIn, String> {
    let bundled = service.source == Source::Bundled;
    if !bundled && !asked {
        return Err(nobody_to_ask());
    }
    let another = format!("{APP_NAME} add {name} --as <name>");
    RouteKey::parse(route)
        .map_err(|e| format!("'{route}' can't name a route ({e}). Give it a name: {another}"))?;
    // A preset goes by the route's name: its key and prices, and the variables of `latch run`.
    if presets.provider(route).is_some() {
        return Err(format!(
            "'{route}' is the name of a provider's API. Give this one another name: {another}"
        ));
    }
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    let config = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    free(paths, &config, name, route)?;

    let on_this_machine = service.on_this_machine();
    validate_outbound_url(&service.url, on_this_machine)
        .await
        .map_err(|e| e.to_string())?;
    let (sign_in, shown) = sign_in_of(service, on_this_machine).await?;
    show(service, name, route, &shown);
    if !bundled {
        eprint!("\nAdd it? [y/N] ");
        let mut answer = String::new();
        if std::io::stdin().read_line(&mut answer).is_err() || !is_yes(&answer) {
            return Err("nothing was added".to_owned());
        }
    }
    save(paths, name, route, route_of(service, sign_in))?;
    super::reload_running(paths);
    Ok(sign_in)
}

/// How the service signs in, and what to say of it. The server itself is asked where.
async fn sign_in_of(
    service: &Service,
    on_this_machine: bool,
) -> Result<(SignIn, Vec<(&'static str, String)>), String> {
    let none = (SignIn::None, vec![("Sign in", "none".to_owned())]);
    if service.sign_in == Some(SignIn::None) {
        return Ok(none);
    }
    let found = match discover_login(service.url.as_str(), on_this_machine).await {
        Ok(found) => found,
        Err(_) if service.sign_in.is_none() => return Ok(none),
        Err(e) => return Err(format!("{e}. Nothing was added")),
    };
    let title = &service.title;
    let page = Url::parse(&found.authorization_endpoint).ok();
    let page = page.filter(|page| {
        page.has_host() && (page.scheme() == "https" || on_this_machine && page.scheme() == "http")
    });
    let Some(page) = page else {
        return Err(format!(
            "{title} has a sign-in page that can't be opened. Nothing was added"
        ));
    };
    let page = page.origin().ascii_serialization();
    // Without it, latch can't introduce itself: the login would need a client of the person's own.
    if found.registration_endpoint.is_none() {
        return Err(format!(
            "{title} only lets in apps that were registered with it beforehand, at {page}, and {APP_NAME} is not one. Nothing was added. To register an app of your own and use that, see \"Connect MCP servers\" in docs/AGENT-SETUP.md"
        ));
    }
    let mut shown = vec![("Sign in", format!("OAuth at {page}"))];
    let scopes = if service.scopes.is_empty() {
        &found.scopes_supported
    } else {
        &service.scopes
    };
    if !scopes.is_empty() {
        let mut text: String = scopes.join(" ").chars().take(500).collect();
        if text.len() < scopes.join(" ").len() {
            text.push_str(" ...");
        }
        shown.push(("Scopes", text));
    }
    Ok((SignIn::Oauth, shown))
}

fn show(service: &Service, name: &str, route: &str, sign_in: &[(&'static str, String)]) {
    eprintln!("{}", service.title);
    if let Some(description) = &service.description {
        eprintln!("{description}");
    }
    eprintln!();
    let mut rows = vec![("Address", service.url.to_string())];
    rows.extend_from_slice(sign_in);
    if !service.gate_tools.is_empty() {
        rows.push(("Asks first", service.gate_tools.join(" ")));
    }
    rows.push(("Route", route.to_owned()));
    if service.source != Source::Bundled {
        rows.push(("Listed in", format!("{} as {name}", service.source)));
    }
    if service.deprecated {
        rows.push(("Status", "deprecated by its publisher".to_owned()));
    }
    for (label, value) in rows {
        eprintln!("  {label:<12}{}", escape_controls(&value));
    }
}

fn route_of(service: &Service, sign_in: SignIn) -> RouteConfig {
    let kind = match sign_in {
        SignIn::Oauth => "oauth2",
        SignIn::None => "http",
    };
    RouteConfig {
        kind: kind.to_owned(),
        description: service.description.clone(),
        url: Some(service.url.to_string()),
        command: None,
        args: Vec::new(),
        cwd: None,
        lifecycle: "on-demand".to_owned(),
        blocked_tools: Vec::new(),
        gate_tools: service.gate_tools.clone(),
        ungated_operations: BTreeMap::new(),
        ungated_listing: BTreeSet::new(),
        ungated_limits: BTreeMap::new(),
        allow_destructive: false,
        require_env: Vec::new(),
        oauth: (!service.scopes.is_empty()).then(|| OAuthStaticConfig {
            requested_scope: Some(service.scopes.join(" ")),
            ..OAuthStaticConfig::default()
        }),
        actions: BTreeMap::new(),
        silence_secs: None,
        lease_channel: false,
        argument_rules: Vec::new(),
    }
}

/// Whether the name `route` has nothing yet: no route, and no key or login that one of that name
/// left behind, which would go to the new address.
fn free(paths: &StatePaths, config: &UserConfig, name: &str, route: &str) -> Result<(), String> {
    let another = format!("{APP_NAME} add {name} --as <name>");
    if config.routes.contains_key(route) || config.oidc_exchange.contains_key(route) {
        return Err(format!(
            "there is a route '{route}' already, and it stays as it is. For another account: {another}. To sign in to it again: {APP_NAME} login {route}"
        ));
    }
    let left = || {
        let store = Store::open(&paths.db_file)?;
        let owner = store.ensure_local_owner(now_unix_ms())?;
        let Some(account) = store.get_account(owner, route)? else {
            return Ok(false);
        };
        Ok(store.get_secret(account.id)?.is_some() || store.fence_of(account.id)?.is_some())
    };
    match left().map_err(|e: crate::store::StoreError| e.to_string())? {
        true => Err(format!(
            "a key or login is saved here for an earlier route '{route}'. Use another name: {another}"
        )),
        false => Ok(()),
    }
}

fn save(paths: &StatePaths, name: &str, route: &str, new: RouteConfig) -> Result<(), String> {
    let _lock = ConfigLock::take(paths).map_err(|e| e.to_string())?;
    let mut config = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    // Again: the person took a while to answer.
    free(paths, &config, name, route)?;
    config.routes.insert(route.to_owned(), new);
    // An empty list means all routes.
    let defaults = &mut config.defaults.routes;
    if !defaults.is_empty() && !defaults.iter().any(|one| one == route) {
        defaults.push(route.to_owned());
    }
    config.save(&paths.config_file).map_err(|e| e.to_string())
}
