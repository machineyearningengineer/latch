//! `latch add <service>`: makes a route from an entry of a catalogue.
//!
//! What the route needs is copied into the config, so nothing looks an entry up again. The
//! catalogue is private to this module, so nothing else can.

mod catalogue;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use latch_kernel::RouteKey;
use latch_kernel::brand::APP_NAME;

use crate::action_card::escape_controls;
use crate::config::{RouteConfig, RouteKind, StatePaths, UserConfig};
use crate::custody::new_url::ConfigLock;
use crate::custody::oauth::{DiscoveredOAuth, find_login, now_unix_ms};
use crate::custody::{OAuthStaticConfig, is_yes};
use crate::presets::{PresetRegistry, base_url_env};
use crate::safe_http::validate_outbound_url;
use crate::store::{Store, StoreError};
use catalogue::{Service, SignIn, Source};

pub(crate) use catalogue::is_bundled;

/// How long a server may take before the person is told who is waited for, and how long after that.
const QUIET: Duration = Duration::from_secs(2);
const WAIT: Duration = Duration::from_secs(28);

/// A service that has its route.
pub(crate) struct Added {
    pub(crate) route: String,
    /// The route was there, from a run whose sign-in was not finished.
    pub(crate) before: bool,
    /// The sign-in that is left to do, if it has one.
    pub(crate) agreed: Option<Agreed>,
}

/// What the person was shown: the sign-in goes there, and is for this route as it is.
pub(crate) struct Agreed {
    pub(crate) settings: RouteConfig,
    pub(crate) login: DiscoveredOAuth,
}

impl Agreed {
    /// Whether `now` is still the route that was agreed to.
    pub(crate) fn is_for(&self, now: &RouteConfig) -> bool {
        same(&self.settings, now)
    }
}

/// Adds the service `name` as the route `given`, or one named after it. None if no catalogue has
/// it, or a preset has the name, which then means what it did before there were catalogues.
/// `person` is whether somebody is there to ask.
pub(crate) async fn add(
    paths: &StatePaths,
    name: &str,
    given: Option<&str>,
    person: bool,
) -> Result<Option<Added>, String> {
    if presets(paths).provider(name).is_some() {
        return Ok(None);
    }
    // Before anything is asked for over the network.
    if catalogue::in_registry(name) && !person {
        return Err(nobody_to_ask());
    }
    let found = waiting("the MCP Registry", catalogue::find(paths, name));
    let Some(service) = found.await? else {
        return Ok(None);
    };
    let bundled = service.source == Source::Bundled;
    if !bundled && !person {
        return Err(nobody_to_ask());
    }
    let route = given.unwrap_or_else(|| name.rsplit('/').next().unwrap_or(name));
    RouteKey::parse(route)
        .map_err(|e| format!("'{route}' can't name a route ({e}). {}", other_name(name)))?;
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    let likely = route_of(&service, service.sign_in.unwrap_or(SignIn::Oauth));
    let before = has_unfinished(paths, name, route, &likely)?;

    let host = service.url.host_str().unwrap_or_default();
    let login = waiting(host, login_of(&service)).await?;
    show(&service, name, route, before, login.as_ref());
    if !bundled {
        eprint!("\n{} [y/N] ", if before { "Sign in?" } else { "Add it?" });
        let mut answer = String::new();
        if std::io::stdin().read_line(&mut answer).is_err() || !is_yes(&answer) {
            return Err("nothing was added".to_owned());
        }
    }
    let sign_in = login.as_ref().map_or(SignIn::None, |_| SignIn::Oauth);
    let settings = route_of(&service, sign_in);
    let before = save(paths, name, route, &settings)?;
    Ok(Some(Added {
        route: route.to_owned(),
        before,
        agreed: login.map(|login| Agreed { settings, login }),
    }))
}

/// What [`add`] knows by name, for its usage.
pub(crate) fn listed(paths: &StatePaths) -> String {
    catalogue::names(paths).join(", ")
}

/// The command that stores a key for `route`, also if a service has that name.
pub(crate) fn key_command(route: &str) -> String {
    format!("{APP_NAME} add {route} --api-key-stdin --url <address>")
}

fn presets(paths: &StatePaths) -> PresetRegistry {
    PresetRegistry::load(Some(&paths.root.join("presets")), None)
}

fn nobody_to_ask() -> String {
    "this service does not come with latch, so a person has to agree to its address, and nobody is here to ask. Run this in a terminal".to_owned()
}

fn other_name(name: &str) -> String {
    format!("Give this one another name: {APP_NAME} add {name} --as <name>")
}

/// The result of `work`, which waits for `server`.
async fn waiting<T>(
    server: &str,
    work: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    let mut work = std::pin::pin!(work);
    if let Ok(done) = tokio::time::timeout(QUIET, &mut work).await {
        return done;
    }
    eprintln!("Waiting for {server}");
    tokio::time::timeout(WAIT, work).await.unwrap_or_else(|_| {
        Err(format!(
            "{server} took too long to answer. Nothing was added"
        ))
    })
}

/// Where the service signs in, as its server says, or None if it has no sign-in.
async fn login_of(service: &Service) -> Result<Option<DiscoveredOAuth>, String> {
    let title = &service.title;
    let refused = |why: String| Err(format!("{title} {why}. Nothing was added"));
    let here = service.on_this_machine();
    validate_outbound_url(&service.url, here)
        .await
        .map_err(|e| e.to_string())?;
    if service.sign_in == Some(SignIn::None) {
        return Ok(None);
    }
    let found = find_login(service.url.as_str(), here).await;
    let Some(mut login) = found.map_err(|e| format!("{e}. Nothing was added"))? else {
        return match service.sign_in {
            None => Ok(None),
            Some(_) => refused("is listed with a sign-in, and its server has none".to_owned()),
        };
    };
    let page = &login.authorization_endpoint;
    for (what, address) in [
        ("a sign-in page", Some(page)),
        ("a token address", Some(&login.token_endpoint)),
        (
            "an address to register apps",
            login.registration_endpoint.as_ref(),
        ),
    ] {
        if let Some(Err(why)) = address.map(|raw| catalogue::address(raw, here)) {
            return refused(format!("has {what} that {why}"));
        }
    }
    let signs_in = login.sign_in_page(service.url.as_str());
    signs_in.map_err(|e| format!("{title}: {e}. Nothing was added"))?;
    // Without it, latch can't introduce itself: the login would need a client of the person's own.
    if login.registration_endpoint.is_none() {
        return refused(format!(
            "only lets in apps that were registered with it beforehand, at {}, and {APP_NAME} is not one. To register an app of your own and use that, see \"Connect MCP servers\" in docs/AGENT-SETUP.md",
            origin(page)
        ));
    }
    if let Some(scopes) = &service.scopes {
        login.scopes_supported.clone_from(scopes);
    }
    if let Err(why) = catalogue::check_scopes(&login.scopes_supported) {
        return refused(format!("{why}. An entry of your own can name fewer"));
    }
    Ok(Some(login))
}

/// Where `address` is. It was checked.
fn origin(address: &str) -> String {
    url::Url::parse(address).map_or_else(
        |_| address.to_owned(),
        |url| url.origin().ascii_serialization(),
    )
}

fn show(service: &Service, name: &str, route: &str, before: bool, login: Option<&DiscoveredOAuth>) {
    // Each with its label, so that no text from the entry looks like another row.
    let mut rows = vec![("Name", service.title.clone())];
    rows.extend(service.description.clone().map(|text| ("About", text)));
    rows.push(("Address", service.url.to_string()));
    if let Some(login) = login {
        let page = &login.authorization_endpoint;
        let at = origin(page);
        // All of it if it asks for something there.
        let shown = if page.contains('?') { page } else { &at };
        rows.push(("Sign in", format!("OAuth at {shown}")));
        let elsewhere = |address: &str| Some(origin(address)).filter(|other| *other != at);
        if let Some(tokens) = elsewhere(&login.token_endpoint) {
            rows.push(("Tokens", format!("from {tokens}")));
        }
        let registers = login.registration_endpoint.as_deref().and_then(elsewhere);
        if let Some(registers) = registers {
            rows.push(("Registers", format!("{APP_NAME} as an app at {registers}")));
        }
        // The login is good for all of it, now and when it is renewed.
        let resource = login.resource_of(service.url.as_str());
        if resource != service.url.as_str() {
            rows.push(("Access to", resource.to_owned()));
        }
        rows.push(("Scopes", scopes_shown(&login.scopes_supported)));
    } else {
        rows.push(("Sign in", "none".to_owned()));
    }
    if !service.gate_tools.is_empty() {
        rows.push(("Asks first", service.gate_tools.join(" ")));
    }
    let unfinished = if before {
        ", added before and not signed in"
    } else {
        ""
    };
    rows.push(("Route", format!("{route}{unfinished}")));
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

fn scopes_shown(scopes: &[String]) -> String {
    // Such as `*` or `*:*`.
    let all = |scope: &String| scope.contains('*') && !scope.contains(char::is_alphanumeric);
    let text = scopes.join(" ");
    if scopes.is_empty() {
        "none asked for, so the service decides".to_owned()
    } else if scopes.iter().any(all) {
        format!("{text} (all permissions: everything your account can do there)")
    } else {
        text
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
        oauth: service.scopes.as_ref().map(|scopes| OAuthStaticConfig {
            requested_scope: Some(scopes.join(" ")),
            ..OAuthStaticConfig::default()
        }),
        actions: BTreeMap::new(),
        silence_secs: None,
        lease_channel: false,
        argument_rules: Vec::new(),
    }
}

fn same(a: &RouteConfig, b: &RouteConfig) -> bool {
    matches!((serde_json::to_value(a), serde_json::to_value(b)), (Ok(a), Ok(b)) if a == b)
}

/// Whether `route` is there as `new` already and only its sign-in is left. Otherwise the name has to
/// have nothing yet: no route, no key or login that one of that name left behind, which would go to
/// the new address, and no variable of `latch run` that another route or a provider's API has.
fn has_unfinished(
    paths: &StatePaths,
    name: &str,
    route: &str,
    new: &RouteConfig,
) -> Result<bool, String> {
    let config = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    let stored = || {
        let store = Store::open(&paths.db_file)?;
        let owner = store.ensure_local_owner(now_unix_ms())?;
        let Some(account) = store.get_account(owner, route)? else {
            return Ok(false);
        };
        Ok(store.get_secret(account.id)?.is_some() || store.fence_of(account.id)?.is_some())
    };
    let stored = stored().map_err(|e: StoreError| e.to_string())?;
    let own = config.routes.get(route);
    if own.is_some() || config.oidc_exchange.contains_key(route) {
        let unchanged = own.is_some_and(|own| same(own, new));
        if unchanged && new.kind == "oauth2" && !stored {
            return Ok(true);
        }
        let again = match own.and_then(RouteConfig::parsed_kind) {
            Some(RouteKind::Oauth2) => {
                format!(". To sign in to it again: {APP_NAME} login {route}")
            }
            Some(RouteKind::ApiKey) => format!(". To change its key: {}", key_command(route)),
            _ => String::new(),
        };
        return Err(format!(
            "there is a route '{route}' already, and it stays as it is. To add this one too: {APP_NAME} add {name} --as <name>{again}"
        ));
    }
    if stored {
        return Err(format!(
            "a key or login is saved here for an earlier route '{route}'. {}",
            other_name(name)
        ));
    }
    let variable = base_url_env(route);
    if let Some(other) = config.routes.keys().find(|r| base_url_env(r) == variable) {
        return Err(format!(
            "'{route}' is too much like the route '{other}': `{APP_NAME} run` has the same variable for both, {variable}. {}",
            other_name(name)
        ));
    }
    // A preset goes by the route's name: its key and prices too.
    if let Some((provider, _)) = presets(paths).providers.iter().find(|(provider, preset)| {
        let theirs = [
            &base_url_env(provider),
            &preset.base_url_env,
            &preset.api_key_env,
        ];
        provider.as_str() == route || theirs.contains(&&variable)
    }) {
        return Err(format!(
            "'{route}' stands for a provider's API, '{provider}'. {}",
            other_name(name)
        ));
    }
    Ok(false)
}

/// Saves the route, unless it is there already from a run that was not finished: then true.
fn save(paths: &StatePaths, name: &str, route: &str, new: &RouteConfig) -> Result<bool, String> {
    let _lock = ConfigLock::take(paths).map_err(|e| e.to_string())?;
    // Again: the person took a while to answer.
    if has_unfinished(paths, name, route, new)? {
        return Ok(true);
    }
    let mut config = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    config.routes.insert(route.to_owned(), new.clone());
    // An empty list means all routes.
    let defaults = &mut config.defaults.routes;
    if !defaults.is_empty() && !defaults.iter().any(|one| one == route) {
        defaults.push(route.to_owned());
    }
    config.save(&paths.config_file).map_err(|e| e.to_string())?;
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_slow_server_is_not_waited_for_without_end() {
        let after = |secs| async move {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            Ok(secs)
        };
        assert_eq!(waiting("h.example", after(25)).await, Ok(25));
        let began = tokio::time::Instant::now();
        let said = waiting("h.example", after(300)).await.unwrap_err();
        assert!(said.contains("h.example took too long"), "{said}");
        assert_eq!(began.elapsed().as_secs(), 30);
    }
}
