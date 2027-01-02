# Changelog

All notable changes to `latch` are documented here. This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- Parameters whose names PHP reads as one, such as `read.only`, `read only` and `read_only`, count as the same one. A request that sets one of them is refused if a route's URL or an argument rule names another, as it is for `name[]` and `NAME`. Redirects and links that name one of the URL's own parameters in PHP's way reach callers without it too.

## [0.6.1] - 2027-01-02

### Changed
- The approval inbox is made for a phone. It asks one thing at a time: pair, create the passkey, save the recovery code, turn on notifications. A waiting request fills the page, with **Deny** and the action itself as its two buttons, and comes before notifications. What is left to set up is then one line. Paired devices and standing grants are under **Devices and access**. In Safari on an iPhone it first says how to add it to the Home Screen, as a pairing in Safari doesn't carry over and gets no notifications. What a request needs is the same: your passkey for that request.

### Fixed
- The inbox has its icon on an iPhone's Home Screen, which takes no SVG.

## [0.6.0] - 2027-01-02

### Added
- `latch add <service>` adds a listed MCP server and signs in to it. Exa, Parallel and Context.dev come with latch. `latch add ai.exa/exa` takes one from the MCP Registry, and files in `~/.latch/services/` are your own list. `--as <name>` adds a second account. The route is a copy, so the list can be changed or deleted without touching it. Unless the service comes with latch, a person has to agree to its address first. latch signs in where it said, with the scopes it said. Names and flags that stored a key before still do. See [Add a listed service](docs/AGENT-SETUP.md#add-a-listed-service).
- `latch mcp export` prints your remote MCP servers as `mcpServers` JSON for other clients, without keys or logins. A URL that could hold a key is left out, unless you name its route with `--include`.
- With `LATCH_NO_OPEN=1` set, `latch login`, `latch add <service>` and `latch add --web` print their link and open no browser. Without it nothing changes.
- When a saved login ends and only a new sign-in helps, the paired phone says so once: which route, on which machine, why, and the command to run. Before, only the agent, the log and `latch doctor` said it. It goes away once you sign in again, or the login is renewed, revoked or moved. If no daemon ran when the login ended, the phone hears of it when one starts. A login without a refresh token is told only once its access token's time is up: a server that turns down one call says too little. A Hub tells its owner the same of the logins it shares, not of a member's own.

### Changed
- **After `latch home`, agents keep the servers that run on their own machine.** A `stdio` route, or an `http` route to loopback, without a login or key is used beside home's routes, through the same `latch mcp serve`, `list` and `call`, and also while home is down. This machine's own rules and approvals hold for it. `latch home move` leaves such routes where they are and says so. Before, it moved them, and the ones on a machine away from home were not used. If home has a route of the same name, home's is used and latch says so. A script runs on one of the two machines. See [What runs on this machine](docs/HOME.md#what-runs-on-this-machine).

### Fixed
- A login is kept when latch can't read what the provider says of a new token besides the token itself, such as its life or scope. Before, such a refresh failed after the provider had used up the old refresh token, so the login was lost. A life written as `"3600"` or `3600.0` is now read, an absurdly long one no longer makes a token look expired, and an empty new refresh token no longer replaces the stored one.
- A Hub workload whose `ttl_secs` is too large to count gets the default of 15 minutes.
- A login that its server no longer takes is now renewed for requests through a Hub and the laptop's HTTP proxy too, as it was for `latch mcp`. Before, a login whose end was not known, or that ended early, failed there until someone signed in again. The rejected request is sent once more if it only reads: a `GET`, `HEAD` or `OPTIONS`, or an MCP request such as `tools/list`. Any other is not sent twice, as the server may have acted on it. Requests rejected together share one renewal.
- A route whose URL has a query, such as `https://mcp.exa.ai/mcp?login`, is asked at the right address through the laptop's HTTP proxy and a Hub. Before, the request's path was put after the query. A request that sets one of the URL's own parameters again is refused with 400, as the server could take either. An error about a server that can't be reached no longer shows the route's URL, as its query may hold a key.
- Redirects and links that a server answers with (`Location`, `Content-Location`, `Refresh`, `Link`) reach callers of the laptop's HTTP proxy and a Hub without the query of the route's own URL, which latch adds to each request itself. That includes addresses on another host. Such a redirect's page is left out, with its length and type. Routes whose URL has no query are unchanged.
- A request that sets one of the URL's own parameters again is refused before anyone is asked to approve it, and is in the audit log. So is a request to a route whose URL can't be read.
- A tool call whose login was rejected and then renewed now says so, and that the call can be tried again. Before, `latch mcp` asked for a new login there, with exit code 10. The exit code is now 1.
- `latch login` refuses a sign-in address that is not a web page or that has a conflicting sign-in request in it already, rather than open it. It limits the size of a sign-in server's answers, and connects to the address it checked.
- `events/list` has the events of home's servers too, also if this machine has no route of that name.
- An MCP session belongs to the URL it was opened at. A route that gets another URL opens a new one.
- An error about `config.toml` says where in the file it is, without repeating the line.

## [0.5.0] - 2027-01-01

### Upgrading from 0.4.0

1. **Update your Hubs first.** A 0.4.0 Hub checks no rule on tools for a program that sends its own `tools/call`. An updated laptop sends it no plain tool calls, and pushes it no route with tool rules.
2. **Update each laptop, then run `latch up --restart` there.** A laptop on 0.4.0 still sends its calls to a 0.4.0 Hub unchecked. For `latch home`, update both machines.
3. **If a route to an MCP server has no `mcp` in its URL, add `mcp = true` to it,** on the laptop and in `hub.toml`. `latch login` and `latch import mcporter` do it on the laptop. Without it, latch can miss a tool call in a compressed body.
4. **Push each MCP route to its Hub again:** `latch push <hub> <route>`. Until then the Hub refuses its tool calls, as it may lack some of the rules. `latch hub status` lists such routes under `tool_calls_refused`. A plain API there needs nothing. If no laptop has the route, check its rules in `hub.toml` and add `tool_rules_complete = true` directly below its `key = ...` line.

To go back to 0.4.0 on a Hub, first stop it and delete every `tool_rules_complete` line and every argument rule with a `tool` from `hub.toml`. The state database is the same. [Tool rules](docs/HUB.md#tool-rules) has the details.

### Security
- Rules on a tool now hold for every call to it. Before, `blocked_tools`, `gate_tools`, `argument_rules` with a `tool`, and the approval for destructive tools covered `latch mcp` only: a program that sent its own `tools/call` through `latch run` or a Hub could run a blocked tool, or one that needs an approval. Now a raw call to a blocked tool is refused, and so is one to a tool that needs an approval. It does not wait for one, as the person would have to approve a whole HTTP request, which could change before it is sent. Call such a tool with `latch mcp`, which asks as before. On a route with tool rules, or to an MCP server, latch also refuses what it can't read with certainty: batches, a key that is there twice, and bodies that are compressed or not UTF-8 JSON. On every other route a JSON-RPC `tools/call` that names a tool is still held to the rules. So is one without `jsonrpc`, to what the program itself may not call and to `require_env`. All other bodies are passed on as they came.
- A push can no longer send a credential of the Hub to another address. Before, an owner's laptop that pushed a route with a new URL and no key changed the URL on the Hub, and the Hub sent its own key for the route there with the next request. This held for a stored key or login, a member's own, `secret_env`, `github_app`, `oidc_exchange` and a key from a vault. Now the Hub refuses the whole push, names the route and changes nothing, also in a dry run and for a laptop with an older version. To move a route with a stored key or login, push it with a new one. Where `hub.toml` names the credential, or a member has one of their own, change the URL in `hub.toml`. A push also no longer changes the header in which such a credential is sent. Update the Hub to get this: the check is there.
- `latch push`, `latch login --hub` and `latch add --hub` carry every tool rule of a route. Before, a push sent `blocked_tools` only and dropped the others without a word. A push no longer takes away a tool rule that holds calls back on the Hub: to loosen one, edit `hub.toml`. If it has another argument rule under the name of one there, the Hub refuses it and changes nothing. The laptop asks about that before it holds a login for the move; if the Hub refuses only later, as after an edit of `hub.toml` it had not loaded, the laptop gets the login back. Rules are also updated where the Hub keeps its own login. A push from an older laptop is still accepted and removes no rule, but the Hub then refuses tool calls to that route until its rules are pushed again.

### Added
- **One machine can hold the logins for all of yours.** `latch home <user@host>` tells a machine which one that is. Its agents keep their settings, and `latch mcp serve`, `list` and `call` then use that machine's daemon over SSH. No login or key is stored on the other machine. If home can't be used, a call fails and names it, and nothing else answers. See [HOME.md](docs/HOME.md).
- `latch home move <user@host|here>` moves every login, API key and route to another machine, checks there that every MCP server lists its tools, without running one, and then makes that machine home. Keys for plain HTTP APIs are copied and not tried. If a check fails, everything goes back. After a cut, the same command goes on. A login or key that someone stores on either machine meanwhile is kept. A credential, rule, profile, scope or preset that the other machine has of its own is named, and replaced only with `--replace`. `--dry-run` shows what would move.
- On a machine that others use as home, every approval needs an enrolled key (`latch gate --enroll` or a paired phone), also for calls made on that machine. With none enrolled, a call that needs approval is refused at once.
- Routes take `mcp = true` or `mcp = false`, which says whether the route is an MCP server. Without it, latch goes by the route's URL.
- Routes in `hub.toml` take `gate_tools`, `ungated_operations`, `ungated_listing`, `ungated_limits`, `allow_destructive`, `require_env` and argument rules with a `tool`, as on a laptop. See [Tool rules](docs/HUB.md#tool-rules).

### Fixed
- `latch revoke` now also ends a script's running call to an HTTP MCP server at once while other calls of that script wait for the state database. Before, its connection could stay open for up to about 5 seconds for each waiting call (#290).
- `latch login` names the server as the server names itself (RFC 9728 `resource`), if that is the route's URL or a parent of it. Before, it always sent the route's URL, so AWS refused the sign-in with "400 Bad Request" for a URL ending in `?oauth=initialize`. It does not use a name with a fragment, user info or a query that the route doesn't have, nor one that other software could read as another address.
- `latch login` still finds the sign-in server when the server's list of scopes is malformed. It then asks for no scopes, rather than for more than the server may have meant. If such a login gets too little access, set `requested_scope` under `[routes.<name>.oauth]` and sign in again.
- A login is renewed for the server it was made for: each refresh now names it (RFC 8707 `resource`), as the MCP specification asks and as the sign-in already did. A login from an earlier version is renewed as before, without the name. Sign in again to add it.
- A login that can't be renewed says why, in the error, the daemon's log and `latch doctor`: the provider's error code if latch knows it, that the provider gave no refresh token, or that it can't be reached. Before, most refusals were only "authentication required", with nothing in the log.
- A refresh that the provider refuses as a bad request (such as `invalid_request`), or doesn't answer, no longer counts as a lost login. Such a call now exits with 1, not 10.
- Calls to an HTTP MCP server number their requests within 32 bits. AWS answered larger numbers under a different one, so every AWS tool call ended as "Outcome unknown", though AWS had run it.

## [0.4.0] - 2027-01-01

### Upgrading from 0.3.0

- **Run `latch up --setup` once on every machine where latch runs as a service, after you update it.** The service then gives latch 60 seconds to stop, so a login that was just renewed is saved first. Setup also connects your agents and opens the approval inbox, as in 0.3.0. To change only the service, run `latch up --install-agent` instead.
- **On a Hub that runs under systemd, give it the same 60 seconds:** add `TimeoutStopSec=60` to the `[Service]` part of its unit, then run `sudo systemctl daemon-reload`. If you write the unit again with `latch hub install-service` instead, use the same `--state-dir`, `--config` and `--out` as before, and put back any line you added, such as the one for the master key: the Hub can't start without its key. For a Hub in a container, set the time to stop as [HUB.md](docs/HUB.md) shows.
- **Backups no longer include logins.** `latch backup --move-oauth` now fails and changes nothing. Move a login with `latch send --move-oauth`. After a restore, sign in again to the routes `latch restore` names.
- **A push no longer replaces a login that the Hub has.** Add `--replace` and name the route: `latch push <hub> <route> --replace`. Scripts that renew a Hub's login this way need the flag.
- **Scripts:** `latch restore`, `latch receive` and `latch import mcporter` exit with 1 when they would have to ask about a new URL and nobody is there to answer.
- **Known limit:** a script's running call to an HTTP MCP server can stay open for a while after its route is revoked (#290). See `latch revoke` below.
- The state database and the formats sent between machines are compatible with 0.3.0, so machines and Hubs can be updated in any order, and you can go back to 0.3.0. Update every laptop that pushes logins: a laptop on 0.3.0 can still replace a login that the Hub has.

### Changed
- `latch backup` no longer takes `--move-oauth`: it fails before it writes or deletes anything. Two machines could restore the same archive and end the login on both (#189). Use `latch send --move-oauth` to move a login. `latch restore` leaves the logins of an older archive in the file, names their routes, and restores the rest. An API key that such an archive has as a login does not replace a login on this machine.
- `latch restore` and `latch receive` ask before a key or login saved on this machine goes to a new URL. On no, the route keeps its URL. With nobody to ask, as in a script, it does too, and the command exits with 1. They show each URL as latch uses it, so a look-alike letter in a host appears as `xn--`.
- `latch import mcporter` asks the same before a saved key or login goes to a new URL. With nobody to ask, it keeps the route, imports the other servers and exits with 1. A route that is not taken is not added to the default routes. All three commands hide user names, passwords and query values in the URLs they show, and refuse a URL that can't be read without asking (#266).

### Fixed
- `latch login --hub` and `latch add --hub` end the hold on an older login that a `latch push` to the same Hub left on this machine. Before, repeating that push replaced the newer credential with the older one, also after the Hub's answer was lost (#229).
- `latch push` no longer replaces a login that is already on the Hub, such as a newer one from another laptop. The Hub keeps its own, the login here keeps working, and the push says so and exits with code 1. To replace it, add `--replace`, also when you renew a Hub's login by signing in on this machine and pushing; `latch login --hub` needs no flag. An API key replaces a key on the Hub as before, and a login only with `--replace` (#260). A laptop with version 0.3.0 does not have this check, so update every laptop that pushes logins.
- The LaunchAgent and both systemd units give latch 60 seconds to stop, so it can store a login that the provider has just replaced. Before, a shorter system default could kill it first, and the route then needed another sign-in (#230). A service that is already installed gets this when you run `latch up --setup` or `latch up --install-agent` again. For a Hub, see [Upgrading from 0.3.0](#upgrading-from-030).
- A Hub killed while a push changed a route's URL sent the old credential to the new URL after a restart. Now it answers 503 for that route until the push is repeated. A request that such a push overtakes is answered 503 too, not sent to the old URL with the new credential (#199).
- On Linux, `latch hub restore` refuses a folder whose `master.key.cred` holds another key, or one it can't read, before it writes anything. Before, it restored beside that key, and the Hub then used it and could not open its credentials (#231).
- A script that ran out of time just as one of its calls went out could be told it had only timed out. It now hears that the call may have run, so an agent doesn't repeat it.
- `latch push` and `latch send --move-oauth` no longer say a login works here as before when it was revoked during the move.
- `latch revoke` ends a lease's streams, and a route's calls and servers, at once, also while another process holds the state database. Before, they could go on until the revoke was stored, for up to 5 seconds. One exception: a script's running call to an HTTP MCP server can stay open while other calls of that script wait for the database, up to about 5 seconds for each (#290). The command still answers once the revoke is stored. If it can't be, the command exits with 1 and says what was stopped and to run it again; the revoked leases stay refused, also after a restart. A revoke that has begun is stored even if the command is interrupted or the daemon stops (#268).
- While another process holds the state database, the daemon goes on with everything that doesn't need it (#287). While a route is being revoked, its MCP calls are refused.
- `latch revoke` with no daemon running no longer makes a new master key when the key is missing.
- Commands that save `config.toml`, such as `latch add`, keep its comments, its order and any key this version doesn't know, and write through a symlink instead of replacing it.
- With Browser Relay installed but not behind latch, `latch doctor` prints a note instead of counting a fault, and `latch up --setup` without a terminal no longer exits with 1 for it. It is still an error if Relay leaves its decisions to latch but its route is missing, if one that was behind latch stopped working, or if it doesn't answer.
- Moving the inbox from Tailscale to `--inbox-url` keeps the address of Browser Relay's viewer. After the machine's Tailscale name changed, `latch up --setup` drops the viewer's old address, also when the inbox keeps its own.
- An API key on a route that was changed to `oauth2`: `latch push` leaves it out and says so instead of stopping, unless it was asked for by name; a dry run finds it too; `latch backup` no longer calls it a login; and a laptop that is sent one as a login refuses it, so the sender keeps it.
- `latch custody` and `latch doctor` name commands that work for a held login whose route is no longer `oauth2`.
- `latch up --setup` and `latch up --stop` wait up to 60 seconds for a daemon that is still storing a login, and so does `latch up --restart` when no service manager runs the daemon. Before, they gave up after 10.
- When `latch add`, `latch receive` or `latch restore` gives a route another URL and a new key, the old key is deleted first. Before, a command killed between the two left the new URL with the old key.
- When `latch receive` or `latch restore` gives a route another URL, a running daemon loads it before the new key or login is stored. Before, the daemon sent the new one to the old URL until `latch up --reload`. If the daemon doesn't answer within 6 seconds, `latch add`, `latch receive` and `latch restore` stop and change nothing.
- Two latch commands that change `config.toml` at the same time no longer undo each other's change, or pair one's key with the other's URL (#267). The second waits up to 10 seconds.
- A login held for a move no longer comes back with a new URL after `latch restore` or `latch receive` stopped halfway. It is now deleted before the new URL is saved, and the error says so.
- `latch up --setup` keeps the command of a Browser Relay route that works. It replaces only one that is gone.
- A route whose URL can't be read fails with an error that names it, on a laptop and on a Hub.
- `latch login` stores a login only if its route still uses OAuth at the URL the sign-in began with (#274), and only once a running daemon has loaded that URL. If not, it stores nothing and says what to do. The messages and errors of `latch login`, `latch add` and `latch pull` no longer print user names, passwords or query values that are part of a route's URL. A provider's own error can still repeat part of it. Two things still contain that URL in full, so don't share them: the sign-in address `latch login` prints, and the output of `latch pull --json`.
- Approval cards show the invisible marks that change the direction of text as text.

## [0.3.0] - 2026-12-26

### Added
- `latch up --setup` sets a machine up in one command: the service, one MCP server for Claude Code, Codex and Cursor, the approval inbox on your tailnet through Tailscale Serve, and a code that pairs your phone. Running it again changes nothing, and it names what is missing. See [Set up a machine](docs/INSTALL.md#set-up-a-machine).
- With Browser Relay installed, `latch up --setup` puts its browser behind the same MCP server: latch decides, each agent gets a 30-day grant, and the phone that pairs also gets the viewer.
- This machine's own requests, browser requests included, can be approved from a paired phone without a Hub. `latch inbox` pairs and removes devices.
- A recovery code replaces a lost phone, on a Hub or a laptop: it unpairs every other device, ends standing browser grants and lets the new device make its own passkey.
- `latch doctor` says what keeps the phone from approving.
- On Linux with systemd 256 or later and no TPM, a new home keeps its master key encrypted by systemd's credential store. An existing `master.key` stays as it is.
- Cloud routes with no stored key: latch is an OIDC issuer and exchanges its own token with AWS STS (S3 requests signed with SigV4) or Google STS, per lease, on a laptop or a Hub. See [OIDC.md](docs/OIDC.md).
- `latch hub backup` includes the OIDC issuer and its retired grant names.
- Argument rules limit an MCP tool's argument, or a query parameter, to allowed values or patterns: `[[routes.<route>.argument_rules]]` on a laptop, `[[routes.argument_rules]]` on a Hub (query parameters only). A call that breaks one is refused before any approval. See [agent setup](docs/AGENT-SETUP.md) and [HUB.md](docs/HUB.md#argument-rules).
- A profile can expose only read-only tools (`read_only_tools`) and virtual tools: another tool under a new name with some arguments fixed (`[[profiles.<name>.virtual_tools]]`). See [agent setup](docs/AGENT-SETUP.md#expose-only-the-tools-a-job-needs).
- `latch log` shows the tool behind each MCP call.
- `latch doctor` shows the scheduled update channel, and reports when another install replaced the binary and stopped updates. `auto-update.py enable --adopt` resumes them.
- The Hub's inbox opens a step only you can do, such as signing in, at that step in the relay viewer.
- `latch mcp serve --agent <name>` says which agent the session is for. Browser grants are per agent, so a session without a name gets no browser.
- latch signs browser leases for MCP servers on the lease channel (`lease_channel`): up to an hour each, only for an agent you granted a browser. Revoking the session or the grant cuts the leases already issued.
- A browser adapter that latch did not start can ask the daemon for a lease on `lease.sock`, for an agent granted with `latch browser grant --direct`.
- `latch browser grant <agent> --identity 'jobs-*'` covers every browser Identity whose name starts with `jobs-`, including later ones. Revoking one of them takes the prefix out of the grant. See [agent setup](docs/AGENT-SETUP.md).
- `latch browser trust <key>` pins a Browser Relay host's public key and `latch browser untrust <key ID>` removes it for good: `trust` refuses that key afterwards. `latch browser key` prints latch's own, for the relay host to pin.
- A Browser Relay host asks latch which of its paired devices may sync logins. `latch browser` lists them, `latch browser allow <device ID>` lets one in (add the relay host if several asked), and `latch browser revoke device <device ID>` removes it for good. The relay host deletes the logins a removed device synced, at once or when it next connects.
- A Browser Relay host whose key you pinned keeps a channel to the daemon on `provider.sock`. latch sends it a heartbeat every 5 seconds and each revoke as it happens, and answers with the ones it missed. It decides each action the relay host asks about, from the browser policy and the lease, and sends your answer to one that had to wait for you. It records how each one ended, with the Job Harness session it was for when the relay host says so.
- `latch gate` lists and answers browser requests too. `--remember` also allows the same action there for 30 days.
- An agent can sign in with a passkey that Browser Relay holds for it. latch asks you each time, in the inbox and `latch gate`, naming the agent, Identity, site and account, and each approval allows one sign-in. A site that asks for Touch ID or a passkey gets no approval given without one.
- `latch login --client-secret-stdin` signs in with an OAuth client registered in advance that has a secret, as Google and Slack require. The secret is sealed with the sign-in and sent with every refresh. `latch import mcporter` names the servers whose secret must be entered this way. See [agent setup](docs/AGENT-SETUP.md#connect-mcp-servers).

### Changed
- An OAuth client set to `client_secret_basic` sends its secret in the HTTP Basic header. Before, latch put it in the form body, as for `client_secret_post`. A Hub or machine on an older build still does, so update it before moving such a login to it.
- An OAuth `redirect_url` on `localhost` keeps that name. Before, latch sent `127.0.0.1`, which a provider that compares the two refused. It still listens on `127.0.0.1` only.
- An OAuth provider that reports a refused refresh with HTTP 200, as Slack does, leads to a request to sign in again, not a decode error.
- A failed OAuth code exchange shows the provider's error code and description only. Before, it printed the whole response.
- `latch login` refuses an argument it does not know. Before, it ignored it.
- The daemon switches to a newly installed build while agents keep calling tools. Before, it needed a moment with no request running.
- An agent session stays open for as long as it is used. Its lease still lasts 24 hours, but using the session renews it under the same ID, even after the machine slept past its end. A revoked session is never renewed. Before, an agent left open for a day was refused.
- `latch revoke` reports an error when the state database refuses the change. Before, it said the lease was not active.
- `latch revoke <route>` ends the route's MCP calls at once. A running call ends as an unknown outcome, so an agent does not repeat an action that may have run; a call still waiting, for its turn or for approval, is refused and never sent, also after a restart. Before, the revoke waited for the running call to finish. The route works again after a new login.
- When the daemon stops a stdio MCP server, what that server started stops too, such as the server behind an `npx` or `uvx` launcher. Before, that server could keep running. A helper that should outlive its server must start its own session (`setsid`).
- `latch mcp serve` switches to a newly installed build between requests, so agents no longer reconnect after an update.
- An older GCP `oidc_exchange` route (`subject_token_env`) must point at `https://<service>.googleapis.com`, like the `grant` form, and its `token_endpoint` must be omitted, empty, or name `https://sts.googleapis.com/v1/token`; a regional STS endpoint is refused (a loopback test route may still name a local mock).
- `latch mcp call` waits through the daemon for as long as the tool keeps working. Before, it gave up after 630 seconds, approval included, and reported the outcome as unknown.
- A streamed response lasts for as long as the upstream keeps sending. latch ends it after 300 s without a byte. Before, it was cut after 300 s in all on a laptop and 120 s on a Hub, even in the middle of an answer.
- A Hub stream also ends when the user it acts for is revoked.
- A streamed response ends when its lease expires, on the laptop and on a Hub, also when the client has stopped reading. A request still waiting for its response then answers 403 `lease expired`.
- A laptop gives up on a Hub that does not accept a connection within 10 s. Before, latch set no limit of its own. A revoke, or the lease's expiry, also ends the wait for a Hub to connect or answer, with a 403.
- An AWS `oidc_exchange` route needs a `grant` and a `role_arn`; `subject_token_env` is GCP only.
- `latch oidc retire-grant` also stops credentials already exchanged for the grant.
- An MCP tool list of more than 32 pages is refused, not cut off: a tool listed again on a later page looked unique. A call refused because of its tool list, or because its tool changed, is in the audit log as a 403.
- A Hub no longer forwards a caller's `proxy-authorization`, `x-api-key` or `x-goog-api-key` headers, as the laptop proxy already did.
- Once a lease is revoked, latch writes no more of a response, including chunks queued for a client that had stopped reading or that came from a Hub, and makes no further OIDC provider call: an exchange in flight is abandoned. A request refused that way answers 403 `lease revoked`, not 502. A response whose client never reads is closed within about a second of the revoke, on the laptop and on a Hub; other streams on the same HTTP/2 connection stay open.
- An approval of a gated HTTP request covers its query, its forwarded headers and the user a Hub request acts for (`x-latch-obo-user`), as well as its route, method, path and body. Before, approving `GET /a?v=1` also approved `GET /a?v=2`. The approval card shows the query and that user. Both proxies now forward only the caller headers the kernel allows (`AllowedHeaders`), and refuse a request whose headers it rejects with 400. The laptop sends its Hub only those headers and `x-latch-obo-user`, keeping repeated headers. HTTP approvals pending when you upgrade never match a request again: the request waits on a new gate. MCP approvals are unchanged.
- A move of an OAuth login that breaks half-way can no longer leave two machines, or none, with a login that works. The login is held here until the other machine says whether it took it, and repeating the command settles it. `latch doctor` and the new `latch custody` show a held login. Both machines need this version: a login does not move to or from an older one, which is told to update; API keys and settings still copy with `latch send`, and to an older Hub. An older laptop's `latch push` that includes a login is refused whole, and so is its `latch login --hub`.
- A Hub that can't save a pushed route to `hub.toml`, as when the file is mounted into a container by itself, stores nothing of the push and says so. Before, it kept the credential with no route to it. A push that changes only credentials no longer rewrites `hub.toml`.
- Moving an OAuth token (`latch push`, `latch send --move-oauth`, `latch backup --move-oauth`) no longer races with a refresh of it. Before, a refresh during the move left neither machine with a token that worked. `latch send` now reads the token when the receiver pairs, a store stopped by another change is an error, and a token this machine could not delete is reported as not moved, with exit code 1.
- Edge installs the newest commit on `main` that passed CI. Before, it waited for the very latest commit, so a busy `main` could hold updates back for hours. Re-run `auto-update.py enable` to get this.
- At the default level, a remembered browser approval covers only what was approved: allowing an agent to open pages on a site no longer lets it type there, or the reverse. At `strict`, any grant for a site still counts.
- `latch up` waits up to 15 s for a daemon that is still starting, as on a busy machine. Before, it reported an error after 2 s although the daemon then came up.
- `latch hub pair` without `--role` uses the person's role in `hub.toml`. Before, it made them a member, so an owner who paired a laptop could no longer push to the Hub.
- `latch hub pair` refuses someone who is not in `hub.toml`, and prints the lines to add. Before, they paired but could reach no route, and the next change to `hub.toml` revoked them. A Hub that lists no `[[members]]` still pairs anyone. Someone just added can pair at once. While `hub.toml` has a mistake in it nobody can pair, and the command names the mistake.
- Someone listed more than once under `[[members]]` in `hub.toml` has the lowest of those roles, when they pair without `--role` and whenever the Hub applies the file. Before, the last entry decided. If that takes a role away from someone, leave only the entry you mean.
- `latch hub pair` needs `--subject`, and refuses unknown flags and missing values, with exit code 2. Before, it ignored them, and with no `--subject` it paired someone called `member`.
- `latch grant` refuses unknown flags and invalid values, with exit code 2. Before, it ignored them, so `--readonly`, `--budget` with no amount or `--ttl 60s` gave a wider or longer grant than was asked for. `--ttl` takes seconds: write `--ttl 60`.
- `latch trust --revoke` works from any folder in the repository. Before, from a subfolder, it revoked nothing.
- `latch add --from-env <file> --shred` keeps the line of a key it may not have read in full, and names the key: an unquoted value with a ` #` in it, or quotes that do not match. If a later line for the same key was read in full, that value is the one stored, and the earlier line stays in the file without being named. A byte-order mark at the start of the file no longer hides its first key. The comment after a value is no longer imported as part of it. The intake page reads values the same way and names those keys too.
- `latch hub serve` stops cleanly on SIGTERM, as on Ctrl-C: it finishes and stores a login refresh that is under way. A second signal stops it at once. The Compose file and the documented `docker run` now allow 60 seconds for this, and mount the folder that holds `hub.toml`, so the Hub can save changes to it. A Hub you already run needs this change in your own file. Keep its master key, because a new one cannot open its data, and follow [these steps](docs/HUB.md#already-running-a-hub-in-a-container).
- `latch hub backup` and `latch hub restore` list what the archive leaves out: `hub.toml` and what it names, the Hub's own TLS files, custom presets and the inbox's notification key. The archive itself is unchanged. See [What a backup leaves out](docs/HUB.md#what-a-backup-leaves-out).
- `latch hub backup` replaces the last archive only once the new one is complete. Before, a backup that failed part way, as on a full disk, left a broken file in its place. The disk now needs room for both. An archive mounted as a single file, in a folder latch can't write to, or on a network share that can't confirm a write is still overwritten in place.
- A Hub reads at most 64 KiB of a pairing or `latch up --oidc` request and 1 MiB of a webhook, and answers HTTP 413 to a longer one.
- A proxied request over 16 MiB is refused as soon as it passes the limit, on a laptop and on a Hub.
- A request body has to arrive in time: within 10 s for pairing, `latch up --oidc`, the inbox and a passkey, 30 s for a webhook and 300 s through a proxy, or latch answers HTTP 408 (403 for a passkey). A proxied request still being sent when its lease ends is answered 403.
- An event or revocation stream from a Hub now ends when its lease expires or is revoked. A revoked reader is sent the notice for its own lease first.
- A lease may have 256 proxied requests open at a time, on a laptop and on a Hub, and 32 event or revocation streams on a Hub. The next one is answered HTTP 429 until another ends. Leases passed on from one count with it.
- A Hub closes its open pairing codes after 1,000 wrong ones, and `latch hub status` prints `pairing=stopped` until `latch hub pair` makes a new one.
- A device pairs with a Hub by what `hub.toml` says when it finishes pairing. A role given with `--role` holds unless the listed one changes in between.

### Fixed
- A push to a Hub changes only its own routes in `hub.toml`. Before, it wrote the whole file again, which removed every comment and every setting this version does not know. While `hub.toml` has a mistake in it, a push that adds or changes a route is refused. Before, it replaced the file.
- `latch top` answers while a keep-alive MCP server is in a call. Before, it waited until the call ended.
- A streamed reply of several megabytes from an MCP server takes less CPU to read. Before, latch searched an unfinished event again from its start each time more of it arrived.
- A stdio MCP server that logs a line that is not UTF-8 keeps its log, and `latch logs` keeps showing it. Before, latch closed the pipe the server logs to, and a server that wrote to it again could die during a call.
- `latch run` revokes its lease when Ctrl-C, a SIGTERM or a closed terminal ends it, and when its command could not start. Before, it left a leftover lease for up to four hours. After Ctrl-C it now waits for the command to end first, as a shell does. A command that another signal ended now gives exit code 128 plus the signal's number, not 1.
- `latch up --help` prints the usage. Before, it started the daemon. `--help` or `-h` after any other command prints the usage too: many ignored it and did their work, such as `latch hub stop --help`, which stopped the Hub. Once `latch run` has its command, the flag goes to that command. `latch oidc` still refuses it, with its usage and exit code 2, and so does a command latch does not know.

### Security
- A gate on a path (`latch run --gate`, or `gate_paths` in a repo) also covers that path written with percent-escapes. Before, `DELETE /b/%61dmin` skipped a gate on `DELETE /b/admin`, although an upstream reads both as the same path.

## [0.2.1] - 2026-12-16

### Operator approvals
- Opt in to a device-bound Secure Enclave key with `latch gate --enroll` on macOS or a passkey with `latch hub gate --enroll-passkey` on an HTTPS Hub. Enrolled hosts verify approvals again when consuming a gate. Denials and unenrolled hosts keep their existing behavior.
- Upgrade and restart all local services before enrollment. Older services cannot enforce the new proof. See [operator approvals](docs/HUB.md#operator-approvals) for prerequisites, backup and recovery.

### Added
- Preview MCP policy decisions, signed snapshots and estimated USD costs with the [Wasm SDK and offline playground](npm/kernel/README.md).
- Compatible local daemon upgrades wait for idle connections, approvals, leases and evaluations. `latch --version --json` and `latch doctor` report schema support.
- Native and npm installs stage verified binaries before replacement. On macOS and Linux, choose daily Stable releases or Edge builds from main after CI passes.
- `latch doctor` flags a paired Hub or saved grant whose lease has expired, and notes one that runs more than a week or reaches every route with no budget. `latch doctor --tools` lists each route's upstream tools and flags names in `gate_tools`, `ungated_operations`, `ungated_listing`, `ungated_limits` or `[actions]` that the upstream no longer has.
- `latch mcp serve` speaks MCP protocol 2026-07-28 alongside the older revisions: `server/discover`, the protocol version and client capabilities in each request, and the Tasks extension when the daemon is running. A gated call becomes a task stored in the state database. It waits for the operator, survives a daemon restart and calls the upstream once. Only the operator decides its gate: neither the client's `tasks/update` answers nor the agent that started the task, even after its session ends or the daemon restarts. A cancel after the decision changes nothing. Clients that call `initialize` are unchanged.

- `ungated_listing` lets a gated dispatcher tool's bare `{}` call, which lists its operations, skip the gate. It is opt-in per tool and counts toward `ungated_limits`.

### Fixed
- A login held after a move that was not confirmed ends when a key replaces it (`latch add`, `latch restore`). Before, it stayed sealed in the state database, where `latch custody` did not show it and `latch revoke` did not delete it. `latch revoke <route>` now also deletes one an earlier version left; the API key stays.
- A login revoked while its token was being refreshed stays revoked. Before, if a key or a new login was stored before the provider answered, the refresh replaced it with the revoked login.
- `latch revoke` deletes a route's login and keeps an API key, whatever kind the route has in the config now. Before, a key was deleted when its kind had been changed to `oauth2`, and a login stayed when it had been changed from it, and `latch backup`, `latch send` and `latch push` copied it as if it were an API key. `latch restore` and a Hub no longer accept one stored that way by an earlier version. If latch can't open what is stored to tell, revoke says so and exits with code 1.
- `latch push`, `latch send --move-oauth` and `latch backup --move-oauth` refuse to move an API key whose route's kind was changed to `oauth2`, and a Hub refuses to take one as a login. Before, the key was sent as a login, which works nowhere, and deleted here.
- `latch revoke` and `latch login --hub` delete the folder, with its sealed login, that a `latch login --hub` stopped part way left more than an hour ago.
- A call no longer fails with "database is locked" because the disk is slow: the daemon and the Hub keep their store open. Before, each request could be the last to close it, which locks out the others until the disk has caught up.
- A newer CLI can no longer migrate an existing managed database ahead of the daemon. Migrations save a private SQLite snapshot first.

## [0.2.0] - 2026-12-16

### Added
- Scoped discovery and shared MCP tool catalogs, opt-in stdio cleanup after five idle minutes with `lifecycle = "idle"`, bounded Luau `latch.map` and `latch.parallel`, and `latch mcp nanocode` configuration output.
- Independent delegated budgets and per-agent reports with `latch spend --tree` and `latch hub spend --tree`. Remote runs keep the same lease across requests.
- Durable reservations. Operators can inspect outstanding charges with `--pending` and reconcile confirmed usage with `--settle`.

### Upgrading
- Stop old daemons, Hub processes and local runs and back up state before upgrading. Migration refuses a live daemon or Hub. Schema v3 preserves root totals and prevents older binaries from opening the upgraded database. Restore the backup to roll back. See [spend and recovery](docs/HUB.md#spend-and-recovery).
- Existing `keep-alive` sessions retain their state during idle periods. Configuration reloads preserve unchanged launches.
- Hub principal caps now pool spend across all leases in the current UTC hour and the previous 23 hourly buckets. Older clients retain their root-wide narrowed budget.
- A Hub root supports 4,096 unrevoked child IDs. See [delegation limits](docs/HUB.md#spend-and-recovery).
- Time spent waiting for operator approval no longer exhausts the Luau execution budget.

### Security
- Gate decisions must come from the operator, not the gated agent. The daemon refuses an approval sent from within the gated agent's process tree, or from a caller it cannot identify; denials are always accepted. Without a running daemon, approving a gate needs the interactive prompt.
- The gated agent is found past the programs that only relay a `latch` command (the npm package's `latch.js` shim, npx, npm and shells); before, the relay was taken for the agent. Processes the daemon starts (stdio upstream servers) cannot approve either.

### Changed
- At most 8 gates can be pending on one route at a time. Further gated calls on that route fail at once with "too many approvals already pending on this route" until one is decided or expires.
- `latch mcp serve` no longer offers MCP protocol 2026-07-28 or the experimental `tasks` capability. A client asking for 2026-07-28 is answered with 2025-11-25, and `tasks/*` methods return "method not found". The in-memory task list is gone: a gated call waits on its gate, and the gate row in the state database is the record.

### Fixed
- Model lookups, token counting and failed connections leave no outstanding estimates. Storage failures return HTTP 503.
- A pending MCP gate keeps its complete arguments, so `latch gate -v --json` shows the exact request (up to 64 KiB) instead of a 512-byte preview.
- `latch gate -v`, `latch approve -v` and `[d]` at the gate prompt print the call's complete arguments, not the 512-byte preview.
- Control characters and bidi overrides in gate card text are shown escaped, so a tool argument cannot move the cursor, recolor the card or add lines to it.

## [0.1.9] - 2026-12-15

### Changed
- A gated call waits up to 10 minutes for a decision, up from 2, so a person away from the screen can still answer it.

### Added
- Prices for Claude Opus, Sonnet and Haiku 5.5, so budgeted Anthropic leases accept them.

## [0.1.8] - 2026-12-15

### Added
- `ungated_limits` caps a tool's ungated operations per rolling minute and day. Past a cap, calls wait at the gate again instead of running unattended. Counts are kept in memory and reset when the daemon restarts.
- `latch up --reload` applies an edited `config.toml` to the running daemon without a restart. Calls already running finish, and a config that fails to load leaves the old one in force.
- Approval cards from ACP sessions name the session that asked.

## [0.1.7] - 2026-12-14

### Added
- MCP routes can exempt exact `operation` names from an explicit tool gate. All other operations still require approval.

### Fixed
- `latch mcp call` no longer gives up before a gate can be approved. The CLI waited 90s while a gated MCP tool call waits 120s for `latch gate`, so every gated call ended in "IPC request timed out", even when approved late. The IPC deadline now outlives the gate wait (checked at compile time), and the CLI prints the pending gate's id with the approve and deny commands as soon as the gate opens.

## [0.1.6] - 2026-12-10

### Fixed
- Security: rusqlite 0.35 → 0.43 (bundled SQLite fix for RUSTSEC-2026-0459); drop unmaintained `rustls-pemfile` for `rustls-pki-types` PEM parsing (RUSTSEC-2025-0134); serde 1.0.230 (1.0.229 yanked). RUSTSEC-2026-0620 (curve25519-dalek AVX-512, nightly-only) is ignored with justification in `deny.toml`.

- macOS: `stdio` MCP servers no longer run under `latch`'s privacy identity. Each child is launched through a hidden `latch __exec-disclaimed` trampoline (`posix_spawn` + `POSIX_SPAWN_SETEXEC` + `responsibility_spawnattrs_setdisclaim`, isolated in the new `latch-disclaim` crate), so TCC prompts such as "latch was prevented from modifying apps" name the MCP server that asked, and permissions granted to `latch` never pass to the servers it hosts.
- `on-demand` `stdio` MCP servers are no longer launched just to list tools: tool lists are cached in `~/.latch/cache/stdio-tools/` (keyed on version, command, args, cwd and the program binary's size/mtime, refreshed after 24h or by `latch mcp list <route> --refresh`), so only a real `tools/call` starts the server.
- The generated LaunchAgent plist sets `WorkingDirectory`, and `cli_e2e` always stops its test daemon, even on panic.

## [0.1.5] - 2026-12-08

### Added

- Contributor guidance and PR review templates: root `AGENTS.md` (judgment-only invariants) and `.github/pull_request_template.md`.
- Supply-chain, formal, and fuzzing armor: `deny.toml` (`cargo-deny` license & advisory policy), 4 `cargo-fuzz` targets under `fuzz/` (`fuzz_lease_codec`, `fuzz_canonical_path`, `fuzz_sse_events`, `fuzz_dpop_verify`), `#[cfg(kani)]` bounded model checking harnesses in `latch-kernel`, and `.github/workflows/nightly.yml` (nightly fuzzing, `cargo-mutants` on `latch-kernel`, and `cargo kani`).
- Immutable `v1` golden binary compatibility fixtures (`golden_compat.rs`) locking wire-format stability for `LeaseChain`, `PortableGrant`, and `LATCH-LOCAL-V1` archives.
- Structured `tracing` support (`RUST_LOG` + `LATCH_LOG_FORMAT=json` for containerized `latch hub serve`) and injectable `Clock` abstraction (`clock.rs`) for deterministic budget/TTL tests.
- Fast inner-loop `cargo xtask quick` target, `--locked` gate support, MSRV `1.89.0` + `shellcheck` + `cargo-deny` + PR Alpine Docker smoke checks in CI, and `--remap-path-prefix` on release builds.

### Changed

- Replaced dead M0 `DryRunUpstreamClient` with production `AuthorizedHttpClient` requiring `&AuthorizedHop<'_>` on both local HTTP proxy and Remote Hub upstream dispatch, enforced by `gate-types` (banning raw `reqwest::Client` in proxies and raw `reqwest::Client::new` outside `custody/http.rs`).
- Enabled `#![deny(clippy::indexing_slicing)]` across `latch-kernel` and `clippy::mem_forget = "deny"` across the workspace, added paired `debug_assert!` invariants in `Policy::evaluate`, `AuthorizedHttpClient::build_request`, and `BudgetManager`, and replaced stringly-typed route/credential discriminants with typed `RouteKind` and `CredentialKind` enums.

## [0.1.4] - 2026-12-08

### Added

- **Hub metadata pull (`latch pull <alias>` / `latch hub pull <alias>` -> `GET /v1/meta/pull`):** Paired machines pull updated authorized route metadata, `has_secret` status, and custom presets without re-pairing — strictly non-secret (raw secrets are write-only and never exportable from a Hub over the network).
- **Owner-only custody promotion (`latch push <alias> [routes...] [--dry-run] [--keep-oauth]` -> `POST /v1/custody/push`):** Promotes local HTTP/MCP routes and credentials to a Hub over PQC TLS 1.3 + RFC 9449 DPoP with atomic `hub.toml` persistence, audit logging, and safe `N = 1` OAuth2 custody handoff (scrubs local OAuth2 refresh tokens once the Hub confirms receipt). Hub runtime (`HubState::resolve_upstream_auth`) now natively handles both sealed `ApiKeySecret` JSON and `OAuthTokenSet` with single-authority Hub-side OAuth2 refresh.
- **Remote intake (`latch add --hub <alias>` / `latch add --web --hub <alias>` / `latch login <route> --hub <alias>`):** Enroll API keys (CLI or local Dark Cockpit browser card) or run browser OAuth 2.1 PKCE on a laptop and seal directly into a headless Hub with zero local secret copy.
- **Local laptop-to-laptop cloning & migration:**
  - Encrypted local snapshots (`latch backup <file> [--move-oauth]` / `latch restore <file> [--replace]`): PBKDF2-HMAC-SHA256 (210k iters) + ChaCha20-Poly1305 AEAD (`LATCH-LOCAL-V1`), re-sealing into the target machine's own Keychain/master key.
  - Ephemeral one-shot SPAKE2+ peer transfer (`latch send [--move-oauth]` / `latch receive <code>@<host:port>`): Ristretto255 PAKE mutual authentication + ChaCha20-Poly1305 AEAD with 5-attempt rate limit, zero cloud relay, zero persistent listening port, and ACK-before-scrub on `--move-oauth`.
  - Safe OAuth2 guard: skips OAuth2 refresh tokens by default (prompting independent `latch login` on the target machine) unless `--move-oauth` is explicitly passed for machine migration.

## [0.1.3] - 2026-12-07

### Added

- Ephemeral & cloned VM bootstrapping on the exact same Ed25519 + attenuated `LeaseChain` + DPoP primitive: self-contained portable `latch grant` JSON (`version`, `jti`, `endpoint`, `hub_pk_b64`, `routes`, `ca_cert_pem`), zero-private-key-in-transit `--holder-pk`, `latch up --grant-stdin | --grant-file`, stateless `latch run --grant-file [--holder-key-file] [--shred-grant]` (enforcing `0600`, never via env/argv), and durable SQLite `revoked_jtis` tombstones so per-VM `latch hub revoke <child-jti>` survives Hub restarts.

### Security

- Fail closed on empty route intersections across `[scopes]`, `--profile`, repo manifests, `--route`, and Hub member/workload policies (never widen empty route sets to `RouteScope::All`).
- Bind `hub_alias` to every minted local lease so leased children cannot pivot between `local` and paired Remote Hubs.
- Hard-refuse `latch run`, `latch up --restart`, and `latch up --oidc` when `LATCH_LEASE` is set in the environment.
- Restrict `handle_pair_finish` on Remote Hubs to return only the member's authorized route names.

### Fixed

- Remote Hub proxy now injects `stream_options.include_usage = true` and parses SSE usage frames incrementally so streaming LLM calls settle exact micro-dollar spend.
- Offline child lease attenuation (`latch grant --save-as` and `latch run --hub <alias>`) now reads `LeaseChain::effective_bounds()` instead of root fields, fixing chained attenuation and `WideningAttempt` errors.
- `latch revoke <route>` now cuts active HTTP streams/leases immediately while preserving sealed `api-key` secrets; stopped-daemon `latch revoke <lease-id>` now revokes leases in SQLite.
- `LATCH_MASTER_KEY_FILE` environment variable is now honored by `latch hub serve` and `latch hub backup`.
- Local `latch gate <id>` pressing `[n] Deny` now submits `DecideGate { approve: false }` immediately instead of exiting without deciding; `latch gate --deny <id>` accepts flags before the ID.
- Fixed `latch add --web` route-input focus retention, preset-to-custom URL clearing, `--url` override, base64 `=` secret paste detection, pre-write batch validation, and HTTP 200 flush timing.
- Validated `[scopes]` and `[profiles]` entries on `config.toml` load, validated `--url` and `--preset` in `latch add` while preserving existing route policy fields, allowed `latch trust` from repo subdirectories, and guarded `latch hub backup` against missing DBs.
- Fixed `Dockerfile` runtime (`alpine:3.21` with `ca-certificates`, `libstdc++`, `libgcc` + build-time `/latch --version` smoke check), fixed `docs/hub/docker-compose.yml` `CMD` healthcheck syntax, normalized `LATCH_VERSION` in `scripts/install.sh`, and consolidated macOS CI builds onto a single `macos-15` job.

## [0.1.2] - 2026-12-07

### Added

- One-shot loopback browser card (`latch add [routes...] --web`) matching the Dark Cockpit design language, with blended route/secret compound inputs, progressive `+ Add key`, paste-anywhere / drag-and-drop `.env` batch expansion (skipping app-internal vars by default), 256-bit single-use token, and strict `Host` + `Origin` CSRF protection.
- Remote Hub deployment guide and vendor-agnostic container recipe: `docs/HUB.md` and `docs/hub/docker-compose.yml` (raw TCP passthrough on port `8443` preserving end-to-end `X25519MLKEM768` TLS 1.3).

### Changed

- Rewrote `ARCHITECTURE.md` into a concise codebase map with native Mermaid diagrams for trust boundaries, request/policy verdicts, and non-cascading revocation.
- Grouped `latch --help` into `Core`, `Inspect`, and `Remote Hub` sections, and updated `docs/AGENT-SETUP.md` with the 3-tier secret intake ladder (`request_secret` -> `--web` -> TTY).

## [0.1.1] - 2026-12-07

### Added

- Non-breaking protocol negotiation across local and remote edges: `X-Latch-Protocol` / `X-Latch-Version` headers on Hub traffic, `/v1/health` capability discovery (`version`, `protocol`, `min_protocol`, `max_protocol`, `features`), and `426 Upgrade Required` only when a peer's major wire protocol generation is genuinely unsupported.
- Local daemon version/IPC reporting in `Pong`, `TopSnapshot`, and `HubCtlResponse::Status`, soft version-skew advisories in `latch doctor` / `latch top`, `latch up --restart`, and `latch doctor --hubs` live Hub probing.
- Fail-closed SQLite forward-schema guard (`StoreError::UnsupportedSchemaVersion`) so rolling back to an older binary never corrupts a newer database.
- Optional `min_version` guard across `config.toml`, `hub.toml`, and `.config/latch.toml`, plus non-fatal stderr warnings on unknown top-level keys in `config.toml` and `hub.toml`.
- End-to-end compatibility and release distribution test coverage (`compat_e2e.rs`), multi-arch GHCR container publishing, Homebrew tap formula generation, crates.io/`cargo-binstall` packaging, and `@machineyearningengineer/latch` npm wrapper.

## [0.1.0] - 2026-12-07

### Added

- Local daemon (`latch up`, `--install-agent`) with split operator (`ctl.sock`) and agent (`data.sock`) Unix sockets, `LaunchAgent` (macOS) and `systemd --user` (Linux) autostart, and live lease/spend telemetry in `latch top` and `latch log`.
- Strict OS Keychain custody (failing loudly on locked/denied macOS Keychain access instead of silently downgrading to plaintext `master.key`), SQLite `key_canary` mismatch detection, hidden-echo TTY secret prompts (`latch add <name>`), and safe targeted `latch add --from-env .env --shred`.
- Three-layer narrow-only scoping: zero-repo-file `[scopes."<path-or-glob>"]` and `[profiles.<name>]` (`--profile <name>`) in `~/.latch/config.toml`, plus optional git-committed `.config/latch.toml` (preferred) or `latch.toml` with interactive TTY TOFU approval (`latch trust`, `--revoke`) and fail-closed checks on ambiguous or deleted trusted manifests.
- Local MCP router (`latch mcp list`, `call`, `serve`, plus top-level `latch import mcporter`) with `stdio` and Streamable HTTP transports, OAuth 2.1 single-writer refresh, repo `blocked_tools` enforcement, destructive tool gating (`destructiveHint` / `gate_tools`, opt-out via `allow_destructive = true`), and `--compact` mode (`search`, `call`, sandboxed Luau `eval`).
- Zero-secret command runner (`latch run`) with authenticated loopback HTTP/2 proxy (`127.0.0.1:4731`), OAuth2 bearer auth forwarding, per-route `allow_unpriced` enforcement (`402 Payment Required` on unpriced budgeted calls), and exact integer decimal budget caps with ISO 4217 currency tagging.
- Human approval gates (`latch gate`, `latch approve`, `latch hub gate`) using a unified 4-slot `ActionCard` bound to the canonical request digest.
- Remote Hub (`latch hub`) with 6-digit SPAKE2+ pairing over TLS 1.3 (`X25519MLKEM768`), offline lease attenuation (`latch grant --save-as <alias>`, automatic `--hub --budget` child attenuation), RFC 9449 DPoP, on-behalf-of intersection, fork-safe CI OIDC (`latch up --oidc --alias <name>`), signed webhook bridge, `1Password` / `Bitwarden` / `SOPS` sync adapters, encrypted DR backups, and `<100 ms` active stream revocation (`latch revoke`).
- Mechanical workspace gate (`cargo xtask gate`) covering formatting, clippy, tracked-file limits, type boundaries, SQL query plans, cross-boundary E2E tests, and 80,000 kernel property-test cases.

[Unreleased]: https://github.com/machineyearningengineer/latch/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/machineyearningengineer/latch/compare/v0.1.9...v0.2.0
[0.1.9]: https://github.com/machineyearningengineer/latch/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/machineyearningengineer/latch/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/machineyearningengineer/latch/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/machineyearningengineer/latch/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/machineyearningengineer/latch/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/machineyearningengineer/latch/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/machineyearningengineer/latch/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/machineyearningengineer/latch/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/machineyearningengineer/latch/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/machineyearningengineer/latch/releases/tag/v0.1.0
