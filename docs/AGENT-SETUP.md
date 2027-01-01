# Agent Setup Guide

Read this file when a user asks you to install or configure `latch`.

## Rules

- Never print, echo, or commit raw API keys, tokens, or `.env` values.
- Do not edit IDE or agent configs unless the user asks which clients to wire.
- Ask the user before running `--shred` on an existing `.env` file.

## 1. Install

macOS or Linux (prebuilt binary with SHA-256 verification):

```sh
curl -fsSL https://raw.githubusercontent.com/machineyearningengineer/latch/main/scripts/install.sh | sh
```

Or build from source (Rust `1.89+`, plus `cmake` and a C compiler on Linux):

```sh
cargo install --git https://github.com/machineyearningengineer/latch latch-cli
```

Verify the binary:

```sh
latch --version
```

## 2. Start the Local Daemon

```sh
latch up --setup
latch doctor
```

This also gives Claude Code, Codex and Cursor one `latch` MCP server and opens
the approval inbox to the user's phone, so ask first. It prints a pairing code:
the user enters it on the phone. See [Set up a machine](INSTALL.md#set-up-a-machine).
`--setup` needs v0.3.0 or later. For the service alone, run
`latch up --install-agent`.

On macOS this installs a `LaunchAgent`; on Linux it installs a `systemd --user` service.

## 3. Common User Workflows

### Seal API keys and isolate repos / worktrees

Never ask the user to paste secrets into agent chat. Use this 3-tier intake ladder:

1. **Host secret card (T3 Code `request_secret`):** Request the key with `delivery: "file"` and pipe directly into `latch add <name> --api-key-stdin < "$file"`. The secret never enters agent context.
2. **Any other agent host or batch setup (`--web`):** Run `latch add openai anthropic --web` (or `latch add --web` for open batch / `.env` paste). Opens a one-shot `127.0.0.1` card that seals directly into OS Keychain and shuts down immediately.
3. **Interactive terminal:** `latch add openai` (hidden-echo TTY) or `latch add --from-env .env` (ask before `--shred`).

```sh
latch add openai anthropic --web
latch run --budget 2.50 --route openai -- pnpm dev
```

To isolate routes and caps per repo or git worktree without adding any file to the repo, define `[scopes."~/dev/work/**"]` or `[profiles.<name>]` in `~/.latch/config.toml` (no `latch trust` needed). When committing shared team policy to a repo, prefer `.config/latch.toml` to keep the repo root clean (root `latch.toml` also works; pin with `latch trust`):

```toml
routes = ["openai", "github"]
budget = "2.50"
currency = "USD"
blocked_tools = ["github__delete_repository"]
gate_paths = ["POST /v1/batches"]
```

### Add a listed service

```sh
latch add exa                     # comes with latch, as do parallel and context-dev
latch add exa --as exa-work       # a second account
latch add ai.exa/exa              # from registry.modelcontextprotocol.io
latch add crm                     # from ~/.latch/services/crm.json
```

latch shows the address, the sign-in page and the scopes, writes the route and
opens the sign-in. It signs in as shown and nowhere else. Only the services that
come with latch are added without asking. For the others, a person at a terminal
has to agree. Parallel has one scope, `*`, which is all your account can do there.
If you don't finish the sign-in, run the same command again. If the provider only
accepts apps registered with it beforehand, latch says so and adds nothing: see
[Connect MCP servers](#connect-mcp-servers).

A name is looked up in this order:

1. With a flag for a key, such as `--api-key-stdin`, `--url`, `--web` or `--hub`,
   and for a preset such as `openai`, `latch add` stores a key as before.
2. A name with a slash is asked for in the MCP Registry. Nothing else uses the
   registry. `LATCH_REGISTRY_URL` names another one with the same API.
3. `~/.latch/services/<name>.json`, then the services that come with latch.

The route is a copy. You can change or delete the list, and what you added keeps
working. To change a route, edit `~/.latch/config.toml`.

An entry is a [`server.json`](https://github.com/modelcontextprotocol/registry/tree/main/docs/reference/server-json),
as the registry has them. latch uses its first `streamable-http` address. What
that format has no field for goes under latch's own key, and all of it is
optional:

```json
{
  "name": "com.example/crm",
  "title": "Example CRM",
  "description": "Customers and deals.",
  "version": "1.0.0",
  "remotes": [{ "type": "streamable-http", "url": "https://mcp.example.com/mcp" }],
  "_meta": {
    "io.github.machineyearningengineer.latch/service": {
      "signIn": "oauth",
      "scopes": ["crm.read"],
      "gateTools": ["delete_customer"]
    }
  }
}
```

- `signIn` is `oauth` or `none`. Without it, latch asks the server, and adds
  nothing if it can't find out.
- `scopes` are those to ask for. Without them, latch asks for those the server
  names. An empty list asks for none.
- `gateTools` wait for your approval. An entry can't loosen a rule.

latch refuses an entry that starts a program, needs a key in a header, or has an
address that is not HTTPS or could be taken for another. One on this machine may
have an `http://127.0.0.1` address.

To use your servers in a client without latch, run `latch mcp export`. It prints
the `mcpServers` JSON that Claude Code (`.mcp.json`), Cursor and VS Code's Copilot
read, without any login, so each client signs in again. In `.vscode/mcp.json`, VS
Code calls the same object `servers`: rename it there.

Some servers put a key in their URL. latch prints a URL only if it belongs to a
service that comes with latch, or has just a usual path such as `/mcp` after the
host. It names the others. Look at each, and add it with `--include <route>` if it
holds no key. latch can't recognise a key in a host name, such as
`https://<key>.example.com/mcp`, so look for those before you share the output.

### Connect MCP servers

```sh
latch import mcporter       # optional: migrate an existing mcporter registry
latch mcp list
latch login <server>        # interactive OAuth sign-in when required
```

Some providers, such as Google and Slack, only accept an OAuth client you
registered with them. Put its ID on the route:

```toml
[routes.search-console]
kind = "oauth2"
url = "https://<the provider's MCP server>/mcp"

[routes.search-console.oauth]
client_id = "<client id>"
requested_scope = "https://www.googleapis.com/auth/webmasters.readonly"
```

Then enter its secret at sign-in. It is asked for with the input hidden, or read
from a pipe, and never goes in the config or an argument:

```sh
latch login search-console --client-secret-stdin
```

- latch seals the secret with the sign-in and sends it with every refresh. A
  later `latch login` reuses it while the client and provider stay the same; use
  the flag again after replacing the secret, and for every `--hub` login, which
  keeps nothing here.
- Before the browser opens, latch prints where the secret will be sent and asks
  whether to continue. The MCP server chooses that address, so check that it is
  your provider's. A piped secret is sent without asking.
- Update a Hub or another machine before moving such a login to it. An older
  latch cannot refresh one whose provider wants `client_secret_basic`.
- The secret moves with the sign-in. `latch push`, and `latch send` with
  `--move-oauth`, delete it here once the other machine confirms that it has it.
  A backup, and a send without `--move-oauth`, leave both out.
  `latch push --keep-oauth` copies them and keeps them here.
- A push leaves a login that is already on the Hub. To renew that one, sign in
  with `latch login <route> --hub <hub>`, or sign in here and push the route
  with `--replace`.
- Without `requested_scope`, latch asks for every scope the server lists.
- For Google, create a "Desktop app" client: it accepts latch's callback on any
  local port. For a provider that wants an exact callback, register it and set
  the same `redirect_url`, for example `http://localhost:58744/callback`.
- latch sends the secret the way the provider's metadata asks for. To choose, set
  `token_endpoint_auth_method` to `client_secret_post` or `client_secret_basic`.

To expose a filtered MCP server to an agent client over stdio:

```sh
latch mcp serve --servers github,linear --compact
```

Add `--agent <name>` to say which agent the client is. What a person lets an
agent do in browsers (`latch browser grant <name>`) is per agent, so a client
started without a name gets no browser. The name is what the client's own
config says: it tells your agents apart, and does not prove which one is
running.

For a program that makes a new browser Identity each time, such as one per job
application, grant a name prefix:

```sh
latch browser grant job-harness --identity 'jobs-*'
```

This covers every Identity starting with `jobs-`, including later ones. `*`
goes only at the end, after at least one character, so no grant covers all
Identities. The browser adapter must name the Identity it wants, since a lease
never holds a prefix. `latch browser revoke identity jobs-app-1` also takes
`jobs-*` out of every grant that has it, and says so. Leases already issued for
other `jobs-` Identities run until they expire, an hour at most.

An agent that starts its browser adapter itself, not through latch, needs a
grant made with `--direct`. Any program running as you can then use that
agent's name to get a browser lease.

A device paired with a trusted Browser Relay host syncs logins only once you
allow it. `latch browser` lists the ones waiting, with the ID Relay shows:

```sh
latch browser allow 1f2e3d4c
latch browser revoke device 1f2e3d4c
```

If several relay hosts have asked about the same device, name one after its ID.

Removing one is final for that pairing, on every relay host. Each deletes the
logins it synced, at once or when it next connects. `latch browser untrust`
also forgets what you allowed for that relay host, and is final for its key: to
use it again, give it a new host key and trust that one. To remove a device
latch no longer lists, give its full key ID.

For Nanocode, generate a scoped entry with `latch mcp nanocode --servers github,linear`. See [compact discovery and parallel Luau examples](NANOCODE.md). Use `latch mcp list github --refresh` when upstream tools change. Operators can inspect delegated budgets with [the spend report](HUB.md#spend-and-recovery).

For a dispatcher that selects exactly one operation via a top-level string,
gate the tool and exempt only verified read operations.

```toml
[routes.example]
kind = "oauth2"
url = "https://example.org/mcp"
gate_tools = ["mail"]
ungated_operations.mail = ["messages.list", "messages.get"]
ungated_limits.mail = { per_minute = 30, per_day = 300 }
```

The exception accepts only an exact `operation` and optional object `input`.
Extra fields, batches, and unknown operations keep the gate. Blocked tools,
required environment checks and destructive hints still apply. Older clients
ignore the exception and keep the gate. Only use this with a trusted dispatcher
whose input cannot override the operation.

Some dispatchers, such as Executor's, list their operations when called with
`{}`. `ungated_listing = ["mail"]` lets that exactly empty call skip the gate
for the named tools, so an agent can discover operations without a card. Leave
a tool out if `{}` could run a default operation.

`ungated_limits` caps those exempt calls per tool over a rolling minute and
day. Past a cap, a call through `latch mcp` waits at the gate again until the
window frees up. A program's own call is refused, as it can't wait for an
approval. Counts are kept in memory: everything that goes through one daemon
shares them, and a restart resets them. A `latch run` that uses a proxy of its
own counts for itself, and so does a Hub.

To limit what an argument may be, add a rule to the route:

```toml
[[routes.example.argument_rules]]
name = "deploy-env"
tool = "deploy"
argument = "env"             # nested: ["input", "env"]
allow = ["test", "staging"]  # or match = ["feature/*"]
```

A call that breaks the rule is refused with the rule's name, before any
approval. So is a call that leaves the argument out, unless the rule has
`optional = true`. A list, a repeated name or a name in another case never
passes. Patterns work as in [HUB.md](HUB.md#argument-rules).

Without `tool`, a rule covers a query parameter of requests sent through
`latch run`, optionally only for a `path` and `methods`. Each run uses the rules
in place when it starts. Routes on a Hub use the Hub's own rules. An older latch
ignores rules with at most a warning; set `min_version` if you rely on one.

Every rule on a tool holds however it is called: through `latch mcp`, or by a
program that sends its own `tools/call` through `latch run` or a Hub. But only
`latch mcp` asks for approvals. A program's own call to a tool that needs one is
refused: a person would have to approve a whole HTTP request, which could change
before it is sent. Such a program must send each call alone, as plain UTF-8 JSON
with no key twice. On a route with tool rules, or to an MCP server, latch
refuses any body it can't read that way. A call is also refused if latch can't
list the server's tools, as with servers that only speak the older SSE
transport, or whose requests are signed for AWS: call those through `latch mcp`.

`mcp = true` on a route says that it is an MCP server. Without it, latch goes by
the route's URL: one with the word `mcp` in its host or path, or that ends in
`/sse`. `latch login` and `latch import mcporter` set it where the URL does not
show it, and leave a value that is there. If the URL is wrong about a plain API,
set `mcp = false`; rules on tools still hold. On a route that is
neither, latch checks a body only if all of it is a JSON-RPC `tools/call` that
names a tool, or a batch with one. One without `jsonrpc` is held only to
`require_env` and to `--block`. Latch does not look into compressed bodies, or
several messages in a row. So if such a route does lead to an MCP server, set
`mcp = true`.

### Expose only the tools a job needs

A profile can list only read-only tools, and add virtual tools: another tool
under a new name, with some of its arguments fixed.

```toml
[profiles.cve-patching]
routes = ["github"]
read_only_tools = true       # tools the server marks read-only

[[profiles.cve-patching.virtual_tools]]
name = "open_pr"
route = "github"
tool = "create_pull_request"
description = "Open a draft pull request with the patch."
fixed = { owner = "acme", repo = "app", draft = true }
```

`latch mcp serve --profile cve-patching` then offers the read-only tools and
`open_pr`. The agent does not see the fixed arguments, and a call that supplies
one is refused. `create_pull_request` cannot be called under its own name. Its
gates, blocks and argument rules still apply, an approval card shows the real
tool with every argument, and `latch log` shows both names.

- A virtual tool that no longer fits its server's tool is hidden, and
  `mcp serve` says why on stderr.
- Such a session has no `eval`. `latch run` refuses the profile, because it
  passes HTTP on and cannot tell tools apart.
- A profile limits its own session only. An agent that can run commands can
  still use `latch mcp call`. To deny a tool to everyone, put it in the route's
  `blocked_tools`.
- Changes to a profile apply to new sessions.

### Pair with a Remote Hub (multi-machine, CI, or teams)

Ask the user for their 6-digit pairing code and Hub host, then run:

```sh
latch up <code>@<hub-host>:8443 --alias team
latch run --hub team --route openai --budget 1.00 -- pnpm dev
```

### Review pending gates

```sh
latch gate
```

Requests from a trusted Browser Relay host wait in the same list; answering one needs the running daemon. A step only you can do, such as signing in, can only be dismissed (`--deny`): do it in the browser.

An MCP client speaking protocol 2026-07-28 that declares the Tasks extension gets a task for a gated call instead of a held request, while the daemon is running. The task waits for your decision and survives a daemon restart. Answers the client sends in `tasks/update` never decide a gate.
