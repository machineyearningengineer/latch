# Command Reference

Run `latch --help` for concise usage from the terminal.

| Command | What it does |
|---|---|
| `latch --version [--json]` | Print the installed version. JSON includes the SQLite schema and IPC generation. |
| `latch up [--install-agent \| --restart \| --reload \| --stop]` | Manage the local daemon (`LaunchAgent` on macOS, `systemd --user` on Linux). `--reload` applies an edited `config.toml` to the running daemon; in-flight calls finish, and a config that fails to load leaves the old one in force. |
| `latch up --setup [--inbox-url <https address>]` | [Set a machine up](INSTALL.md#set-up-a-machine): the service, one MCP server for each coding agent, the approval inbox on your tailnet and a code that pairs a phone. Running it again changes nothing. It names what is missing and then exits with 1. |
| `latch inbox <pair [--label <name>] \| devices \| unpair <ID> \| recovery \| off>` | Pair phones with this machine's approval inbox, remove them, replace the recovery code, or close the inbox. A Hub has the same commands as `latch hub inbox`. |
| `latch up <code>@<host>` / `--oidc --hub <url>` / `--grant-stdin \| --grant-file <path>` | Pair with a remote Hub via 6-digit code, CI OIDC, or an offline portable grant (`stdin` / `0600` file). |
| `latch add [routes...] --web [--hub <alias>] \| <name> [--hub <alias>] [--api-key-stdin] \| [name] --from-env <.env> [--env-var <VAR>] [--shred]` | Seal one or many API keys locally or directly into a Hub (`--hub`, zero local copy) via private `127.0.0.1` browser card, hidden TTY prompt, stdin, or `.env`. |
| `latch run [--hub <alias>] [--grant-file <path>] [--profile <name>] [--budget <amount>] [--route <r>] -- <cmd>` | Run a command with zero raw secrets in `env` and an exact spend cap (stateless with `--grant-file` inside ephemeral VMs). |
| `latch gate [id] [--deny] [--yes] [--remember] [-v]` | Review, approve, or deny pending human-approval gates, browser requests included. `--remember` also lets the agent repeat that browser action there for 30 days, when the request allows it. |
| `latch mcp <list \| call \| serve>` | Inspect tools, call tools headlessly, or serve filtered stdio MCP (`--servers`, `--profile`, `--compact`). A host can set `ACP_SESSION_TAG` or pass `params._meta["org.job-harness/acp-session"]` on an MCP tool call. The optional UUID appears on local approval cards as a client-supplied hint. It grants no access and stays out of tool arguments. The environment takes precedence. |
| `latch mcp nanocode --servers <a,b> [--profile <name>]` | Print a scoped stdio entry for [Nanocode](NANOCODE.md). |
| `latch mcp list <server> --refresh` | Invalidate the route's tool listing and fetch it again. |
| `latch [hub] spend [--by agent] [--tree] [--json]` | Show direct and subtree spend and outstanding holds per lease. Add `--state-dir <dir>` for a custom Hub directory. |
| `latch [hub] spend --pending [--json]` | List active and unresolved operations. |
| `latch [hub] spend --settle <operation-id> <amount>` | [Reconcile a verified charge](HUB.md#spend-and-recovery) on the credential host. |
| `latch grant --hub <alias> [--route <r>] [--budget <amount>] [--read-only] [--holder-pk <pk> \| --save-as <alias>]` | Mint a portable offline child lease (zero private key in transit with `--holder-pk`, or saved under a local alias). |
| `latch pull <alias>` / `latch push <alias> [routes...] [--dry-run] [--keep-oauth]` | Pull non-secret Hub metadata/presets, or promote local routes & credentials up to a Hub (owner-only; hands off OAuth2 custody by default). A request that needs a new token while its route moves waits up to 30 s. A login moves only to a Hub that runs this version or later. |
| `latch backup <file> [--move-oauth]` / `latch restore <file> [--replace]` | Create or restore a passphrase-encrypted local vault snapshot (re-seals into target's Keychain; skips OAuth tokens unless `--move-oauth`). Restore a `--move-oauth` archive on one machine only, then delete it: two machines that restore it both refresh the same token, and the provider may then end the login on both. |
| `latch send [--move-oauth]` / `latch receive <code>@<host:port> [--replace]` | Ephemeral one-shot SPAKE2+ laptop-to-laptop transfer over LAN/Tailscale (zero cloud relay). With `--move-oauth`, logins move too, and both laptops need this version or later. |
| `latch custody [take-back <route> [--yes]]` | List logins held here because a move was not confirmed, each with the command that settles it. A held login can't be used until then. If the other machine is gone for good, log in again; `take-back` uses the held login here instead, and may end it on both machines if the other one has it. |
| `latch revoke <route \| lease-id>` | Drop active streams in `<100 ms` and revoke sessions or leases. |
| `latch oidc <init \| publish \| rotate \| status> [--hub]` | Set up this machine's (or a Hub's) OIDC issuer, write its discovery and JWKS files for a public host, and rotate its key. No command prints a token. Routes use it through `[oidc_exchange.<route>]`; see [OIDC.md](OIDC.md). |
| `latch oidc trust aws --role <arn> --grant <name>` | Print the IAM trust policy for one grant (`iss`, `aud` and `sub` pinned). Changes no IAM. |
| `latch oidc retire-grant --grant <name>` | Stop signing for a grant; its name stays reserved for good. A grant name is tied to its first role. Credentials latch already exchanged for the grant stop at their next use; the cloud session itself expires on its own (15 minutes on AWS, up to an hour on Google Cloud), and only latch held it. |
| `latch oidc revoke-role-sessions --role <arn>` | Emergency: print the policy that ends every older session of the role, latch's or not. Asks first; changes no IAM. |
| `latch hub <init \| serve \| pair \| pull \| push \| gate \| spend \| status \| reload \| revoke \| sync-vault \| backup \| restore \| install-service \| stop>` | Run and administer a remote Hub (`1Password`, `Bitwarden`, `SOPS`, encrypted backups). |
| `latch import mcporter [path]` | Import existing MCP servers from `mcporter.json` into `~/.latch/config.toml`. |
| `latch login <server> [--hub <alias>] [--url <url>]` | Run interactive OAuth sign-in locally or hand the resulting token straight to a Hub (`--hub`, zero local token kept). A Hub that has `latch custody` takes no login from an older laptop, so update this one first. |
| `latch trust [--revoke] [path]` | Interactively pin or revoke a repository's optional `.config/latch.toml` (or `latch.toml`). |
| `latch doctor [--hubs] [--tools]` | Print local daemon, version skew, custody backend, route and Hub lease diagnostics (never prints secrets). Shows a login held after a move that was not confirmed, and the command that settles it. Flags an expired Hub lease, and notes one that runs over a week or reaches every route with no budget. `--hubs` probes each Hub live; `--tools` lists each route's upstream tools and flags names in `gate_tools`, `ungated_operations`, `ungated_listing`, `ungated_limits`, `argument_rules` or `[actions]` that are missing. |
| `latch log <route> [--limit N] [--stderr]` | View recent audit events and stdio stderr logs for a route. An MCP call shows its tool, and the [virtual tool](AGENT-SETUP.md#expose-only-the-tools-a-job-needs) it was called as. |
| `latch top [--json]` | View live leases, spend counters, and pending gates. |
