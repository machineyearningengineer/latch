# Command Reference

Run `latch --help` for concise usage from the terminal.

| Command | What it does |
|---|---|
| `latch up [--install-agent \| --restart \| --stop]` | Manage the local daemon (`LaunchAgent` on macOS, `systemd --user` on Linux). |
| `latch up <code>@<host>` / `--oidc [--alias <name>]` | Pair with a remote Hub via 6-digit code, or authenticate from CI via OIDC and persist the session. |
| `latch add [routes...] --web \| <name> [--api-key-stdin] \| [name] --from-env <.env> [--env-var <VAR>] [--shred]` | Seal one or many API keys via private `127.0.0.1` browser card (`Keys` + `Paste .env`), hidden TTY prompt, stdin, or `.env`. |
| `latch run [--hub <alias>] [--profile <name>] [--budget <amount>] [--route <r>] -- <cmd>` | Run a command with zero raw secrets in `env` and an exact spend cap. |
| `latch gate [id] [--deny] [--yes] [-v]` | Review, approve, or deny pending human-approval gates. |
| `latch mcp <list \| call \| serve>` | Inspect tools, call tools headlessly, or serve filtered stdio MCP (`--servers`, `--profile`, `--compact`). |
| `latch grant --hub <alias> [--route <r>] [--budget <amount>] [--read-only] [--save-as <alias>]` | Mint a narrower child lease offline (optionally saving it under a local Hub alias). |
| `latch revoke <route \| lease-id>` | Drop active streams in `<100 ms` and revoke sessions or leases. |
| `latch hub <init \| serve \| pair \| gate \| reload \| revoke \| sync-vault \| backup \| restore \| install-service \| stop>` | Run and administer a remote Hub (`1Password`, `Bitwarden`, `SOPS`, encrypted backups). |
| `latch login <server>` | Run interactive OAuth sign-in for an upstream MCP or HTTP route. |
| `latch trust [--revoke] [path]` | Interactively pin or revoke a repository's optional `.config/latch.toml` (or `latch.toml`). |
| `latch doctor [--hubs]` | Print local daemon, version skew, custody backend, route, and optional live Hub diagnostics (never prints secrets). |
| `latch log <route> [--limit N] [--stderr]` | View recent audit events and stdio stderr logs for a route. |
| `latch top [--json]` | View live leases, spend counters, and pending gates. |
