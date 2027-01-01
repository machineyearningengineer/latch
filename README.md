<div align="center">
  <img src="./assets/logo.svg" width="72" height="72" alt="latch" />
  <h1>latch</h1>
  <p>Latch gives agents permission to act and spend, without giving them your credentials.</p>
</div>

<p align="center">
  <img src="./assets/hero.svg" alt="latch: Use credentials. Never hold them." width="100%" />
</p>

## How it works

1. **Seal.** Store API keys, OAuth tokens, and MCP configs once in your OS Keychain or an encrypted store.
2. **Scope.** Run any agent, IDE, worktree, or dev server under `latch run` with allowed routes and a decimal spend cap.
3. **Gate.** Every request and MCP tool resolves to `allow`, `gate`, `deny`, or `hide`; sensitive writes pause for `latch gate`. [Require Touch ID or a Hub passkey](docs/HUB.md#operator-approvals) for approvals.
4. **Cut.** Run `latch revoke` to drop active streams in under 100 ms without rotating upstream keys.

<p align="center">
  <img src="./assets/demo.gif" alt="Animated terminal demo of latch run, latch gate, and latch revoke" width="100%" />
</p>

Try the [policy playground](https://machineyearningengineer.github.io/latch/) or the [Wasm SDK](./npm/kernel/README.md) to preview tool permissions and estimated costs locally. Only the host can authorize a call and reserve funds.

## Get started

Paste this into any coding agent (Claude Code, Codex, Cursor, Gemini, or OpenCode):

```text
Read https://raw.githubusercontent.com/machineyearningengineer/latch/main/docs/AGENT-SETUP.md and set up latch for me.
```

Or install on macOS or Linux ([Cargo, npx, Docker & more](./docs/INSTALL.md)):

```sh
brew install machineyearningengineer/tap/latch
# or: curl -fsSL https://raw.githubusercontent.com/machineyearningengineer/latch/main/scripts/install.sh | sh
latch up --setup   # the service, your agents and phone approvals
```

### Local: zero `.env` secrets and one shared MCP daemon

```sh
latch add exa                                # a listed MCP server, with its sign-in
latch add openai --from-env .env --shred
latch run --budget 2.50 --route openai -- pnpm dev
latch mcp serve --servers github,linear --compact
```

For [MCP Skills](https://skills.extensions.modelcontextprotocol.io/), put a standalone
`SKILL.md` in `~/.latch/skills/<name>/`. This publishes it to **all local stdio clients**.
Only single-file directories with matching names are supported. Keep private files
outside this directory. For route-specific instructions use a TOML skill with
`required_routes` and `required_tools`. Its ID is the skill name. Visibility is
checked on each list, lookup and read. Loading instructions grants no tool access.

For [Nanocode](./docs/NANOCODE.md), run `latch mcp nanocode --servers github,linear` to generate a compact MCP entry. Use `latch spend --tree` locally or `latch hub spend --tree` on the Hub to inspect [agent budgets and outstanding charges](./docs/HUB.md#spend-and-recovery).

Scope repos and worktrees with zero committed files using `[scopes]` or `--profile` in `~/.latch/config.toml` (no `latch trust` required):

```toml
[scopes."~/dev/work/**"]
routes = ["openai", "github"]
budget = "2.50"
blocked_tools = ["github__delete_repository"]
```

Repo manifests are optional: when sharing team policy in git, commit `.config/latch.toml` to keep the repo root clean (root `latch.toml` also works; pin with `latch trust`).

### Remote Hub: multi-machine, CI, and teams

<p align="center">
  <img src="./assets/flow.svg" alt="Local daemon and Remote Hub flow" width="100%" />
</p>

Run one `latch hub` server for your other machines, CI runners, or your whole team (6-digit laptop pairing, CI OIDC, org caps, and instant offboarding):

```sh
latch hub init --owner alice --public-url https://hub.example.com:8443
# First add Bob to hub.toml: a [[members]] entry with their routes
latch hub pair --subject bob
latch up 849-201@hub.example.com:8443 --alias team
latch up --oidc --hub https://hub.example.com:8443 --jwt-env LATCH_OIDC_TOKEN
```

## How it compares

<p align="center">
  <img src="./assets/before-after.svg" alt="Without latch vs With latch" width="100%" />
</p>

| | latch | `.env` / secret managers (`1Password`, `Doppler`) | AI gateways (`LiteLLM`, `Portkey`) | MCP wrappers (`mcporter`) | Cloudflare `federated_credentials` |
|---|---|---|---|---|---|
| Works with | Any agent or tool: Claude Code, Codex, Cursor, Gemini, OpenCode, scripts, CI | Env-var processes only | LLM HTTP APIs only | MCP clients only | Code running in Cloudflare Workers, calling AWS, Google Cloud, Anthropic, or OpenAI |
| Secret exposure | Never enters child `env` or agent context | Injected as plaintext into child `env` | Held on a separate gateway server | Often stored in plaintext config files | No static key; the Workers runtime exchanges an OIDC token and signs requests outside your code |
| Shared MCP & OAuth | One local daemon or team Hub shared by every agent | Not covered | Not covered | Local config per machine | Not covered |
| Spend caps | Decimal caps enforced locally or on Hub, on estimates at admission and settled on actual cost | Not covered | Server-side LLM billing only | Not covered | Not covered |
| Human approval gates | Plain-English `latch gate` bound to exact payload | Not covered | Not covered | Not covered | Not covered |
| Kill switch & offboarding | `<100 ms` active stream cut per route, lease, or user | Rotate upstream keys manually | Rotate virtual keys | Kill processes manually | Edit the provider's trust policy or remove the binding and redeploy |

Running inside Cloudflare Workers? Use Cloudflare's [`federated_credentials` binding](https://blog.cloudflare.com/oidc-workers-bindings/): it removes static keys for AWS, Google Cloud, Anthropic, and OpenAI. latch covers the agents, laptops, CI runners, and VMs outside Workers, and adds what a binding leaves to the provider's IAM: per-route policy, spend caps, approval gates, and instant cut. latch does the same exchange itself for AWS and Google Cloud, with no cloud key stored: see [cloud credentials without stored keys](./docs/OIDC.md).

## Learn more

[Agent setup](./docs/AGENT-SETUP.md) / [Install](./docs/INSTALL.md) / [Remote Hub](./docs/HUB.md) / [One home for your machines](./docs/HOME.md) / [Cloud OIDC](./docs/OIDC.md) / [Commands](./docs/COMMANDS.md) / [Architecture](./ARCHITECTURE.md) /
[Design](./DESIGN.md) / [Benchmarks](./bench/_pin_/v0.md) / [Security](./SECURITY.md) / [Contributing](./CONTRIBUTING.md) / [Changelog](./CHANGELOG.md)

`crates/latch-kernel` is licensed under **Apache-2.0** ([LICENSE-APACHE](./LICENSE-APACHE)). `crates/latch` (`latch-cli` and `latch hub`) is licensed under **AGPL-3.0-only** ([LICENSE-AGPL-3.0](./LICENSE-AGPL-3.0)); programs and agents run through `latch` are not affected. See [TRADEMARKS.md](./TRADEMARKS.md) for brand usage.
