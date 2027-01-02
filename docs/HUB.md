# Remote Hub (`latch hub`)

Run one single-binary `latch hub` server for your other machines, CI runners, or your team. It stores encrypted routes in SQLite, serves PQC TLS 1.3 (`X25519MLKEM768`) over HTTP/2, hot-reloads `hub.toml`, and supports 6-digit SPAKE2+ laptop pairing, CI OIDC, org spend caps, human approval gates, and `<100 ms` revocation.

## 1. Create `hub.toml`

Generate a starter config on the host (or commit a sanitized `hub.toml` to a private GitOps repo):

```sh
latch hub init --state-dir /var/lib/latch --owner alice --public-url https://hub.example.com:8443
```

Minimal example:

```toml
[hub]
bind = "0.0.0.0:8443"
public_url = "https://hub.example.com:8443"
hot_reload_ms = 1000
global_budget_micros = 25_000_000 # $25.00 org cap
# Optional: supply your own ACME/CA cert; omit to auto-generate a self-signed cert in state-dir.
# tls_cert = "/var/lib/latch/fullchain.pem"
# tls_key  = "/var/lib/latch/privkey.pem"

[[members]]
subject = "alice"
role = "owner"
routes = ["*"]

[[routes]]
key = "openai"
kind = "http"
url = "https://api.openai.com"
secret_env = "OPENAI_API_KEY"
budget_micros = 5_000_000 # $5.00 route cap
```

### Argument rules

A rule limits what one query parameter of a route may be:

```toml
[[routes]]
key = "ci"
kind = "http"
url = "https://ci.example.com"

[[routes.argument_rules]]
name = "deploy-env"
path = "/deploy"             # and everything below it; default: every path
methods = ["POST"]           # default: every method
argument = "env"
allow = ["test", "staging"]  # or match = ["feature/*"]
```

A request that breaks a rule gets a 403 naming the rule. It is refused before any approval, so nobody can approve it. A request the rule covers must send the parameter exactly once, unless the rule has `optional = true`.

A route's URL can have a query of its own. The Hub refuses a request that sets one of those parameters again. Only the Hub knows the URL, so a laptop whose own settings need an approval may ask for it first, and the Hub then still refuses.

In `match`, `**` stands for any text, and `*` for any text without spaces or `/ \ ? # @ : %`. A value with a `..` path segment never matches.

With `tool` in place of `path` and `methods`, a rule covers an argument of that MCP tool, as on a laptop. Apart from that, rules read the query only, not request bodies. A Hub older than this feature ignores them with at most a warning: set `min_version` if you rely on one.

### Tool rules

A route to an MCP server takes the same rules on its tools as a laptop's route does (see [AGENT-SETUP.md](AGENT-SETUP.md#connect-mcp-servers)), and `latch push` carries them:

```toml
[[routes]]
key = "linear"
url = "https://mcp.linear.app/mcp"
blocked_tools = ["delete_issue"]
gate_tools = ["create_comment"]  # refused here, as it needs an approval
tool_rules_complete = true       # these are all the rules there are
```

The others are `ungated_operations`, `ungated_listing`, `ungated_limits`, `allow_destructive` and `require_env`, which is checked on the Hub. A tool the server marks destructive needs an approval unless the route has `allow_destructive = true`.

A Hub does not ask for the approval of a tool call. It refuses a call that needs one, and the answer names the setting that would allow it. So does `gate_methods` with `POST` on such a route.

Up to version 0.4.0 a push carried `blocked_tools` only and dropped the other rules without a word. So the Hub sends no tool calls to a route until it knows that it has every rule. Everything else on the route works as before, and a plain API needs nothing more. This covers each route that was on the Hub before its update, and each one that an older laptop pushes. `latch hub status` lists them under `tool_calls_refused`. To fix one that is an MCP server, do either:

- Push it again from a laptop with a version after 0.4.0: `latch push team linear`.
- Check its rules in `hub.toml` and add the line `tool_rules_complete = true` directly below its `key = ...` line. Do this if no laptop has the route, as after `latch add --hub`.

Do it soon if the route has neither `mcp` in its URL nor a tool rule on the Hub. The Hub takes it for a plain API, so it does not see a tool call in a compressed body, or one without `jsonrpc`, even to a tool whose rule was dropped. `mcp = true` on the route stops that at once.

A push adds rules and never takes away one that holds calls back, as you may have added it on the Hub. To loosen those, edit `hub.toml`. If it has an argument rule that differs from the Hub's rule of the same name, the Hub refuses the whole push and names the rule: rename one, or make them the same. What lets calls through (`allow_destructive` and the `ungated_` settings) becomes what the pushing laptop has. A laptop does not push a route with rules to a Hub that is too old to keep them: it asks first, and stops before it holds a login for the move. It also asks whether a rule differs, but the Hub answers by the `hub.toml` it has loaded. If it refuses only later, the laptop gets the login back. So update the Hub first.

`mcp = true` says that a route is an MCP server, and a push carries it. Without it, the Hub goes by the route's URL, as a laptop [does](AGENT-SETUP.md#connect-mcp-servers). On a route that is not one and has no rules on tools, only a plain JSON-RPC `tools/call` that names a tool is held to the rules. One without `jsonrpc` is held only to `require_env` and to what the program itself may not call. Everything else passes as it came.

A Hub with version 0.4.0 or older does not hold the raw `tools/call` of a program to any rule on tools, its own `blocked_tools` included. A newer laptop first sends each request that may be a tool call to a path such a Hub does not know. So such a Hub gets no plain JSON-RPC `tools/call`. Where the Hub says that the route blocks tools, or the route's URL names an MCP server, the laptop also sends nothing that could hide a call. An MCP server with neither gets those requests, even with `mcp = true` on the laptop, as such a Hub does not keep that setting. An older laptop checks nothing. So update the Hub first, then push its routes again.

To go back to version 0.4.0, stop the Hub and delete from `hub.toml` every `tool_rules_complete` line and every argument rule with a `tool`. Then start the older version. It does not start with such a rule. It would leave the line in place while its pushes drop rules, and after the next update the Hub would trust a route that lacks some. Once you have updated again, push the routes again.

## 2. Deploy the Hub

Pick whichever fits your host: all three run the exact same binary and persist state in `/var/lib/latch`.

### Option A: Docker Compose (VPS, Coolify, Dokploy, or any Docker host)

Put your `hub.toml` in a folder named `config`, copy [docker-compose.yml](./hub/docker-compose.yml) next to that folder, and create `.env.hub`, which holds the master key. For a Hub you already run, follow [these steps](#already-running-a-hub-in-a-container) instead: these are for a new Hub only. The first command fails if `.env.hub` already exists, so it never replaces a key.

```sh
(umask 077; set -C; printf 'LATCH_MASTER_KEY=%s\nOPENAI_API_KEY=%s\n' "$(openssl rand -hex 32)" "sk-..." > .env.hub)
docker compose up -d
```

Check health and run operator commands inside the container:

```sh
docker exec latch-hub /latch hub status --state-dir /var/lib/latch
```

### Already running a Hub in a container

Older versions of these docs mounted `hub.toml` as a single file. To mount its folder instead, keep your master key and your data volume: **a new key cannot open the old data.** Work in the folder that holds `hub.toml`.

With Compose, first run `mkdir -p config && { [ -e config/hub.toml ] || cp hub.toml config/; }`, which never replaces a `config/hub.toml` the Hub has saved to. Then edit your own Compose file, leaving `env_file` and the `latch-state` volume as they are:

1. Add `command: ["--config", "/etc/latch/hub.toml"]` and `stop_grace_period: 60s`.
2. Replace the `./hub.toml:/var/lib/latch/hub.toml:ro` volume with `./config:/etc/latch`.
3. Run `docker compose pull && docker compose up -d`. Older images ignore the stop signal. If you pin a version, first change it to one newer than 0.2.1.

With `docker run`, the key may exist only in the old container's settings. This gets the new image, saves those settings to `.env.hub`, stops at the first step that fails, and keeps the old container as `latch-hub-old`. If you already start it with `--env-file .env.hub`, leave out the `umask` line. Add any other options you started it with:

```sh
docker pull ghcr.io/machineyearningengineer/latch:latest &&
mkdir -p config && { [ -e config/hub.toml ] || cp hub.toml config/; } &&
(umask 077; set -C; docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' latch-hub | grep -v -e '^PATH=' -e '^$' > .env.hub) &&
grep -q '^LATCH_MASTER_KEY=.' .env.hub &&
docker rename latch-hub latch-hub-old && docker stop latch-hub-old &&
docker run -d --name latch-hub -p 8443:8443 --stop-timeout 60 \
  --env-file .env.hub \
  -v ./config:/etc/latch \
  -v latch-state:/var/lib/latch \
  ghcr.io/machineyearningengineer/latch:latest --config /etc/latch/hub.toml
```

`docker exec latch-hub /latch hub status --state-dir /var/lib/latch` must show the same `hub_pk` as before. The Hub now reads `config/hub.toml`, so you can delete the old `hub.toml`, and `latch-hub-old` with `docker rm latch-hub-old`. Keep `.env.hub`.

### Option B: Any container cloud (Railway, Fly.io, DigitalOcean, Kubernetes, etc.)

`latch hub` ships as a minimal Alpine image (~15-30 MB RAM at idle) and runs on any container host that provides four primitives:

- **Image:** `ghcr.io/machineyearningengineer/latch:latest`
- **Persistent volume:** mounted at `/var/lib/latch` (holds SQLite state + `hub.toml`)
- **Raw TCP port `8443`:** expose TCP passthrough with no edge TLS termination (e.g. Railway TCP Proxy or Fly `handlers = []`) so end-to-end PQC TLS 1.3 (`X25519MLKEM768`) reaches `latch hub serve` directly
- **Environment:** `LATCH_MASTER_KEY` (64-char hex) plus any route `secret_env` vars

Give it at least 60 seconds to stop. On SIGTERM the Hub finishes and stores a login refresh that is under way, which can take 45 seconds. A second SIGTERM stops it at once.

### Option C: Bare-metal Linux (`systemd`)

Install `latch` via [INSTALL.md](./INSTALL.md), initialize `/var/lib/latch/hub.toml`, and write a hardened unit file:

```sh
sudo latch hub install-service \
  --state-dir /var/lib/latch \
  --config /var/lib/latch/hub.toml \
  --out /etc/systemd/system/latch-hub.service
sudo systemctl daemon-reload && sudo systemctl enable --now latch-hub
```

Master-key custody on a headless Linux Hub resolves in order: `--master-key-file` / `LATCH_MASTER_KEY_FILE`, `LATCH_MASTER_KEY` (hex env var, zeroized on read), `systemd-creds` (`$CREDENTIALS_DIRECTORY/latch-master-key`), or `age`-encrypted key (`LATCH_MASTER_KEY_AGE_FILE` + `LATCH_AGE_IDENTITY`).

## 3. Pair laptops, CI, and scoped sub-leases

**Pair a developer laptop (6-digit SPAKE2+, 300 s TTL):**

First add the person to `hub.toml`. The Hub refuses to pair anyone who is not in it, unless it lists no members at all:

```toml
[[members]]
subject = "bob"
role = "member"              # or "admin" or "owner"; default: member
routes = ["openai"]          # or ["*"] for every route
```

```sh
# On the Hub (or via docker exec latch-hub /latch ...). The role comes from hub.toml:
latch hub pair --subject bob --state-dir /var/lib/latch
# -> code=849-201  ttl=300s

# On Bob's laptop (pass --ca-cert hub-tls.crt if using the Hub's self-signed cert):
latch up 849-201@hub.example.com:8443 --alias team
latch doctor --hubs
```

After 1,000 wrong codes the Hub closes every open one. `latch hub status` then prints `pairing=stopped`. Run `latch hub pair` again for a new code.

**Run an agent or script against the Hub with a narrower child budget:**

```sh
latch run --hub team --route openai --budget 1.50 -- claude
```

**Offline delegated sub-lease (zero Hub round-trip):**

```sh
latch grant --hub team --route openai --budget 0.50 --read-only --ttl 3600 --save-as review-bot
```

**Cloud routes with no stored key (AWS, Google Cloud):** give a route an `[routes.oidc_exchange]` table and the Hub exchanges its own signed token for short-lived credentials per lease. See [OIDC.md](OIDC.md).

**Zero-secret CI (GitHub Actions / OIDC):**

```sh
latch up --oidc --hub https://hub.example.com:8443 --jwt-env LATCH_OIDC_TOKEN --alias ci
latch run --hub ci --route openai --budget 0.50 -- ./scripts/ci-check.sh
```

### Ephemeral VMs

Every machine (laptop, long-lived VPS, CI runner, or 5-minute cloned VM) uses the exact same primitive: an Ed25519 keypair + signed attenuated `LeaseChain` + RFC 9449 DPoP against `latch hub`. Only TTL/budget and issuance differ.

Keep base VM snapshots 100% secret-free, then inject a scoped offline grant over `stdin` or a `0600` tmpfs file (never via env vars or argv):

```sh
# 1. Zero-private-key-in-transit: bind to an Ed25519 pubkey generated inside the VM
grant_dir=$(mktemp -d)
(umask 077 && latch grant --hub team --route openai --budget 0.50 --ttl 1800 --holder-pk "$VM_ED25519_PUB_B64" > "$grant_dir/grant.json")

# 2. Stateless inside the VM (enforces 0600, shreds file on read, zero disk vault):
latch run --grant-file /run/secrets/grant.json --holder-key-file /run/secrets/vm.key --shred-grant -- claude

# Or 1-pipe SSH bootstrap (mints an ephemeral holder key and seals into the VM's local store):
latch grant --hub team --route openai --budget 0.50 --ttl 1800 | ssh vm 'latch up --grant-stdin --alias team'
```

Revocation works at three granularities (`latch hub revoke <target>`): a single VM's `<child-jti>` (durable across Hub restarts; leaves parent & sibling VMs running), a `<root-lease-id>`, or a `<subject>`. Honest threat boundary: running `latch run` inside a guest VM bounds even guest `root` to that single child lease's budget/TTL (never upstream keys, OAuth tokens, or other VMs); running `latch` on the host/broker sidecar isolates even that child lease from guest `root`.

### Spend and recovery

On the machine holding the credentials, run the following commands as the operator. Omit `hub` for local leases. For a custom Hub directory, append `--state-dir <dir>`.

```sh
latch hub spend --by agent --tree
latch hub spend --tree --json
latch hub spend --pending
```

An agent ID is a signed lease ID. The Hub records offline grants on first use and assigns each remote run a stable child identity. Revoking a child also stops its descendants. Siblings remain valid. A root can register up to 4,096 unrevoked child IDs, including expired children and nested grants. At that limit, new IDs receive HTTP 429. Existing grants still work until they expire. A response still streaming when its grant expires is ended then. Issue a new root for further delegation. A root and its children can have 256 requests and 32 event or revocation streams open at a time. The next one receives HTTP 429 until another ends. For example, two children with $0.75 caps share a parent with $1 left. If the first spends $0.60, the second can reserve at most $0.40. Other limits can reduce that amount further.

The Hub pools each principal's policy cap across that principal's leases. For requests on behalf of another user, both principals' limits apply. The signed lease and every ancestor limit also apply. Clients before v0.2 create a fresh ID per narrowed request. When the signed DPoP proof lacks the optional `latch_stable_lease` claim, the Hub also applies the narrowed cap to the root total and attributes one-off calls to the nearest registered parent. An HTTP version header cannot change this behavior.

The report covers budgeted requests in the current UTC hour and the previous 23 hourly buckets, plus outstanding holds of any age. `direct` is settled spend by that exact agent. `subtree` includes descendants. Avoid summing parent and child rows. `held` is pending across the subtree. `lease_cap` shows the signed limit. JSON amounts are USD micro-units. Unpriced traffic allowed by policy can show zero cost.

Latch reserves an estimate before dispatch and books reported usage at completion. Model lookups (`GET /models` and `GET /models/{id}`) and `POST /messages/count_tokens` reserve zero, including the `/v1` forms. An unsuccessful connection or request build releases the estimate. A ledger failure returns HTTP 503. Exceeding a cap returns HTTP 402. Actual costs can exceed estimates. If a process dies, a stream breaks or a priced success lacks usage, the estimate stays reserved across restarts. Pending operations include live calls. Verify the final charge with the provider before settling. For example, if the confirmed charge is $0.012345, run

```sh
latch hub spend --settle <operation-id> 0.012345
```

Run settlement outside the agent's process tree. Use zero only for a confirmed unbilled operation. Settlement books the charge in the current hour across all affected scopes, and refuses duplicate or still-active operations. Other requests can continue during reconciliation. Latch never retries the original upstream action during reconciliation.

**Upgrade** Stop old daemons, Hub processes and local runs, then back up the state directory. Opening the database upgrades it to schema v3. The upgrade refuses to proceed if it detects a live daemon or Hub. Keep them stopped until migration finishes. Older binaries refuse that database. Existing root totals remain available. Historical counters lack the information to reconstruct direct spend by descendant.

## 4. Custody Promotion, Remote Intake & Local Cloning

Hub secrets are **write-only over the network**: no endpoint ever exports raw API keys or OAuth tokens out of a Hub (not even for owners). Three clean one-way flows cover every topology:

```sh
# 1. Push existing local routes & keys up to a Hub (owner-only, preview first with --dry-run)
latch push team --dry-run
latch push team                    # copies static API keys; hands off OAuth2 tokens (scrubbed locally)
latch push team linear --replace   # also replaces the login the Hub has for linear

# 2. Remote intake straight from your laptop's browser/CLI (zero local secret copy)
latch add openai stripe --web --hub team
latch login linear --hub team --url https://mcp.linear.app/mcp
#    (for an OAuth client with a secret: update the Hub first, and add --client-secret-stdin every time)

# 3. Pull non-secret metadata (updated routes + custom presets) onto any paired machine
latch pull team

# 4. Laptop-to-laptop cloning (no always-on Hub needed):
#    Static API keys + config + presets copy cleanly; OAuth logins stay per-machine; only send --move-oauth moves them
latch backup laptop.latch                               # encrypted 0600 archive
latch restore laptop.latch                              # re-seals under target's own Keychain

latch send [--move-oauth]                               # ephemeral 1-shot SPAKE2+ peer transfer
latch receive 482-910@192.168.1.5:54321                 # PAKE-authenticated AEAD, zero cloud relay
```

A push edits only its own routes in `hub.toml`. Your comments, and settings a push does not carry, stay as they are. A list that a push replaces, such as `blocked_tools`, loses the comments inside it. If `hub.toml` is a symlink, a push puts a plain file in its place. While `hub.toml` has a mistake in it, a push that adds or changes a route is refused; run `latch hub reload` on the Hub to see the mistake.

Only one machine may refresh an OAuth login, so a login that moves is held here first and deleted once the other machine confirms that it has it. If the connection breaks before that, `latch push` asks the Hub what became of the login and settles it. With no answer, or after `latch send`, the login stays held: requests that need it fail with the command to run, `latch doctor` and `latch custody` show it, and repeating the move settles it, whether or not the other machine had it. Nothing ends the hold by itself. If the other machine is gone for good, run `latch login <route>`.

A push never replaces a login that is already on the Hub, as that one may be newer, for example from another laptop. Nor does a login replace an API key there. The Hub keeps its own, the login on this laptop keeps working, and `latch push` says so and exits with code 1. This holds for `--keep-oauth` too, and for a login held since an earlier push. To replace what the Hub has, add `--replace`. You need it to renew a Hub's login by signing in here and pushing:

```sh
latch login linear && latch push team linear --replace   # or in one step: latch login linear --hub team
```

`--replace` applies to every route the push names, so name the route. An API key replaces a key on the Hub without the flag, as every push copies the keys again. A laptop with version 0.3.0 does not have this check: update every laptop that pushes logins.

A credential on the Hub never follows a URL that a push brings. If a route has a key or login on the Hub and the push has another URL for it without a new one, the Hub refuses the whole push, names the route and changes nothing. `--dry-run` says so too. If the new URL is right, push the route with its own key or login, for example with `latch add exa --hub team --url <url>`. A push can't replace what `hub.toml` names for the route (`secret_env`, `github_app`, `oidc_exchange` or a vault item) or a member's own key, so there change the URL in `hub.toml`. Such a credential also keeps its `auth_header` and `auth_prefix`. A new URL in `hub.toml` is the operator's choice: from the next reload, the route's credential goes there.

A Hub restored from a backup has forgotten the moves it confirmed since. Before you repeat an unconfirmed move to it, log in again instead.

## 5. Day-2 operations

Pass `--state-dir /var/lib/latch` (or export `LATCH_HUB_DIR=/var/lib/latch`) when administering a non-default Hub directory:

| Task | Command |
|---|---|
| Approve or deny a Hub gate | `latch hub gate` / `latch hub gate <id>` / `latch hub gate <id> --deny` |
| Hot-reload `hub.toml` immediately | `latch hub reload` |
| Revoke a user or lease (`<100 ms` cut) | `latch hub revoke <subject-or-lease-id>` |
| Sync external custody (`sops`/`1password`/`bitwarden`) | `latch hub sync-vault` |
| Encrypted backup & restore | `latch hub backup --out hub.bak --passphrase-env BACKUP_PASS` / `latch hub restore --in hub.bak --state-dir /var/lib/latch --passphrase-env BACKUP_PASS`. The archive includes the OIDC issuer and its retired grant names as of the backup, so a restored Hub never signs for a name retired by then. Retire again every grant retired after the backup: the list of grants still signing that `hub restore` prints comes from the backup, so it cannot name them. A binary older than this release refuses an archive that carries an issuer rather than restoring it without one. On Linux, restore refuses a state directory whose `master.key.cred` holds another key, which the Hub would use instead. Restore refuses a state directory that already holds an issuer, unless it is the same one with the same keys, and a refused restore leaves the Hub's state as it was. A Secure Enclave issuer key signs only on the Mac that made it; elsewhere, rotate it as `hub restore` prints (`latch oidc rotate --prepare --hub`, with `--replace-next` when the pending key is the Enclave's). `hub backup` warns about an issuer key its master key cannot open. On a Mac, pass `--master-key-file <state-dir>/master.key` so the Hub uses the restored master key, not the Keychain's. The archive leaves some files out: see [What a backup leaves out](#what-a-backup-leaves-out). |

### What a backup leaves out

`latch hub backup` stores the state database with its sealed credentials, the master key, the Hub's identity, the operator enrollment and the OIDC issuer. It does not store the files below, and prints this list each time. Copy them yourself, and put them back before `latch hub serve`. Keep the copies private: `hub.toml` can hold a webhook secret, and `hub-tls.key` and `inbox-vapid.p8` are private keys.

| Not in the archive | Where it is | Without it |
|---|---|---|
| `hub.toml` | The state directory, or the path given to `--config` | The Hub does not start |
| Files and environment variables that `hub.toml` names, such as `secret_env`, `private_key_pem_file`, `tls_cert`, `tls_key` or a SOPS file | Where you put them | Without the TLS files the Hub does not start; otherwise, what uses them fails |
| The login for an external vault: `OP_SERVICE_ACCOUNT_TOKEN`, `BW_SESSION`, or what SOPS needs to decrypt | The Hub's environment | The vault does not sync |
| `hub-tls.crt` and `hub-tls.key`, if the Hub made its own | The state directory | The Hub makes new ones, and a laptop paired with `--ca-cert` refuses them until it pairs again |
| Custom presets | `presets/` in the state directory | Routes lose those presets |
| `inbox-vapid.p8` | The state directory | The Hub makes a new one, and each phone must turn notifications on again |

Roles follow strict non-cascading revocation for humans (`owner` / `admin` / `member`) and automatic cascade for owned bots: revoking a human cuts their leases and every `[[bots]]` principal with `owner = "<subject>"`, while leaving other team members they invited untouched. The last `owner` cannot be removed.

## Operator approvals

Enrollment is optional. Leave a headless host unenrolled to keep the existing approval flow. Denials never require a signature. Upgrade the CLI and restart the daemon, Hub and any older standalone runs before enrolling. An older process cannot enforce this check.

### On this Mac

Run `latch gate --enroll` once on a Mac with a Secure Enclave and the Xcode Command Line Tools. The CLI runs a bundled Swift program through the system Swift driver. macOS requests Touch ID or another system-approved user presence check. The signing key stays on that device.

Review a request with `latch gate <gate-id> -v`. Even `--yes` requires the system prompt. Use `latch gate --unenroll` to remove the key after confirming with macOS. Local backups do not transfer device enrollment. Enroll again on a replacement Mac.

### On a Hub

Set `hub.public_url` to the exact HTTPS origin, including a non-default port. Use a DNS name and a certificate trusted by your browser. Keep the Hub on a dedicated origin. Grant access to the operator socket only to trusted administrators.

1. On the Hub host, run `latch hub gate --enroll-passkey`. Open the private link on the device where you want to create a passkey. Anyone with this first link can enroll, so keep it out of logs and chats.
2. Run `latch hub gate` to list waiting requests. Run `latch hub gate <gate-id> --passkey` and open the new link on a device with access to the passkey.
3. Check the host, action, arguments and digest before tapping **Approve with passkey**. To decline, run `latch hub gate <gate-id> --deny` instead.

Links expire after three minutes or on Hub restart. A submitted assertion uses up the link even when rejected. Request a new link if needed. Each Hub supports one enrolled credential. Choose a synced passkey for use across devices. The Hub pins its origin and refuses a second enrollment. Encrypted Hub backups include the public credential. Restore to the same origin with a current Hub binary. Pending proofs are excluded, so retry interrupted requests.

[Desktop approval](approvals/after.png) and [phone layout](approvals/mobile.png)

### Approval inbox

A machine without a Hub has the same page for its own agents: see [Set up a machine](INSTALL.md#set-up-a-machine).

The inbox is one page on the Hub, `https://<hub>/v1/inbox/`, where a paired phone or laptop sees every waiting request and approves with the passkey in one tap. Nothing to install.

1. On the Hub host, run `latch hub inbox pair --label "Owen's iPhone"`. It prints the page address and a six-digit code, valid for ten minutes and one try. Running it again cancels the last code.
2. On an iPhone, open the address in Safari, add it to the Home Screen (Share, then Add to Home Screen), and open it from there; the Home Screen app keeps its own storage, so pair it there. Elsewhere, open the address in the browser.
3. Enter the code. The device and the Hub run SEAM's SPAKE2+ pairing ([seam/README.md](../seam/README.md#pairing)); a wrong code, or any other failure, uses it up. The device keeps a non-extractable Ed25519 key and the Hub pins it.
4. If the Hub has no passkey yet, tap **Create passkey** on the paired device. Otherwise approvals use the one already enrolled, so choose a synced passkey that reaches the phone.
5. Tap **Turn on** under **Turn on notifications**, and allow them. On an iPhone this works only from the Home Screen app (iOS 16.4 or later). If the browser's push service does not answer within 20 seconds, the page says so and you can try again; approving and denying work meanwhile.

Each request names its action, target and caller; **Details** shows the raw request and its digest. The white button, such as **Send** or **Allow**, runs one passkey ceremony whose challenge binds that gate, its request digest and expiry, the same proof as `latch hub gate --passkey`; the approval is used once. **Deny** needs no passkey.

Browser requests from Browser Relay wait in the same list. Each names the agent, Identity, site and action, and a payment's amount and payee. The passkey challenge binds the whole recorded request. When a request can leave a standing grant, **Allow this agent to do this here for 30 days** is ticked; untick it to allow the action once. **Devices and access** lists every live grant, and **Revoke** makes the agent ask again.

An agent that signs in with its own passkey asks here every time, whatever level or grant it has. The request names the agent, Identity, site and account. Allowing it lets the relay host sign that one sign-in, and it can't be remembered.

A step only you can do, such as signing in at the strict level or paying on a site without an adapter, shows no approve button. Set `hub.browser_viewer_url` to the relay viewer's `https` address and it gets an **Open the browser** link to that step; **Dismiss** clears it. Repeated requests for the same agent, Identity, site and action send one notification while the first still waits.

Every inbox request is signed by the device key over the Hub's origin and the exact body, with a time within two minutes and a fresh nonce. Opening the page approves nothing. Unpair a lost device from any other paired device, or with `latch hub inbox unpair <kid>` (`latch hub inbox devices` lists them). When none is left, use the recovery code: creating the passkey shows it once. **New recovery code** on a paired device makes another and needs the passkey, because a code can replace it. No command makes one. On a new device open the inbox, tap **Lost your paired device?** and enter it. That unpairs every other device, ends the standing browser grants, and lets the new device make its own passkey; the old passkey stays enrolled until then, and approving with it withdraws the offer, so no approval is ever possible without one, and approvals it signed that nobody used stop counting. The Hub keeps only the code's hash, and the code works once: the next one is shown in its place. If that answer is lost, the same device may enter the same code again for a day. An unpaired device's page says so and offers to pair again.

A new waiting request sends one Web Push to each subscribed device. The push is encrypted to the device (`aes128gcm`, RFC 8291) and carries only the request's ID; the notification always reads "Something is waiting for you." Tapping it opens the inbox at that request, which approves nothing by itself. A login that the Hub shares and that only a new sign-in helps is announced once too; the inbox shows why and the command to run on a laptop. A member's own login is not. A push that is lost, late or repeated changes nothing: the inbox is the source of truth, each request is announced once, and a push service that fails is not retried, except once a minute for a login that no device has heard of. The Hub signs pushes with its own VAPID key, kept `0600` in `inbox-vapid.p8` in the state directory, and accepts subscriptions only on the browsers' push services (Apple, Google, Mozilla, Microsoft). A push service that reports a subscription gone deletes it; unpairing a device deletes its subscription.

To check a real phone end to end, run [scripts/live/inbox-phone.sh](../scripts/live/inbox-phone.sh); it runs its own Hub apart from your everyday one and lists what to check. An iPhone simulator covers everything except push delivery, which needs a real phone.

[Inbox on a phone](approvals/inbox-mobile.png), [browser requests and standing grants](approvals/inbox-browser.png) and [pairing](approvals/inbox-pair.png)

### What the check protects

The request digest binds what is sent: for HTTP, the route, method, path, query, forwarded headers, body and any user the request acts for. The signed challenge includes the gate ID, lease ID, request digest and expiry. The Hub adds a fresh nonce and issuance time. Latch checks the proof before recording approval and again inside the transaction that consumes it. A change to the approval status in SQLite alone cannot authorize a request.

Protect the private `state.db.presence` directory beside the database. Removing the directory makes a host appear unenrolled. An attacker with full access to the operator account can replace files or the executable. Run untrusted agents under a separate account or sandbox. If the only Hub passkey is lost, use the inbox's recovery code. Without one, stop the Hub, secure its state and back it up, retire outstanding leases and pending approvals, then have a trusted host administrator move the enrollment directory aside and re-enroll before allowing traffic.
