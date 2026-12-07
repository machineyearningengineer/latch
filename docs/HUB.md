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

## 2. Deploy the Hub

Pick whichever fits your host — all three run the exact same binary and persist state in `/var/lib/latch`.

### Option A: Docker Compose (VPS, Coolify, Dokploy, or any Docker host)

Copy [docker-compose.yml](./hub/docker-compose.yml) next to your `hub.toml` and create a `0600` `.env.hub` file:

```sh
printf 'LATCH_MASTER_KEY=%s\nOPENAI_API_KEY=%s\n' "$(openssl rand -hex 32)" "sk-..." > .env.hub
chmod 600 .env.hub
docker compose up -d
```

Check health and run operator commands inside the container:

```sh
docker exec latch-hub /latch hub status --state-dir /var/lib/latch
```

### Option B: Any container cloud (Railway, Fly.io, DigitalOcean, Kubernetes, etc.)

`latch hub` is a single `FROM scratch` binary (~15–30 MB RAM) and runs on any container host that provides four primitives:

- **Image:** `ghcr.io/machineyearningengineer/latch:latest`
- **Persistent volume:** mounted at `/var/lib/latch` (holds SQLite state + `hub.toml`)
- **Raw TCP port `8443`:** expose TCP passthrough with no edge TLS termination (e.g. Railway TCP Proxy or Fly `handlers = []`) so end-to-end PQC TLS 1.3 (`X25519MLKEM768`) reaches `latch hub serve` directly
- **Environment:** `LATCH_MASTER_KEY` (64-char hex) plus any route `secret_env` vars

### Option C: Bare-metal Linux (`systemd`)

Install `latch` via [INSTALL.md](./INSTALL.md), initialize `/var/lib/latch/hub.toml`, and write a hardened unit file:

```sh
latch hub install-service \
  --state-dir /var/lib/latch \
  --config /var/lib/latch/hub.toml \
  --out /etc/systemd/system/latch-hub.service
sudo systemctl daemon-reload && sudo systemctl enable --now latch-hub
```

Master-key custody on headless Linux resolves in order: `LATCH_MASTER_KEY_FILE` (`--master-key-file`), `LATCH_MASTER_KEY` (hex env var, zeroized on read), or `age`-encrypted key (`LATCH_MASTER_KEY_AGE_FILE` + `LATCH_AGE_IDENTITY`).

## 3. Pair laptops, CI, and scoped sub-leases

**Pair a developer laptop (6-digit SPAKE2+, 120 s TTL):**

```sh
# On the Hub (or via docker exec latch-hub /latch ...):
latch hub pair --subject bob --role member --state-dir /var/lib/latch
# -> code=849-201  ttl=120s

# On Bob's laptop (pass --ca-cert hub-cert.pem if using the Hub's self-signed cert):
latch up 849-201@hub.example.com:8443 --alias team
latch doctor --hubs
```

**Run an agent or script against the Hub with a narrower child budget:**

```sh
latch run --hub team --route openai --budget 1.50 -- claude
```

**Offline delegated sub-lease (zero Hub round-trip):**

```sh
latch grant --hub team --route openai --budget 0.50 --read-only --ttl 3600 --save-as review-bot
```

**Zero-secret CI (GitHub Actions / OIDC):**

```sh
latch up --oidc --hub https://hub.example.com:8443 --jwt-env LATCH_OIDC_TOKEN --alias ci
latch run --hub ci --route openai --budget 0.50 -- ./scripts/ci-check.sh
```

## 4. Day-2 operations

| Task | Command |
|---|---|
| Approve or deny a Hub gate | `latch hub gate` / `latch hub gate <id>` / `latch hub gate <id> --deny` |
| Hot-reload `hub.toml` immediately | `latch hub reload` |
| Revoke a user or lease (`<100 ms` cut) | `latch hub revoke <subject-or-lease-id>` |
| Sync external custody (`sops`/`1password`/`bitwarden`) | `latch hub sync-vault` |
| Encrypted backup & restore | `latch hub backup --out hub.bak --passphrase-env BACKUP_PASS` / `latch hub restore --in hub.bak --state-dir /var/lib/latch --passphrase-env BACKUP_PASS` |

Roles follow strict non-cascading revocation for humans (`owner` / `admin` / `member`) and automatic cascade for owned bots: revoking a human cuts their leases and every `[[bots]]` principal with `owner = "<subject>"`, while leaving other team members they invited untouched. The last `owner` cannot be removed.
