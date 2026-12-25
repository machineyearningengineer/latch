# Cloud credentials without stored keys (`oidc_exchange`)

latch can act as an OIDC issuer. Instead of storing an AWS access key or a
Google service-account key, you tell the cloud to trust latch's issuer.
latch signs a short token for each lease. The cloud exchanges it for
short-lived credentials, and latch uses them on the agent's behalf. The
agent never sees the token or the credentials.

This works on a laptop-only latch and on a Hub. The steps are the same;
on a Hub, add `--hub [--state-dir <dir>] [--master-key-file <path>]` to
every `latch oidc` command and put the route in `hub.toml`.

## What happens on each request

1. The agent calls its route through latch, as with any other route.
2. latch checks the request against the route's limits. An AWS request
   that fails them is refused before any exchange.
3. latch signs a token for the route's grant. `iss` is your issuer URL,
   `sub` is `latch:<id>:grant:<grant>`, `aud` is the provider's audience,
   and the token lives 5 minutes. The lease ID is in the `latch_lease`
   claim and, on AWS, in the role session name, so CloudTrail shows which
   lease acted.
4. latch exchanges the token at the provider's STS. The result is cached
   for that lease alone and never outlives it.
5. AWS: latch signs the request with SigV4. Google Cloud: latch adds an
   `Authorization: Bearer` header. Before that, latch drops the caller's
   `Authorization`, `Proxy-Authorization`, `Cookie`, `x-api-key`,
   `x-goog-api-key`, `Host`, `Origin`, `Referer`, `Content-Length`,
   `Connection` and `Transfer-Encoding` headers; a Hub also drops `dpop`
   and `x-latch-obo-user`. On AWS the kernel's header filter drops more:
   `dpop`, `x-latch-*`, the hop-by-hop headers (`Keep-Alive`,
   `Proxy-Connection`, `TE`, `Trailer`, `Upgrade`) and any header
   `Connection` names, the signing headers latch sets itself
   (`x-amz-date`, `x-amz-content-sha256`, `x-amz-security-token`), and
   `x-amz-s3session-token` and `x-amz-region-set`. The signature covers
   the remaining `x-amz-*` headers (such as `x-amz-meta-*`),
   `content-type`, `content-md5`, `range` and the `if-*` conditions;
   other headers go unsigned. The laptop proxy refuses a request that
   carries `Origin`, `Referer`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`,
   `Sec-Fetch-Dest` or `Sec-Fetch-User`. On Google routes latch does not
   filter the query string (it may re-encode characters such as `'`), so
   keep credentials out of it.

`latch revoke` stops forwarding at once and refuses new exchanges.
latch never prints or exports a token: no command or endpoint returns one.

## 1. Create the issuer

The issuer needs a public HTTPS place for two static files, for example
GitHub Pages or an R2 or S3 bucket. The Hub's own port is not suitable:
AWS requires a publicly trusted certificate.

```sh
latch oidc init --issuer https://example.github.io/latch-issuer [--id <name>]
latch oidc publish --out ./site
# upload ./site so https://example.github.io/latch-issuer/.well-known/openid-configuration is served
latch oidc rotate --activate
latch oidc status
```

`--id` sets the `<id>` part of every `sub`; it defaults to 12 random hex
characters and never changes. `rotate --activate` fetches the live JWKS
and starts signing only once it lists the key, so a provider never sees a
token from a key it cannot fetch.

**Where the key lives.** It is a P-256 (ES256) key, separate from latch's
Ed25519 keys. With `--key auto` (the default) a Mac creates it in the
Secure Enclave and falls back to a software key if that fails. Elsewhere,
and with `--key software`, it is a software key sealed by latch's master
key. See [Secure Enclave result](#secure-enclave-result).

**Rotating the key.**

```sh
latch oidc rotate --prepare      # adds a next key; it signs nothing yet
latch oidc publish --out ./site  # upload again
latch oidc rotate --activate     # switches once the live JWKS lists it
```

The old key stays in the JWKS until every token it signed has expired.
Run `publish` again later to drop it.

## 2a. AWS

Print the trust policy for one grant. latch never changes IAM.

```sh
latch oidc trust aws --role arn:aws:iam::123456789012:role/reports-reader --grant s3-reports > trust.json
```

The policy pins `iss`, `aud` (`sts.amazonaws.com`) and `sub`. Then, once,
with your own AWS credentials:

```sh
cat > read.json <<'JSON'
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::my-bucket/*"
  }]
}
JSON
aws iam create-open-id-connect-provider --url https://example.github.io/latch-issuer --client-id-list sts.amazonaws.com
aws iam create-role --role-name reports-reader --assume-role-policy-document file://trust.json
aws iam put-role-policy --role-name reports-reader --policy-name read --policy-document file://read.json
```

`read.json` is what the role may do; keep it to what the agent needs.

Add the route. On a laptop, in `config.toml`:

```toml
[routes.s3]
kind = "http"
url = "https://my-bucket.s3.eu-west-2.amazonaws.com"

[oidc_exchange.s3]
provider = "aws"
audience = "sts.amazonaws.com"
grant = "s3-reports"
role_arn = "arn:aws:iam::123456789012:role/reports-reader"
region = "eu-west-2"
```

On a Hub, in `hub.toml`:

```toml
[[routes]]
key = "s3"
url = "https://my-bucket.s3.eu-west-2.amazonaws.com"

[routes.oidc_exchange]
provider = "aws"
audience = "sts.amazonaws.com"
grant = "s3-reports"
role_arn = "arn:aws:iam::123456789012:role/reports-reader"
region = "eu-west-2"
```

Then `latch run --route s3 -- <agent>` on the laptop, or
`latch run --hub <alias> --route s3 -- <agent>` from a machine paired with
the Hub; the agent calls `$S3_BASE_URL/<key>` with no AWS credentials of
its own.

Limits on AWS routes:

- Only S3 is signed. The route URL must be `https://s3.<region>.amazonaws.com`
  or a bucket under it, on the default port, with no `//` in its path.
- The role must be in the region's partition: an `aws-us-gov` role with a
  `us-gov-*` region, an `aws` role with any other. China regions
  (`aws-cn`) are not supported. latch checks the role ARN against IAM's
  own rules before it signs anything or reserves the grant name.
- The path is signed exactly as sent. Paths with percent-escapes, `//`, a
  `+` or a trailing slash are refused rather than rewritten, because
  rewriting can change which object a path names. A `+` in the query is
  refused; send `%20` or `%2B`. Presigned-URL parameters (`X-Amz-*`) in
  the query are refused.
- Copy sources, SSE-C keys, MFA headers and `?delete` are refused, because
  they name objects or secrets outside the path.
- An S3 error reaches the agent as its error code only; latch drops the
  rest of the body, which can echo the signed request.
- Each session is requested for 900 seconds, the STS minimum.

## 2b. Google Cloud

Create a workload identity pool and an OIDC provider that trusts the
issuer, mapping `google.subject` to the token's `sub`:

```sh
gcloud iam workload-identity-pools create latch --location global
gcloud iam workload-identity-pools providers create-oidc latch-issuer \
  --location global --workload-identity-pool latch \
  --issuer-uri https://example.github.io/latch-issuer \
  --attribute-mapping google.subject=assertion.sub
```

Use a pool of its own for latch: every provider in a pool maps into the
same subject space, so another provider there could claim latch's
subjects. A deleted provider's ID stays reserved for 30 days, so a rerun
needs a new provider ID.

Grant roles to the grant's principal directly. Get `<id>` from
`latch oidc status`. Cloud Storage serves federated principals only on a
bucket with uniform bucket-level access; Google accepts the binding on
other buckets but it grants nothing.

```sh
gcloud storage buckets add-iam-policy-binding gs://my-bucket --role roles/storage.objectViewer \
  --condition None --member principal://iam.googleapis.com/projects/<project-number>/locations/global/workloadIdentityPools/latch/subject/latch:<id>:grant:gcs-reports
```

Google limits the mapped subject to 127 bytes. `sub` is
`latch:<id>:grant:<grant>`, so the issuer ID and grant name together must
be at most 114 characters.

Add the route. On a laptop, in `config.toml`:

```toml
[routes.gcs]
kind = "http"
url = "https://storage.googleapis.com"

[oidc_exchange.gcs]
provider = "gcp"
audience = "//iam.googleapis.com/projects/<project-number>/locations/global/workloadIdentityPools/latch/providers/latch-issuer"
grant = "gcs-reports"
```

On a Hub, in `hub.toml`:

```toml
[[routes]]
key = "gcs"
url = "https://storage.googleapis.com"

[routes.oidc_exchange]
provider = "gcp"
audience = "//iam.googleapis.com/projects/<project-number>/locations/global/workloadIdentityPools/latch/providers/latch-issuer"
grant = "gcs-reports"
```

latch exchanges the token at `sts.googleapis.com` (scope
`cloud-platform`) and sends the federated access token as a bearer token.
It does not impersonate a service account, so use APIs that accept
federated principals directly. The route URL must be
`https://<service>.googleapis.com`.

**The older form.** A Hub route may instead take a workload token from an
environment variable (`subject_token_env = "NAME"` instead of `grant`).
It is exchanged and cached per lease in the same way, and the route URL
has the same limit. Its `token_endpoint` must be omitted (or empty) or
name `https://sts.googleapis.com/v1/token`; a regional STS endpoint is
refused. Only a test route may point it at a local mock: on a Hub one
with `allow_loopback = true`, on a laptop one whose url is loopback.

## Grant names

A grant name is tied to the first role or Google provider it is used with,
and stays tied to it. To stop a grant for good:

```sh
latch oidc retire-grant --grant s3-reports
```

latch signs nothing for a retired name again, and the name can never be
reused, so a trust policy written for it cannot be picked up by something
else. Credentials already exchanged for the grant are dropped at their
next use. The AWS or Google session itself stays valid at the provider
until it expires (15 minutes on AWS), but only latch ever held it.

`latch hub backup` includes the issuer and the names retired by then;
see [Backups](#backups).

## Revoking

`latch revoke <route>` stops the local leases that reach the route at once,
and the daemon drops the credentials it cached for them. With no daemon
running, it stops every local lease. On a Hub, `latch hub revoke <lease-id>`
stops that lease and drops what the Hub cached for it. `latch hub revoke
<member>` goes further: it stops all of the member's leases and also revokes
the member and the bots it owns, so none of them can start a new run.
Revoking on a laptop a run that goes through a Hub stops its requests at the
laptop; the Hub drops what it cached for the lease when the lease ends or
when you revoke the lease or its member on the Hub. AWS has its own emergency stop, which ends
**every** older session of a role, latch's or not:

```sh
latch oidc revoke-role-sessions --role arn:aws:iam::123456789012:role/reports-reader
```

It explains this, asks you to type the role name, and prints the policy
for you to attach. latch does not change IAM.

## Backups

`latch hub backup` stores the Hub's issuer (`oidc/issuer.json`) with the
rest of the Hub, and `latch hub restore` writes it back, so a restored Hub
keeps the grant names retired when the backup was taken. A restore cannot
know about names retired after that, and the list of grants still signing
that it prints comes from the backup, so it cannot name them: retire again
every grant you retired since, before the Hub serves. The archive does not
hold `hub.toml` or some other files a Hub needs: see
[What a backup leaves out](HUB.md#what-a-backup-leaves-out).

Restore refuses a state directory that already holds an issuer, unless it
is the same one with the same keys, key states and grant history (a grant
retired there since the backup is enough to refuse), and a refused restore
leaves the Hub's state as it was. `hub backup` warns about an issuer key its master key
cannot open.
An archive with an issuer is refused by binaries older than this release
rather than restored without it; `hub restore` says when an archive has no
issuer.

On a Mac, latch uses the Keychain's master key unless told otherwise. Pass
`--master-key-file <dir>/master.key` to `hub serve` and to the `oidc`
commands below so they use the restored one.

A Secure Enclave key cannot leave the Mac that created it. A restore on
that Mac keeps signing. On any other machine it refuses to sign: if it is
the active key, every exchange fails; if it is only the pending key, the
active key keeps signing and only rotation is blocked. `latch hub restore`
prints the steps. If a software key
is already pending, publish it and run `rotate --activate`. Otherwise
replace the key there; add `--replace-next` to `rotate --prepare` when the
pending key is the Enclave's:

```sh
latch oidc rotate --prepare --hub --state-dir <dir> --key software
latch oidc publish --hub --state-dir <dir> --out ./site   # upload
latch oidc rotate --activate --hub --state-dir <dir>
```

## Secure Enclave result

Measured on macOS 27.2.1 (Apple M5 Max), through latch's own code path
with an ad-hoc-signed binary and no Apple Developer account:

| Check | Result |
| --- | --- |
| Key created in the Enclave with `AfterFirstUnlockThisDeviceOnly` and `privateKeyUsage` only (no user presence) | 0.89 s, valid |
| Signing again with the wrapped key | 0.25 s, same public key, valid |
| Ad-hoc-signed (`codesign -s -`) helper | 0.045–0.062 s per signature |
| Detached run (no TTY, stdin from a file) | valid |
| Key created by one process, used by another | valid |
| Prompts | none in any run |

So a Mac signs unattended with no Touch ID prompt, and the Enclave is the
Mac default. The key is a different key from the gate-approval key, which
does require presence. The Enclave path needs the Xcode Command Line Tools
(`/usr/bin/swift`). Not yet tested: signing while the screen is locked
(the key is `AfterFirstUnlock`, so it should keep signing after the first
unlock since boot); that is part of the live check.

## Live checks

CI tests the flow with a mock STS, a mock S3 and a local issuer, using
software keys. The Secure Enclave test is marked ignored, because CI has
no Enclave, so the Enclave result above was measured by hand. Two scripts
check real clouds by hand, with their own latch home:

- `scripts/live/oidc-aws.sh`: issuer, IAM provider and role, S3 read
  through `latch run`, revoke.
- `scripts/live/oidc-gcp.sh`: issuer, workload identity pool and provider,
  Cloud Storage read through `latch run`, revoke.

Run either with no arguments for its steps.
