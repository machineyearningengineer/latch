#!/usr/bin/env bash
# Live checks for OIDC upstream (lane A) against real Google Cloud. Run by
# hand; CI never runs this. It uses its own latch home ($OIDC_GCP_LIVE_HOME,
# default ~/.latch-oidc-gcp-live; LATCH_HOME is ignored), so your everyday
# latch state is untouched. latch itself never calls Google's IAM: the `gcp`
# and `cleanup` steps run gcloud with your own credentials.
#
#   1. issuer   <https-issuer-url> <site-dir>      create the issuer, write its files
#      (upload <site-dir> so <url>/.well-known/openid-configuration is served)
#   2. activate                                    start signing once the files are live
#   3. gcp      <project-id> <pool> <provider> <bucket>
#                                                  pool, OIDC provider, read access on <bucket>
#   4. smoke    <project-id> <pool> <provider> <bucket> <object>
#                                                  read via latch run, revoke, read again
#   5. cleanup  <project-id> <pool> <provider> <bucket>
#                                                  undo what step 3 created (a pool it made is reported)
#
# <object> must be a plain name ([A-Za-z0-9._-]). The smoke test sends the
# same STS request form as a `subject_token_env` route, with latch's own
# token. With KEY=auto a Mac creates the issuer key in the Secure Enclave
# and falls back to a software key if it cannot; allow it once if macOS
# asks. Results are appended to <home>/oidc-gcp-live.log.
set -euo pipefail

# The same path whether or not it exists yet, symlinks resolved.
real() { if [ -d "$1" ]; then (cd "$1" && pwd -P); else printf '%s\n' "${1%/}"; fi; }
everyday_home="${LATCH_HOME:-$HOME/.latch}"
LATCH_HOME="${OIDC_GCP_LIVE_HOME:-$HOME/.latch-oidc-gcp-live}"
case "$LATCH_HOME" in /*) ;; *) echo "error: OIDC_GCP_LIVE_HOME must be absolute" >&2; exit 1 ;; esac
for everyday in "$HOME/.latch" "$everyday_home"; do
  if [ "$(real "$LATCH_HOME")" = "$(real "$everyday")" ]; then
    echo "error: $LATCH_HOME is your everyday latch home; use another OIDC_GCP_LIVE_HOME" >&2
    exit 1
  fi
done
export LATCH_HOME
# Its own master key file, so neither the everyday key file nor the
# Keychain entry is read or written.
export LATCH_MASTER_KEY_FILE="$LATCH_HOME/master.key"
unset LATCH_MASTER_KEY LATCH_MASTER_KEY_AGE_FILE
LATCH="${LATCH:-latch}"
GRANT="${GRANT:-gcs-smoke}"
KEY="${KEY:-auto}"
LOG="$LATCH_HOME/oidc-gcp-live.log"
# What `gcp` created, one `key value` line per step as it completes, so
# `cleanup` undoes only those and can be run again after a partial failure.
CREATED="$LATCH_HOME/gcp-created"
ROLE="roles/storage.objectViewer"

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG"; }
die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
issuer_url() { "$LATCH" oidc status | awk '$1 == "issuer" { print $2 }'; }
subject() { "$LATCH" oidc status | awk '$1 == "subject" { sub(/<grant>$/, "", $2); print $2 }'; }
# Run as `n="$(project_number p)"`: a failed or odd lookup stops the script.
project_number() {
  local n
  n="$(gcloud projects describe "$1" --format='value(projectNumber)')" || exit 1
  case "$n" in '' | *[!0-9]*) echo "error: no project number for $1" >&2; exit 1 ;; esac
  echo "$n"
}
rec() { printf '%s %s\n' "$1" "$2" >>"$CREATED"; }
recorded() { awk -v k="$1" '$1 == k { print $2 }' "$CREATED"; }
unrec() { awk -v k="$1" '$1 != k' "$CREATED" >"$CREATED.tmp"; mv "$CREATED.tmp" "$CREATED"; }
# Prints yes or no; a failed policy read stops the script.
has_binding() {
  local policy
  policy="$(gcloud storage buckets get-iam-policy "gs://$1" --format=json)" || exit 1
  printf '%s' "$policy" | ROLE="$ROLE" MEMBER="$2" python3 -c 'import json, os, sys
p = json.load(sys.stdin)
print("yes" if any(b.get("role") == os.environ["ROLE"] and os.environ["MEMBER"] in b.get("members", []) for b in p.get("bindings", [])) else "no")'
}

cmd="${1:-}"
[ $# -gt 0 ] && shift
case "$cmd" in
  issuer | activate | gcp | smoke | cleanup)
    mkdir -p "$LATCH_HOME"
    chmod 700 "$LATCH_HOME"
    ;;
esac
case "$cmd" in
  issuer)
    [ $# -eq 2 ] || usage
    if ! "$LATCH" oidc status >/dev/null 2>&1; then
      "$LATCH" oidc init --issuer "$1" --key "$KEY"
    fi
    "$LATCH" oidc publish --out "$2"
    "$LATCH" oidc status | tee -a "$LOG"
    echo "upload $2 so that $1/.well-known/openid-configuration is served, then: $0 activate"
    ;;
  activate)
    url="$(issuer_url)"
    curl -fsS "$url/.well-known/openid-configuration" >/dev/null \
      || die "$url/.well-known/openid-configuration is not reachable yet"
    "$LATCH" oidc rotate --activate | tee -a "$LOG"
    ;;
  gcp)
    [ $# -eq 4 ] || usage
    project="$1" pool="$2" provider="$3" bucket="$4"
    [ ! -e "$CREATED" ] || die "$CREATED records a setup already; run cleanup first"
    url="$(issuer_url)"
    sub="$(subject)"
    [ -n "$url" ] && [ -n "$sub" ] || die "no active issuer; run issuer and activate first"
    number="$(project_number "$project")"
    member="principal://iam.googleapis.com/projects/$number/locations/global/workloadIdentityPools/$pool/subject/$sub$GRANT"
    # Cleanup removes this binding, so it must be one this run adds.
    bound="$(has_binding "$bucket" "$member")"
    [ "$bound" = no ] || die "$member already has $ROLE on gs://$bucket; this check would not own it"
    rec setup "$project/$pool/$provider/$bucket"
    rec member "$member"
    if ! gcloud iam workload-identity-pools describe "$pool" --project "$project" \
      --location global >/dev/null 2>&1; then
      gcloud iam workload-identity-pools create "$pool" --project "$project" \
        --location global --display-name "latch live check"
      rec pool_created yes
      log "created pool $pool in $project"
    fi
    gcloud iam workload-identity-pools providers create-oidc "$provider" --project "$project" \
      --location global --workload-identity-pool "$pool" --issuer-uri "$url" \
      --attribute-mapping google.subject=assertion.sub
    rec provider_created yes
    gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member "$member" --role "$ROLE" >/dev/null
    rec binding_added yes
    log "created provider $provider for $url; $member has $ROLE on gs://$bucket"
    ;;
  smoke)
    [ $# -eq 5 ] || usage
    project="$1" pool="$2" provider="$3" bucket="$4" object="$5"
    case "$object" in '' | *[!A-Za-z0-9._-]*) die "<object> must be a plain name ([A-Za-z0-9._-])" ;; esac
    case "$bucket" in '' | *[!a-z0-9._-]*) die "<bucket> is not a bucket name" ;; esac
    # Resolved first: a wrong audience would tie the grant name to it.
    number="$(project_number "$project")"
    audience="//iam.googleapis.com/projects/$number/locations/global/workloadIdentityPools/$pool/providers/$provider"
    for v in GOOGLE_APPLICATION_CREDENTIALS CLOUDSDK_AUTH_ACCESS_TOKEN; do
      unset "$v"
    done
    # Only this script's own config is replaced, and only a daemon it starts is stopped.
    marker="# written by oidc-gcp.sh"
    cfg="$LATCH_HOME/config.toml"
    if [ -e "$cfg" ] && [ "$(head -n 1 "$cfg")" != "$marker" ]; then
      die "$cfg was not written by this script; use another OIDC_GCP_LIVE_HOME"
    fi
    [ ! -e "$LATCH_HOME/data.sock" ] \
      || die "a latch daemon may be running in $LATCH_HOME; stop it with LATCH_HOME=$LATCH_HOME $LATCH up --stop"
    cat >"$cfg" <<TOML
$marker
[routes.gcs]
kind = "http"
url = "https://storage.googleapis.com"

[oidc_exchange.gcs]
provider = "gcp"
audience = "$audience"
grant = "$GRANT"
TOML
    work="$(mktemp -d)"
    trap '"$LATCH" up --stop >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
    "$LATCH" up
    # latch run clears the agent's environment, so the paths go in as arguments.
    # shellcheck disable=SC2016 # expanded by the agent's shell
    agent='work=$1 bucket=$2 object=$3
get() { curl -sg --max-time 30 -o /dev/null -w "%{http_code}" "$GCS_BASE_URL/storage/v1/b/$bucket/o/$object?alt=media" >"$work/$1"; }
get first; touch "$work/ready"
n=0; while [ ! -f "$work/go" ] && [ $n -lt 600 ]; do sleep 0.1; n=$((n + 1)); done
get after'
    "$LATCH" run --route gcs -- /bin/sh -c "$agent" agent "$work" "$bucket" "$object" &
    pid=$!
    n=0
    while [ ! -f "$work/ready" ] && [ $n -lt 300 ]; do sleep 0.1; n=$((n + 1)); done
    first="$(cat "$work/first" 2>/dev/null || echo none)"
    "$LATCH" revoke gcs
    touch "$work/go"
    wait "$pid" || true
    after="$(cat "$work/after" 2>/dev/null || echo none)"
    log "smoke gs://$bucket/$object: before revoke $first, after revoke $after"
    [ "$first" = 200 ] || die "expected 200 before revoke, got $first"
    # latch refuses a revoked lease itself; Google is never asked.
    case "$after" in 401 | 403) ;; *) die "expected 401 or 403 from latch after revoke, got $after" ;; esac
    echo "pass"
    ;;
  cleanup)
    [ $# -eq 4 ] || usage
    [ -e "$CREATED" ] || die "nothing recorded in $CREATED; this script removes only what it created"
    [ "$(recorded setup)" = "$1/$2/$3/$4" ] \
      || die "$CREATED records $(recorded setup), not $1/$2/$3/$4"
    member="$(recorded member)"
    if [ "$(recorded binding_added)" = yes ]; then
      gcloud storage buckets remove-iam-policy-binding "gs://$4" --member "$member" --role "$ROLE" >/dev/null
      unrec binding_added
      log "removed $ROLE for $member on gs://$4"
    fi
    if [ "$(recorded provider_created)" = yes ]; then
      gcloud iam workload-identity-pools providers delete "$3" --project "$1" \
        --location global --workload-identity-pool "$2" --quiet
      unrec provider_created
      log "removed provider $3"
    fi
    if [ "$(recorded pool_created)" = yes ]; then
      log "pool $2 was created here; delete it with: gcloud iam workload-identity-pools delete $2 --project $1 --location global"
    else
      log "pool $2 was already there and stays"
    fi
    rm -f "$CREATED"
    ;;
  *) usage ;;
esac
