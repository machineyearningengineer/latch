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
#                                                  remove the binding and the provider (pool kept)
#
# <object> must have no '/' in its name. The smoke test sends the same STS
# request as an existing `subject_token_env` route, so a pass also confirms
# Google accepts that form. On a Mac the issuer key is created in the Secure
# Enclave; allow it once if macOS asks. Results are appended to
# <home>/oidc-gcp-live.log.
set -euo pipefail

LATCH_HOME="${OIDC_GCP_LIVE_HOME:-$HOME/.latch-oidc-gcp-live}"
export LATCH_HOME
LATCH="${LATCH:-latch}"
GRANT="${GRANT:-gcs-smoke}"
KEY="${KEY:-auto}"
LOG="$LATCH_HOME/oidc-gcp-live.log"
# What `gcp` created: project, pool, provider, bucket, and whether it made
# the pool. `cleanup` removes only those.
CREATED="$LATCH_HOME/gcp-created"
ROLE="roles/storage.objectViewer"

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG"; }
die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
issuer_url() { "$LATCH" oidc status | awk '$1 == "issuer" { print $2 }'; }
subject() { "$LATCH" oidc status | awk '$1 == "subject" { sub(/<grant>$/, "", $2); print $2 }'; }
project_number() { gcloud projects describe "$1" --format='value(projectNumber)'; }
pool_path() { echo "projects/$(project_number "$1")/locations/global/workloadIdentityPools/$2"; }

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
    made_pool=no
    if ! gcloud iam workload-identity-pools describe "$pool" --project "$project" \
      --location global >/dev/null 2>&1; then
      gcloud iam workload-identity-pools create "$pool" --project "$project" \
        --location global --display-name "latch live check"
      made_pool=yes
      log "created pool $pool in $project"
    fi
    gcloud iam workload-identity-pools providers create-oidc "$provider" --project "$project" \
      --location global --workload-identity-pool "$pool" --issuer-uri "$url" \
      --attribute-mapping google.subject=assertion.sub
    printf '%s %s %s %s %s\n' "$project" "$pool" "$provider" "$bucket" "$made_pool" >"$CREATED"
    member="principal://iam.googleapis.com/$(pool_path "$project" "$pool")/subject/$(subject)$GRANT"
    gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member "$member" --role "$ROLE" >/dev/null
    log "created provider $provider for $url; $member has $ROLE on gs://$bucket"
    ;;
  smoke)
    [ $# -eq 5 ] || usage
    project="$1" pool="$2" provider="$3" bucket="$4" object="$5"
    case "$object" in */*) die "<object> must have no '/' in its name" ;; esac
    for v in GOOGLE_APPLICATION_CREDENTIALS CLOUDSDK_AUTH_ACCESS_TOKEN; do
      unset "$v"
    done
    audience="//iam.googleapis.com/$(pool_path "$project" "$pool")/providers/$provider"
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
get() { curl -s -o /dev/null -w "%{http_code}" "$GCS_BASE_URL/storage/v1/b/$bucket/o/$object?alt=media" >"$work/$1"; }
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
    case "$after" in 4*) ;; *) die "expected 4xx after revoke, got $after" ;; esac
    echo "pass"
    ;;
  cleanup)
    [ $# -eq 4 ] || usage
    [ -e "$CREATED" ] || die "nothing recorded in $CREATED; this script removes only what it created"
    read -r c_project c_pool c_provider c_bucket c_made_pool <"$CREATED"
    [ "$c_project $c_pool $c_provider $c_bucket" = "$1 $2 $3 $4" ] \
      || die "$CREATED records $c_project $c_pool $c_provider $c_bucket, not $*"
    member="principal://iam.googleapis.com/$(pool_path "$1" "$2")/subject/$(subject)$GRANT"
    gcloud storage buckets remove-iam-policy-binding "gs://$4" --member "$member" --role "$ROLE" >/dev/null
    gcloud iam workload-identity-pools providers delete "$3" --project "$1" \
      --location global --workload-identity-pool "$2" --quiet
    rm -f "$CREATED"
    if [ "$c_made_pool" = yes ]; then
      log "removed the binding and provider $3; pool $2 was created here, delete it with: gcloud iam workload-identity-pools delete $2 --project $1 --location global"
    else
      log "removed the binding and provider $3; pool $2 was already there and stays"
    fi
    ;;
  *) usage ;;
esac
