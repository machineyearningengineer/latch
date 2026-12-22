#!/usr/bin/env bash
# Live checks for OIDC upstream (lane A) against real Google Cloud. Run by
# hand; CI never runs this. It uses its own latch home ($OIDC_GCP_LIVE_HOME,
# default ~/.latch-oidc-gcp-live) and master key file, so your everyday
# latch state is untouched. latch itself never calls Google's IAM: the `gcp`
# and `cleanup` steps run gcloud with your own credentials. Needs python3.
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
# Names are plain: <object> is [A-Za-z0-9._-], GRANT follows latch's grant
# names. With KEY=auto a Mac creates the issuer key in the Secure Enclave and
# falls back to a software key if it cannot; allow it once if macOS asks.
# Results are appended to <home>/oidc-gcp-live.log.
#
# Step 3 records each change in <home>/gcp-created as it makes it, and
# cleanup undoes only what is recorded: a pool or binding that was already
# there stays, and a provider is deleted only if it still carries the tag
# step 3 gave it. If step 3 was cut off mid-change, cleanup refuses until
# you have checked by hand and edited the record.
set -euo pipefail

# A path made absolute and normal (symlinks, `.` and `..` resolved), whether
# or not it exists yet.
real() { python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1"; }
# Whether one of two paths is the other or lies under it.
overlaps() {
  local a b
  a="$(real "$1")" b="$(real "$2")"
  case "$a/" in "$b/"*) return 0 ;; esac
  case "$b/" in "$a/"*) return 0 ;; esac
  return 1
}

everyday_home="${LATCH_HOME:-$HOME/.latch}"
LATCH_HOME="${OIDC_GCP_LIVE_HOME:-$HOME/.latch-oidc-gcp-live}"
case "$LATCH_HOME" in /*) ;; *) echo "error: OIDC_GCP_LIVE_HOME must be absolute" >&2; exit 1 ;; esac
for everyday in "$HOME/.latch" "$everyday_home"; do
  if overlaps "$LATCH_HOME" "$everyday"; then
    echo "error: $LATCH_HOME overlaps your everyday latch home $everyday; use another OIDC_GCP_LIVE_HOME" >&2
    exit 1
  fi
done
LATCH_HOME="$(real "$LATCH_HOME")"
export LATCH_HOME
# Its own master key file, so neither the everyday key file nor the
# Keychain entry is read or written.
export LATCH_MASTER_KEY_FILE="$LATCH_HOME/master.key"
unset LATCH_MASTER_KEY LATCH_MASTER_KEY_AGE_FILE
LATCH="${LATCH:-latch}"
GRANT="${GRANT:-gcs-smoke}"
KEY="${KEY:-auto}"
LOG="$LATCH_HOME/oidc-gcp-live.log"
# What `gcp` created, one `key value` line per step, so `cleanup` undoes
# only those and can run again after a partial failure. A `*_pending` line
# without its `*_done` means a run was cut off mid-step: check that by hand.
CREATED="$LATCH_HOME/gcp-created"
LOCK="$LATCH_HOME/gcp.lock"
ROLE="roles/storage.objectViewer"
KEYS="setup member provider_tag pool_done provider_pending provider_done binding_pending binding_done"

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG"; }
die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
# Every value written to $CREATED or used in a gcloud call is checked first.
check() {
  [[ "$2" =~ ^($3)$ ]] || die "$1 '$2' is not valid"
}
check_names() {
  check project "$1" '[a-z][a-z0-9-]{4,28}[a-z0-9]'
  check pool "$2" '[a-z0-9][a-z0-9-]{2,30}[a-z0-9]'
  check provider "$3" '[a-z0-9][a-z0-9-]{2,30}[a-z0-9]'
  check bucket "$4" '[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]'
}
check GRANT "$GRANT" '[a-z0-9][a-z0-9._-]{0,63}'
status() { "$LATCH" oidc status; }
issuer_url() { status | awk '$1 == "issuer" { print $2 }'; }
subject() { status | awk '$1 == "subject" { sub(/<grant>$/, "", $2); print $2 }'; }
# Run as `n="$(project_number p)"`: a failed or odd lookup stops the script.
project_number() {
  local n
  n="$(gcloud projects describe "$1" --format='value(projectNumber)')" || exit 1
  case "$n" in '' | *[!0-9]*) echo "error: no project number for $1" >&2; exit 1 ;; esac
  echo "$n"
}

# The record: known keys only, each once, one plain token each.
check_record() {
  awk -v keys=" $KEYS " '
    NF != 2 || index(keys, " " $1 " ") == 0 || seen[$1]++ || $2 !~ /^[A-Za-z0-9._:\/-]+$/ { bad = 1 }
    END { exit bad }' "$CREATED" || die "$CREATED is malformed; check by hand what it lists"
}
rec() { printf '%s %s\n' "$1" "$2" >>"$CREATED"; check_record; }
recorded() { awk -v k="$1" '$1 == k { print $2 }' "$CREATED"; }
unrec() { awk -v k="$1" '$1 != k' "$CREATED" >"$CREATED.tmp" && mv "$CREATED.tmp" "$CREATED"; }

# Adds or removes `member` in the bucket's `$ROLE` binding with a
# conditional write: the policy's etag makes it fail if anything changed
# the policy since it was read. Prints `changed` or `unchanged`.
edit_binding() {
  local action="$1" bucket="$2" member="$3" policy out file
  policy="$(gcloud storage buckets get-iam-policy "gs://$bucket" --format=json)" || exit 1
  file="$(mktemp "$LATCH_HOME/policy.XXXXXX")"
  out="$(printf '%s' "$policy" | ACTION="$action" ROLE="$ROLE" MEMBER="$member" OUT="$file" python3 -c '
import json, os, sys
p = json.load(sys.stdin)
if not p.get("etag"):
    sys.exit("the policy has no etag; refusing an unconditional write")
role, member, add = os.environ["ROLE"], os.environ["MEMBER"], os.environ["ACTION"] == "add"
bindings = p.setdefault("bindings", [])
mine = [b for b in bindings if b.get("role") == role and not b.get("condition")]
if any(member in b.get("members", []) for b in mine) == add:
    print("unchanged")
    sys.exit(0)
if add and mine:
    mine[0].setdefault("members", []).append(member)
elif add:
    bindings.append({"role": role, "members": [member]})
else:
    for b in mine:
        b["members"] = [m for m in b.get("members", []) if m != member]
    p["bindings"] = [b for b in bindings if b.get("members")]
json.dump(p, open(os.environ["OUT"], "w"))
print("changed")
')" || { rm -f "$file"; exit 1; }
  if [ "$out" = changed ] && ! gcloud storage buckets set-iam-policy "gs://$bucket" "$file" >/dev/null; then
    rm -f "$file"
    echo "error: the policy of gs://$bucket changed meanwhile or could not be written" >&2
    exit 1
  fi
  rm -f "$file"
  echo "$out"
}

cmd="${1:-}"
[ $# -gt 0 ] && shift
case "$cmd" in
  issuer | activate | gcp | smoke | cleanup)
    mkdir -p "$LATCH_HOME"
    chmod 700 "$LATCH_HOME"
    # One run at a time: two would interleave the record.
    mkdir "$LOCK" 2>/dev/null \
      || die "another run holds $LOCK; if none is running, remove that directory"
    on_exit=(rmdir "$LOCK")
    trap '"${on_exit[@]}"' EXIT
    ;;
esac
case "$cmd" in
  issuer)
    [ $# -eq 2 ] || usage
    # The site is uploaded whole; it must not hold the live home's keys.
    for home in "$LATCH_HOME" "$HOME/.latch" "$everyday_home"; do
      ! overlaps "$2" "$home" || die "$2 overlaps $home; publish to a directory of its own"
    done
    if ! status >/dev/null 2>&1; then
      "$LATCH" oidc init --issuer "$1" --key "$KEY"
    fi
    "$LATCH" oidc publish --out "$2"
    status | tee -a "$LOG"
    echo "upload $2 so that $1/.well-known/openid-configuration is served, then: $0 activate"
    ;;
  activate)
    url="$(issuer_url)"
    curl -fsS --max-time 30 "$url/.well-known/openid-configuration" >/dev/null \
      || die "$url/.well-known/openid-configuration is not reachable yet"
    "$LATCH" oidc rotate --activate | tee -a "$LOG"
    ;;
  gcp)
    [ $# -eq 4 ] || usage
    check_names "$@"
    project="$1" pool="$2" provider="$3" bucket="$4"
    [ ! -e "$CREATED" ] || die "$CREATED records a setup already; run cleanup first"
    url="$(issuer_url)"
    sub="$(subject)"
    [ -n "$(status | awk '$1 == "key" && $3 == "active"')" ] \
      || die "the issuer has no active key; run issuer and activate first"
    check issuer "$url" 'https://[A-Za-z0-9.:/_-]+'
    check subject "$sub" '[a-z0-9]+:[A-Za-z0-9._-]+:grant:'
    number="$(project_number "$project")"
    member="principal://iam.googleapis.com/projects/$number/locations/global/workloadIdentityPools/$pool/subject/$sub$GRANT"
    tag="latch-live-$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
    rec setup "$project/$pool/$provider/$bucket"
    rec member "$member"
    rec provider_tag "$tag"
    if ! gcloud iam workload-identity-pools describe "$pool" --project "$project" \
      --location global >/dev/null 2>&1; then
      gcloud iam workload-identity-pools create "$pool" --project "$project" \
        --location global --display-name "latch live check"
      rec pool_done yes
      log "created pool $pool in $project"
    fi
    # The tag in the display name lets cleanup tell this provider from one
    # made later under the same name.
    rec provider_pending yes
    if ! gcloud iam workload-identity-pools providers create-oidc "$provider" --project "$project" \
      --location global --workload-identity-pool "$pool" --issuer-uri "$url" \
      --display-name "$tag" --attribute-mapping google.subject=assertion.sub; then
      unrec provider_pending
      die "could not create provider $provider"
    fi
    rec provider_done yes
    unrec provider_pending
    # Cleanup removes this binding, so it must be one this run adds.
    rec binding_pending yes
    changed="$(edit_binding add "$bucket" "$member")" || { unrec binding_pending; exit 1; }
    if [ "$changed" != changed ]; then
      unrec binding_pending
      die "$member already has $ROLE on gs://$bucket; this check would not own it"
    fi
    rec binding_done yes
    unrec binding_pending
    log "created provider $provider for $url; $member has $ROLE on gs://$bucket"
    ;;
  smoke)
    [ $# -eq 5 ] || usage
    check_names "$1" "$2" "$3" "$4"
    check object "$5" '[A-Za-z0-9._-]+'
    project="$1" pool="$2" provider="$3" bucket="$4" object="$5"
    # Only against what `gcp` set up: a mistyped provider would tie the
    # grant name to an audience that does not exist.
    [ -e "$CREATED" ] || die "run gcp first"
    check_record
    setup="$(recorded setup)"
    [ "$setup" = "$project/$pool/$provider/$bucket" ] || die "$CREATED records $setup, not $project/$pool/$provider/$bucket"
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
    work="$(mktemp -d "$LATCH_HOME/smoke.XXXXXX")"
    on_exit=(sh -c '"$1" up --stop >/dev/null 2>&1; rm -rf "$2"; rmdir "$3"' cleanup "$LATCH" "$work" "$LOCK")
    "$LATCH" up
    # latch run clears the agent's environment, so the paths go in as
    # arguments. Each read records the HTTP status and curl's exit code.
    # shellcheck disable=SC2016 # expanded by the agent's shell
    agent='work=$1 bucket=$2 object=$3
get() {
  code=$(curl -sg --max-time 30 -o "$work/$1.body" -w "%{http_code}" "$GCS_BASE_URL/storage/v1/b/$bucket/o/$object?alt=media")
  echo "$code $?" >"$work/$1"
}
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
    agent_rc=0
    wait "$pid" || agent_rc=$?
    after="$(cat "$work/after" 2>/dev/null || echo none)"
    log "smoke gs://$bucket/$object: before revoke $first, after revoke $after, agent exit $agent_rc"
    [ "$first" = "200 0" ] || die "expected a complete 200 before revoke, got '$first'"
    # latch refuses a revoked lease itself and says so; Google is never asked.
    [ "$after" = "403 0" ] && grep -q "lease revoked" "$work/after.body" \
      || die "expected latch's 403 'lease revoked' after revoke, got '$after'"
    [ "$agent_rc" = 0 ] || die "the agent exited $agent_rc"
    echo "pass"
    ;;
  cleanup)
    [ $# -eq 4 ] || usage
    check_names "$@"
    [ -e "$CREATED" ] || die "nothing recorded in $CREATED; this script removes only what it created"
    check_record
    setup="$(recorded setup)"
    [ "$setup" = "$1/$2/$3/$4" ] || die "$CREATED records $setup, not $1/$2/$3/$4"
    member="$(recorded member)"
    tag="$(recorded provider_tag)"
    provider_pending="$(recorded provider_pending)"
    binding_pending="$(recorded binding_pending)"
    if [ -n "$provider_pending$binding_pending" ]; then
      die "a gcp run was cut off mid-step; check provider $3 and gs://$4 by hand, then edit $CREATED"
    fi
    binding_done="$(recorded binding_done)"
    if [ "$binding_done" = yes ]; then
      changed="$(edit_binding remove "$4" "$member")"
      unrec binding_done
      log "removed $ROLE for $member on gs://$4 ($changed)"
    fi
    provider_done="$(recorded provider_done)"
    if [ "$provider_done" = yes ]; then
      shown="$(gcloud iam workload-identity-pools providers describe "$3" --project "$1" \
        --location global --workload-identity-pool "$2" --format='value(displayName)')"
      [ "$shown" = "$tag" ] \
        || die "provider $3 is not the one this script made (display name '$shown', expected '$tag'); left in place"
      gcloud iam workload-identity-pools providers delete "$3" --project "$1" \
        --location global --workload-identity-pool "$2" --quiet
      unrec provider_done
      log "removed provider $3"
    fi
    pool_done="$(recorded pool_done)"
    if [ "$pool_done" = yes ]; then
      log "pool $2 was created here; delete it with: gcloud iam workload-identity-pools delete $2 --project $1 --location global"
    else
      log "pool $2 was already there and stays"
    fi
    rm -f "$CREATED"
    ;;
  *) usage ;;
esac
