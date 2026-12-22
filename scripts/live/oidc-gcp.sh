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
# names. <site-dir> is empty or holds only what `latch oidc publish` wrote.
# With KEY=auto a Mac creates the issuer key in the Secure Enclave and falls
# back to a software key if it cannot; allow it once if macOS asks. Results
# are appended to <home>/oidc-gcp-live.log.
#
# Step 3 needs a bucket with uniform bucket-level access, and a pool of its
# own is best: other providers in a pool share its subjects. IAM changes can
# take a few minutes to apply, so wait before step 4. Google keeps a deleted
# provider's ID for 30 days, and latch never reuses a grant name, so a rerun
# needs a new <provider> and a new GRANT.
#
# Everything step 3 makes carries a tag of its own: the pool's and the
# provider's display name, and the title of the bucket binding's condition
# (which also ends the access after a day). Cleanup removes only what still
# carries the tag recorded in <home>/gcp-created, so a pool, provider or
# binding made by anyone else stays.
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }
# shellcheck source=scripts/live/common.sh
. "$(dirname "$0")/common.sh"

everyday_home="${LATCH_HOME:-$HOME/.latch}"
LATCH_HOME="${OIDC_GCP_LIVE_HOME:-$HOME/.latch-oidc-gcp-live}"
case "$LATCH_HOME" in /*) ;; *) die "OIDC_GCP_LIVE_HOME must be absolute" ;; esac
for everyday in "$HOME/.latch" "$everyday_home"; do
  ! overlaps "$LATCH_HOME" "$everyday" \
    || die "$LATCH_HOME overlaps your everyday latch home $everyday; use another OIDC_GCP_LIVE_HOME"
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
# The setup `gcp` made: one `key value` line each. `complete yes` is written
# last, once every create has returned.
CREATED="$LATCH_HOME/gcp-created"
LOCK="$LATCH_HOME/gcp.lock"
ROLE="roles/storage.objectViewer"
KEYS="setup issuer subject grant tag expiry complete"

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG"; }
usage() { awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"; exit 2; }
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
GRANT_RE='[a-z0-9][a-z0-9._-]{0,63}'
check GRANT "$GRANT" "$GRANT_RE"
# One reading of `latch oidc status` per step; the fields come from it.
# Run as `snap="$(snapshot)"` so a failure stops the script.
snapshot() { "$LATCH" oidc status; }
# `field <snapshot> <name>`: the second word of the first line naming it.
field() { awk -v k="$2" '$1 "" == k "" { print $2; exit }' <<<"$1"; }
# `subject <snapshot>`: `latch:<id>:grant:`, waiting for a grant name.
subject() { field "$1" subject | sed 's/<grant>$//'; }
principal() { echo "principal://iam.googleapis.com/projects/$1/locations/global/workloadIdentityPools/$2/subject/$3"; }
# Run as `n="$(project_number p)"`: a failed or odd lookup stops the script.
project_number() {
  local n
  n="$(gcloud projects describe "$1" --format='value(projectNumber)')" || exit 1
  case "$n" in '' | *[!0-9]*) echo "error: no project number for $1" >&2; exit 1 ;; esac
  echo "$n"
}
condition() { echo "title=$1,expression=request.time < timestamp(\"$2\")"; }

# The record: known keys only, each once, one plain token each.
check_record() {
  awk -v keys=" $KEYS " '
    NF != 2 || index(keys, " " $1 " ") == 0 || seen[$1]++ || $2 !~ /^[A-Za-z0-9._:\/-]+$/ { bad = 1 }
    $1 == "complete" && $2 != "yes" { bad = 1 }
    END { exit bad }' "$CREATED" || die "$CREATED is malformed; check by hand what it lists"
}
rec() { printf '%s %s\n' "$1" "$2" >>"$CREATED"; check_record; }
recorded() { awk -v k="$1" '$1 == k { print $2 }' "$CREATED"; }

# `absent`, or `has <display name>`, for the pool (`state pool P POOL`) or
# the provider (`state provider P POOL PROVIDER`). Fails if gcloud cannot list.
state() {
  local out
  if [ "$1" = pool ]; then
    out="$(gcloud iam workload-identity-pools list --project "$2" --location global --format=json)" || return 1
  else
    out="$(gcloud iam workload-identity-pools providers list --project "$2" --location global \
      --workload-identity-pool "$3" --format=json)" || return 1
  fi
  printf '%s' "$out" | python3 -c '
import json, sys
want = sys.argv[1]
for r in json.load(sys.stdin) or []:
    if r.get("name", "").endswith("/" + want):
        print("has", r.get("displayName", ""))
        sys.exit(0)
print("absent")' "${4:-$3}"
}
# The $ROLE binding whose condition is titled `tag`: `absent`, `has` when
# it holds `member`, or `other <members>`. Fails if the policy cannot be read.
binding_state() {
  local out
  out="$(gcloud storage buckets get-iam-policy "gs://$1" --format=json)" || return 1
  printf '%s' "$out" | python3 -c '
import json, sys
role, member, tag = sys.argv[1:4]
for b in json.load(sys.stdin).get("bindings", []):
    if b.get("role") == role and (b.get("condition") or {}).get("title") == tag:
        members = b.get("members", [])
        print("has" if members == [member] else "other " + " ".join(members))
        sys.exit(0)
print("absent")' "$ROLE" "$2" "$3"
}

# Reads the record for a setup and checks that it describes one: every
# field present and well formed, the setup matching the arguments, and the
# issuer and its subject the current ones (a new issuer at the same URL has
# another ID). Sets the fields and the member they imply.
load_record() {
  [ -e "$CREATED" ] || die "nothing recorded in $CREATED; run gcp first"
  check_record
  local k
  for k in setup issuer subject grant tag expiry; do
    [ -n "$(recorded "$k")" ] || die "$CREATED lacks $k; check by hand what it lists"
  done
  setup="$(recorded setup)"
  [ "$setup" = "$1/$2/$3/$4" ] || die "$CREATED records $setup, not $1/$2/$3/$4"
  r_issuer="$(recorded issuer)" r_grant="$(recorded grant)" tag="$(recorded tag)"
  expiry="$(recorded expiry)" complete="$(recorded complete)"
  check "recorded tag" "$tag" 'latch-live-[0-9a-f]{12}'
  check "recorded grant" "$r_grant" "$GRANT_RE"
  check "recorded expiry" "$expiry" '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z'
  snap="$(snapshot)"
  url="$(field "$snap" issuer)"
  [ "$url" = "$r_issuer" ] || die "the issuer is $url now, not $r_issuer as recorded"
  sub="$(subject "$snap")"
  [ "$sub" = "$(recorded subject)" ] || die "the issuer's subject is $sub now, not $(recorded subject) as recorded"
  number="$(project_number "$1")"
  member="$(principal "$number" "$2" "$sub$r_grant")"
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
    check_site "$2" "$LATCH_HOME" "$HOME/.latch" "$everyday_home"
    if snap="$(snapshot 2>/dev/null)"; then
      [ "$(field "$snap" issuer)" = "$1" ] || die "this home's issuer is $(field "$snap" issuer), not $1"
    else
      "$LATCH" oidc init --issuer "$1" --key "$KEY"
    fi
    "$LATCH" oidc publish --out "$2"
    # Again now that it exists, so its identity and contents can be compared.
    check_site "$2" "$LATCH_HOME" "$HOME/.latch" "$everyday_home"
    snapshot | tee -a "$LOG"
    echo "upload $2 so that $1/.well-known/openid-configuration is served, then: $0 activate"
    ;;
  activate)
    snap="$(snapshot)"
    url="$(field "$snap" issuer)"
    curl -fsS --max-time 30 "$url/.well-known/openid-configuration" >/dev/null \
      || die "$url/.well-known/openid-configuration is not reachable yet"
    "$LATCH" oidc rotate --activate | tee -a "$LOG"
    ;;
  gcp)
    [ $# -eq 4 ] || usage
    check_names "$@"
    project="$1" pool="$2" provider="$3" bucket="$4"
    [ ! -e "$CREATED" ] || die "$CREATED records a setup already; run cleanup first"
    snap="$(snapshot)"
    url="$(field "$snap" issuer)"
    sub="$(subject "$snap")"
    check issuer "$url" 'https://[A-Za-z0-9.:/_-]+'
    check subject "$sub" '[a-z0-9]+:[A-Za-z0-9._-]+:grant:'
    [ -n "$(awk '$1 == "key" && $3 == "active"' <<<"$snap")" ] \
      || die "the issuer has no active key; run issuer and activate first"
    [ -z "$(awk -v g="$GRANT" '$1 == "grant" && $2 "" == g ""' <<<"$snap")" ] \
      || die "grant $GRANT is in use or retired already; set GRANT to a new name"
    [ "${#sub}" -le $((127 - ${#GRANT})) ] \
      || die "subject $sub$GRANT is over Google's 127-byte limit; pick a shorter GRANT"
    ubla="$(gcloud storage buckets describe "gs://$bucket" --format=json | python3 -c '
import json, sys
b = json.load(sys.stdin)
on = b.get("uniform_bucket_level_access")
if on is None:
    on = b.get("iamConfiguration", {}).get("uniformBucketLevelAccess", {}).get("enabled")
print("yes" if on is True else "no")')" || exit 1
    [ "$ubla" = yes ] || die "gs://$bucket needs uniform bucket-level access; federated principals get nothing without it"
    number="$(project_number "$project")"
    member="$(principal "$number" "$pool" "$sub$GRANT")"
    tag="latch-live-$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
    expiry="$(python3 -c 'import datetime as d; print((d.datetime.now(d.timezone.utc) + d.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
    rec setup "$project/$pool/$provider/$bucket"
    rec issuer "$url"
    rec subject "$sub"
    rec grant "$GRANT"
    rec tag "$tag"
    rec expiry "$expiry"
    pool_state="$(state pool "$project" "$pool")" || die "could not list pools in $project; run cleanup"
    if [ "$pool_state" = absent ]; then
      gcloud iam workload-identity-pools create "$pool" --project "$project" \
        --location global --display-name "$tag" \
        || die "could not create pool $pool; run cleanup"
      log "created pool $pool in $project"
    else
      log "pool $pool exists already; other providers in it share latch's subjects"
    fi
    gcloud iam workload-identity-pools providers create-oidc "$provider" --project "$project" \
      --location global --workload-identity-pool "$pool" --issuer-uri "$url" \
      --display-name "$tag" --attribute-mapping google.subject=assertion.sub \
      || die "could not create provider $provider; run cleanup"
    gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member "$member" \
      --role "$ROLE" --condition "$(condition "$tag" "$expiry")" >/dev/null \
      || die "could not add the binding; run cleanup"
    rec complete yes
    log "created provider $provider for $url; $member has $ROLE on gs://$bucket until $expiry"
    echo "IAM changes can take a few minutes to apply; wait before: $0 smoke"
    ;;
  smoke)
    [ $# -eq 5 ] || usage
    check_names "$1" "$2" "$3" "$4"
    check object "$5" '[A-Za-z0-9._-]+'
    project="$1" pool="$2" provider="$3" bucket="$4" object="$5"
    # Only against a complete setup by `gcp`, with its grant: the first run
    # ties the grant name to this audience for good.
    load_record "$project" "$pool" "$provider" "$bucket"
    [ "$complete" = yes ] || die "gcp did not finish; run cleanup, then gcp again"
    [ "$r_grant" = "$GRANT" ] || die "gcp set up grant $r_grant, not $GRANT"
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
    # shellcheck disable=SC2016 # expanded by the inner sh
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
    [ "$first" = "200 0" ] || die "expected a complete 200 before revoke, got '$first' (IAM changes can take a few minutes)"
    # latch refuses a revoked lease itself; Google is never asked. A request
    # after the revoke finds no lease (401); one caught in flight, 403.
    case "$after" in
      "401 0") expect="invalid, expired, or revoked lease" ;;
      "403 0") expect="lease revoked" ;;
      *) expect="" ;;
    esac
    if [ -z "$expect" ] || ! grep -qF "$expect" "$work/after.body"; then
      die "expected latch to refuse the revoked lease after revoke, got '$after'"
    fi
    [ "$agent_rc" = 0 ] || die "the agent exited $agent_rc"
    echo "pass"
    ;;
  cleanup)
    [ $# -eq 4 ] || usage
    check_names "$@"
    load_record "$@"
    # Each part is removed only while it carries the tag; a part made by
    # anyone else is left. A failed lookup stops here and keeps the record.
    found="$(binding_state "$4" "$member" "$tag")" || die "could not read the policy of gs://$4; nothing more removed"
    case "$found" in
      has | absent) ;;
      *) die "the binding tagged $tag on gs://$4 holds ${found#other }, not $member; check it by hand" ;;
    esac
    if [ "$found" = has ]; then
      gcloud storage buckets remove-iam-policy-binding "gs://$4" --member "$member" \
        --role "$ROLE" --condition "$(condition "$tag" "$expiry")" >/dev/null
      log "removed $ROLE for $member on gs://$4 (condition $tag)"
    else
      log "no binding tagged $tag on gs://$4"
    fi
    found="$(state provider "$1" "$2" "$3")" || die "could not list the providers of pool $2; nothing more removed"
    if [ "$found" = "has $tag" ]; then
      gcloud iam workload-identity-pools providers delete "$3" --project "$1" \
        --location global --workload-identity-pool "$2" --quiet
      log "removed provider $3"
    elif [ "$found" = absent ]; then
      log "no provider $3"
    else
      log "provider $3 was not made by this script ($found); left in place"
    fi
    found="$(state pool "$1" "$2")" || die "could not list pools in $1; record kept"
    if [ "$found" = "has $tag" ]; then
      log "pool $2 was created here; delete it with: gcloud iam workload-identity-pools delete $2 --project $1 --location global"
    else
      log "pool $2 was not created here and stays ($found)"
    fi
    if [ "$complete" = yes ]; then
      rm -f "$CREATED"
    else
      # A create whose answer was lost may still land.
      log "gcp did not finish, so a create may still land: run cleanup again in a few minutes, and delete $CREATED once nothing tagged $tag is left"
    fi
    ;;
  *) usage ;;
esac
