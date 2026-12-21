#!/usr/bin/env bash
# Live checks for OIDC upstream (lane A) against real AWS. Run by hand; CI
# never runs this. It uses its own latch home ($OIDC_LIVE_HOME, default
# ~/.latch-oidc-live; LATCH_HOME is ignored), so your everyday latch state
# is untouched. latch itself never calls IAM: the `iam` step runs the aws
# CLI with your own admin credentials.
#
#   1. issuer   <https-issuer-url> <site-dir>    create the issuer, write its files
#      (upload <site-dir> so <url>/.well-known/openid-configuration is served)
#   2. activate                                  start signing once the files are live
#   3. iam      <role-name> <bucket> <prefix>     provider, role and read-only policy
#   4. smoke    <role-arn> <bucket> <region> <key>  read via latch run, revoke, read again
#   5. cleanup  <role-name>                       delete the role (provider kept)
#
# On a Mac the issuer key is created in the Secure Enclave; allow it once if
# macOS asks. Results are appended to <home>/oidc-live.log.
set -euo pipefail

LATCH_HOME="${OIDC_LIVE_HOME:-$HOME/.latch-oidc-live}"
export LATCH_HOME
LATCH="${LATCH:-latch}"
GRANT="${GRANT:-s3-smoke}"
KEY="${KEY:-auto}"
LOG="$LATCH_HOME/oidc-live.log"

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG"; }
die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
issuer_url() { "$LATCH" oidc status | awk '$1 == "issuer" { print $2 }'; }

cmd="${1:-}"
[ $# -gt 0 ] && shift
case "$cmd" in
  issuer | activate | iam | smoke | cleanup)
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
  iam)
    [ $# -eq 3 ] || usage
    role="$1" bucket="$2" prefix="$3"
    url="$(issuer_url)"
    host="${url#https://}"
    account="$(aws sts get-caller-identity --query Account --output text)"
    provider="arn:aws:iam::$account:oidc-provider/$host"
    if ! aws iam get-open-id-connect-provider --open-id-connect-provider-arn "$provider" >/dev/null 2>&1; then
      aws iam create-open-id-connect-provider --url "$url" --client-id-list sts.amazonaws.com >/dev/null
      log "created OIDC provider $provider"
    fi
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    "$LATCH" oidc trust aws --role "arn:aws:iam::$account:role/$role" --grant "$GRANT" >"$work/trust.json"
    aws iam create-role --role-name "$role" --assume-role-policy-document "file://$work/trust.json" >/dev/null
    printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/%s*"}]}' \
      "$bucket" "$prefix" >"$work/read.json"
    aws iam put-role-policy --role-name "$role" --policy-name latch-oidc-smoke-read \
      --policy-document "file://$work/read.json"
    log "created role arn:aws:iam::$account:role/$role for grant $GRANT (s3:GetObject on $bucket/$prefix*)"
    ;;
  smoke)
    [ $# -eq 4 ] || usage
    role_arn="$1" bucket="$2" region="$3" key="$4"
    for v in AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE \
      AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN; do
      unset "$v"
    done
    [ ! -e "$HOME/.aws/credentials" ] || echo "note: ~/.aws/credentials exists; latch does not read it"
    # Only this script's own config is replaced, and only a daemon it starts is stopped.
    marker="# written by oidc-aws.sh"
    cfg="$LATCH_HOME/config.toml"
    if [ -e "$cfg" ] && [ "$(head -n 1 "$cfg")" != "$marker" ]; then
      die "$cfg was not written by this script; use another OIDC_LIVE_HOME"
    fi
    [ ! -e "$LATCH_HOME/data.sock" ] \
      || die "a latch daemon may be running in $LATCH_HOME; stop it with LATCH_HOME=$LATCH_HOME $LATCH up --stop"
    cat >"$cfg" <<TOML
$marker
[routes.s3]
kind = "http"
url = "https://$bucket.s3.$region.amazonaws.com"

[oidc_exchange.s3]
provider = "aws"
audience = "sts.amazonaws.com"
grant = "$GRANT"
role_arn = "$role_arn"
region = "$region"
TOML
    work="$(mktemp -d)"
    trap '"$LATCH" up --stop >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
    "$LATCH" up
    # latch run clears the agent's environment, so the paths are written in.
    agent="get() { curl -s -o /dev/null -w '%{http_code}' \"\$S3_BASE_URL/$key\" > '$work/'\$1; }
get first; touch '$work/ready'
n=0; while [ ! -f '$work/go' ] && [ \$n -lt 600 ]; do sleep 0.1; n=\$((n + 1)); done
get after"
    "$LATCH" run --route s3 -- /bin/sh -c "$agent" &
    pid=$!
    n=0
    while [ ! -f "$work/ready" ] && [ $n -lt 300 ]; do sleep 0.1; n=$((n + 1)); done
    first="$(cat "$work/first" 2>/dev/null || echo none)"
    "$LATCH" revoke s3
    touch "$work/go"
    wait "$pid" || true
    after="$(cat "$work/after" 2>/dev/null || echo none)"
    log "smoke $bucket/$key in $region: before revoke $first, after revoke $after"
    [ "$first" = 200 ] || die "expected 200 before revoke, got $first"
    case "$after" in 4*) ;; *) die "expected 4xx after revoke, got $after" ;; esac
    echo "pass"
    ;;
  cleanup)
    [ $# -eq 1 ] || usage
    aws iam delete-role-policy --role-name "$1" --policy-name latch-oidc-smoke-read || true
    aws iam delete-role --role-name "$1"
    log "deleted role $1; the OIDC provider stays until you delete it"
    ;;
  *) usage ;;
esac
