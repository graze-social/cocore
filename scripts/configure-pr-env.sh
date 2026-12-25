#!/usr/bin/env bash
# Configure a Railway per-PR preview environment so it self-references.
#
# Railway clones each PR environment (`cocore-pr-<N>`) from `production`, which
# uses custom domains (console.cocore.dev / cocore.dev). So a fresh clone points
# its public URLs + service DID at PROD and is missing the new-code gating vars
# (COCORE_APPVIEW_DID, COCORE_ADVISOR_URL, the internal secret, the AppView's
# OAuth key). We can't fix this by converting production to ${{ RAILWAY_* }}
# reference variables — that would break prod's custom domains. Instead this
# script rewrites the PR env's vars to its OWN deterministic Railway domains
# (`<service>-cocore-pr-<N>.up.railway.app`) and copies/fills the shared
# secrets, then redeploys. Idempotent — safe to re-run on every push.
#
# It also REMOVES the exchange's own credentials from the clone (see "exchange
# credentials" below): a preview must never be able to act as the exchange.
# And it removes the advisor's signing credentials (see "advisor credentials"),
# so a preview's advisor cannot countersign as the brokerage it was cloned
# from, and does not finish until that advisor says it holds no such key.
#
# Usage:
#   ./scripts/configure-pr-env.sh <pr-number>
#   PR_NUMBER=26 ./scripts/configure-pr-env.sh
#
# Auth: uses the ambient Railway login (your CLI session locally, or
# RAILWAY_API_TOKEN in CI). Needs access to the project's PR environments.

set -euo pipefail

PR="${1:-${PR_NUMBER:-}}"
[[ -n "$PR" ]] || { echo "usage: $0 <pr-number>" >&2; exit 2; }
# Digits only, so the environment below is always `cocore-pr-<N>` and this
# script can never be pointed at a long-lived environment.
[[ "$PR" =~ ^[0-9]+$ ]] || { echo "ERROR: PR number must be digits only, got '$PR'" >&2; exit 2; }

ENV="cocore-pr-$PR"

# Railway dashboard service names (CLI `--service` is case-sensitive).
CLIENT_SERVICE="${RAILWAY_CLIENT_SERVICE:-Client}"
SERVICES_SERVICE="${RAILWAY_SERVICES_SERVICE:-AppView}"
ADVISOR_SERVICE="${RAILWAY_ADVISOR_SERVICE:-Advisor}"

CONSOLE_URL="https://client-$ENV.up.railway.app"
ADVISOR_URL="https://advisor-$ENV.up.railway.app" # HTTP base (server-side /providers, /jobs)
SERVICES_DID="did:web:services-$ENV.up.railway.app"

# Project the PR envs live in. Passed explicitly on every railway call so this
# works with no linked project (CI, where only a token is present). Override
# with RAILWAY_PROJECT_ID.
PROJECT="${RAILWAY_PROJECT_ID:-a46692ef-f462-4801-9a64-0af69ea7143d}"

note() { printf '  %s\n' "$*"; }
bold() { printf '\033[1m%s\033[0m\n' "$*"; }

# Read one variable for a service. Railway's stderr is left visible (so auth /
# project-context errors surface in CI logs) and non-JSON/empty output is
# tolerated — the explicit checks below turn an empty result into a clear error.
get() {
  railway variables --project "$PROJECT" --service "$1" --environment "$ENV" --json \
    | python3 -c "import sys,json
try: print(json.load(sys.stdin).get('$2') or '')
except Exception: pass"
}

bold "==> configuring $ENV"

# Credentials a preview must not hold. The clone starts with every variable
# the original has. Two sets of them let a process act as something a preview
# is not, so both are deleted from the preview, on every run.
#
# Exchange credentials: the three that let a process write to the exchange's
# repo and sign as the exchange. The services process separately refuses to
# use them outside the exchange's publish environment
# (infra/services/src/exchange-authority.ts); deleting them here also covers a
# branch whose code predates that check.
EXCHANGE_CREDENTIALS=(
  COCORE_EXCHANGE_APP_PASSWORD
  COCORE_EXCHANGE_API_KEY
  COCORE_EXCHANGE_PRIVATE_KEY_JWK
)
# Advisor credentials: the brokerage signing key and the push-notification
# signing key. With the first, and the advisor DID the clone inherits along
# with it, a preview's advisor countersigns every dispatch as the brokerage it
# was cloned from, and a verifier that trusts that brokerage accepts the
# result. Nothing in the advisor's code holds these back, so this script is
# the only thing that does. Without them a preview's advisor runs as it does
# with neither configured: no countersignature, no code-identity challenge,
# and work brokered through a preview is best-effort only.
ADVISOR_CREDENTIALS=(
  COCORE_BROKERAGE_SIGNING_KEY_PEM
  APNS_AUTH_KEY
)

# Names (never values) of the non-empty variables on a service.
var_names() {
  railway variables --project "$PROJECT" --service "$1" --environment "$ENV" --json \
    | python3 -c "import sys,json
for k, v in json.load(sys.stdin).items():
    if v: print(k)"
}

# scrub <service> <name>...
#
# Delete whichever of the named variables are set on one service of this
# preview. Leaves REMOVED=1 if it deleted any, else REMOVED=0.
#
# This must not fail open: if the variables cannot be listed, or a delete does
# not take, stop with an error instead of carrying on with them in place.
scrub() {
  local service="$1"
  shift
  local names key
  REMOVED=0
  names="$(var_names "$service")" || {
    echo "ERROR: could not list $service variables in $ENV; not continuing with credentials possibly in place" >&2
    exit 1
  }
  for key in "$@"; do
    if grep -qx "$key" <<<"$names"; then
      railway variable delete "$key" --project "$PROJECT" --service "$service" --environment "$ENV" >/dev/null
      note "removed $key from $service"
      REMOVED=1
    fi
  done
  if [[ "$REMOVED" == "1" ]]; then
    names="$(var_names "$service")" || {
      echo "ERROR: could not re-list $service variables in $ENV" >&2
      exit 1
    }
    for key in "$@"; do
      if grep -qx "$key" <<<"$names"; then
        echo "ERROR: $key is still set on $service in $ENV after delete" >&2
        exit 1
      fi
    done
  fi
}

# confirm_preview_clean
#
# Removing what is listed is not the end, because the first look can come too
# early. A new preview's variables are filled in a moment after the preview
# appears, and this script can start before that. It then lists a service that
# has nothing to remove, and the credentials arrive afterwards. The end is the
# preview's own advisor saying it has no brokerage key.
#
# Each round removes anything that has appeared on either service, then asks
# the advisor for its DID document. An advisor without the key answers that
# route "no brokerage authority configured"; one with the key serves the
# document. Only the advisor's own answer counts: an address with nothing
# behind it yet is not a "no". A running advisor was deployed from the
# preview's finished copy, so once it answers, a look at the variables is a
# look at all of them.
#
#   - It serves a document: the running process holds the key. Redeploy it.
#   - Something was removed this round: a process may have started with it.
#     Redeploy.
#   - It says it has no key and this round removed nothing: done.
#
# A redeploy is refused while another deployment is in flight, so a refused
# one is tried again next round. After one is accepted the old process keeps
# answering until the new one is up; that answer does not start another for
# CONFIRM_REDEPLOY_WAIT rounds.
#
# This fails closed too: a preview that cannot be confirmed within
# CONFIRM_MAX_TRIES rounds is an error.
CONFIRM_INTERVAL_S="${CONFIRM_INTERVAL_S:-10}"
CONFIRM_MAX_TRIES="${CONFIRM_MAX_TRIES:-48}"
CONFIRM_REDEPLOY_WAIT="${CONFIRM_REDEPLOY_WAIT:-12}"
confirm_preview_clean() {
  local try=0 changed answer redeploy=0 wait=0
  while ((try < CONFIRM_MAX_TRIES)); do
    ((try == 0)) || sleep "$CONFIRM_INTERVAL_S"
    try=$((try + 1))
    changed=0

    scrub "$SERVICES_SERVICE" "${EXCHANGE_CREDENTIALS[@]}"
    if [[ "$REMOVED" == "1" ]]; then
      changed=1
      railway redeploy --project "$PROJECT" --service "$SERVICES_SERVICE" --environment "$ENV" --yes >/dev/null 2>&1 \
        || echo "WARN: $SERVICES_SERVICE redeploy failed; it applies on the next deploy" >&2
    fi
    scrub "$ADVISOR_SERVICE" "${ADVISOR_CREDENTIALS[@]}"
    if [[ "$REMOVED" == "1" ]]; then
      changed=1
      redeploy=1
    fi

    answer="$(curl -sS --max-time 10 "$ADVISOR_URL/.well-known/did.json" 2>/dev/null || true)"
    if grep -q '"verificationMethod"' <<<"$answer"; then
      if ((wait > 0)); then wait=$((wait - 1)); else redeploy=1; fi
    fi

    if [[ "$redeploy" == "1" ]]; then
      if railway redeploy --project "$PROJECT" --service "$ADVISOR_SERVICE" --environment "$ENV" --yes >/dev/null 2>&1; then
        note "$ADVISOR_SERVICE redeploying without its signing credentials"
        redeploy=0
        wait="$CONFIRM_REDEPLOY_WAIT"
      fi
      continue
    fi
    if [[ "$changed" == "0" ]] && grep -q 'no brokerage authority configured' <<<"$answer"; then
      note "$ADVISOR_SERVICE confirms it holds no brokerage key"
      return 0
    fi
  done
  echo "ERROR: could not confirm that $ADVISOR_SERVICE in $ENV runs without the brokerage key after $try rounds" >&2
  exit 1
}

# The first look. It is enough for a preview that has been running a while;
# confirm_preview_clean, before this script exits either way, covers a new one.
scrub "$SERVICES_SERVICE" "${EXCHANGE_CREDENTIALS[@]}"
SCRUBBED="$REMOVED"
scrub "$ADVISOR_SERVICE" "${ADVISOR_CREDENTIALS[@]}"

# Idempotency guard: if AppView already targets its own DID, this env is
# configured — skip (no var writes, no redeploy). Lets the CI workflow run on
# every push harmlessly; it only acts on a freshly cloned env. Override with
# FORCE=1 to reconfigure regardless. An env that just had exchange credentials
# removed is NOT skipped: it needs the redeploy below for that to take effect.
if [[ "${FORCE:-0}" != "1" && "$SCRUBBED" != "1" && "$(get "$SERVICES_SERVICE" COCORE_APPVIEW_DID)" == "$SERVICES_DID" ]]; then
  bold "==> $ENV already configured ($SERVICES_SERVICE COCORE_APPVIEW_DID == $SERVICES_DID) — nothing to set"
  confirm_preview_clean
  exit 0
fi

# Shared secrets that must be IDENTICAL across Client + AppView in this env.
# The AppView OAuth key is cloned from prod (present on Client); copy it to
# AppView. The internal secret isn't cloned — reuse Client's if it has one,
# else mint a fresh one for this env.
KEY="$(get "$CLIENT_SERVICE" ATPROTO_PRIVATE_KEY_JWK)"
if [[ -z "$KEY" ]]; then
  # Railway's env clone does not reliably carry the (sealed) OAuth key over, so
  # a fresh PR-env clone can land without it. Mint one for THIS env instead of
  # hard-failing — same self-heal pattern as COCORE_INTERNAL_SECRET below. A
  # preview env is isolated + ephemeral, so a per-env OAuth client key is
  # self-consistent: the console publishes its own matching jwks.json, and we
  # set the identical key on BOTH Client and AppView (so the OAuth restorer's
  # keyset matches the minting client). Production is untouched.
  note "$CLIENT_SERVICE has no ATPROTO_PRIVATE_KEY_JWK (clone incomplete) — minting one for $ENV"
  KEY="$(bash "$(dirname "$0")/generate-atproto-jwk.sh")"
  [[ -n "$KEY" ]] || { echo "ERROR: failed to mint ATPROTO_PRIVATE_KEY_JWK for $ENV" >&2; exit 1; }
fi
SECRET="$(get "$CLIENT_SERVICE" COCORE_INTERNAL_SECRET)"
[[ -n "$SECRET" ]] || SECRET="$(get "$SERVICES_SERVICE" COCORE_INTERNAL_SECRET)"
[[ -n "$SECRET" ]] || SECRET="$(openssl rand -hex 32)"
note "secrets resolved (OAuth key + internal secret)"

# Client: own public URLs + the AppView DID it service-auths against. Also
# (re)assert the OAuth key so a freshly-minted one lands on the Client too —
# idempotent when the clone already carried it.
railway variables --project "$PROJECT" --service "$CLIENT_SERVICE" --environment "$ENV" --skip-deploys \
  --set "ATPROTO_PRIVATE_KEY_JWK=$KEY" \
  --set "COCORE_ADVISOR_URL=$ADVISOR_URL" \
  --set "COCORE_APPVIEW_DID=$SERVICES_DID" \
  --set "COCORE_APPVIEW_INTERNAL_URL=http://services.railway.internal:8081" \
  --set "COCORE_INTERNAL_SECRET=$SECRET" \
  --set "CONSOLE_PUBLIC_URL=$CONSOLE_URL" \
  --set "PUBLIC_URL=$CONSOLE_URL" \
  --set "BETTER_AUTH_URL=$CONSOLE_URL" >/dev/null
note "$CLIENT_SERVICE vars set"

#  (AppView): own DID, the Client it points back at, OAuth key, advisor.
railway variables --project "$PROJECT" --service "$SERVICES_SERVICE" --environment "$ENV" --skip-deploys \
  --set "ATPROTO_BASE_URL=$CONSOLE_URL" \
  --set "ATPROTO_PRIVATE_KEY_JWK=$KEY" \
  --set "COCORE_ACCOUNT_DB=/data/account.db" \
  --set "COCORE_ADVISOR_URL=$ADVISOR_URL" \
  --set "COCORE_APPVIEW_DID=$SERVICES_DID" \
  --set "COCORE_INTERNAL_SECRET=$SECRET" \
  --set "CONSOLE_PUBLIC_URL=$CONSOLE_URL" >/dev/null
note "$SERVICES_SERVICE vars set"

# Redeploy both so the new vars take effect.
railway redeploy --project "$PROJECT" --service "$SERVICES_SERVICE" --environment "$ENV" --yes >/dev/null \
  || echo "WARN: $SERVICES_SERVICE redeploy failed; new vars apply on the next deploy" >&2
railway redeploy --project "$PROJECT" --service "$CLIENT_SERVICE" --environment "$ENV" --yes >/dev/null \
  || echo "WARN: $CLIENT_SERVICE redeploy failed; new vars apply on the next deploy" >&2
confirm_preview_clean
bold "==> $ENV configured + redeploying"
note "client:   $CONSOLE_URL"
note "advisor:  $ADVISOR_URL"
note "appview:  $SERVICES_DID"
