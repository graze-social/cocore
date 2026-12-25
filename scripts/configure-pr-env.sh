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
# so a preview's advisor cannot countersign as the brokerage it was cloned from.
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

# Exchange credentials. The clone starts with every variable production has,
# including the three that let a process write to the exchange's repo and sign
# as the exchange. Delete them from the preview before anything else, on every
# run. The services process separately refuses to use them outside the
# exchange's publish environment (infra/services/src/exchange-authority.ts);
# deleting them here also covers a branch whose code predates that check.
#
# This must not fail open: if the variables cannot be listed, or a delete does
# not take, stop with an error instead of carrying on with them in place.
EXCHANGE_CREDENTIALS=(
  COCORE_EXCHANGE_APP_PASSWORD
  COCORE_EXCHANGE_API_KEY
  COCORE_EXCHANGE_PRIVATE_KEY_JWK
)

# Names (never values) of the non-empty variables on the services service.
services_var_names() {
  railway variables --project "$PROJECT" --service "$SERVICES_SERVICE" --environment "$ENV" --json \
    | python3 -c "import sys,json
for k, v in json.load(sys.stdin).items():
    if v: print(k)"
}

NAMES="$(services_var_names)" || {
  echo "ERROR: could not list $SERVICES_SERVICE variables in $ENV; not continuing with exchange credentials possibly in place" >&2
  exit 1
}
SCRUBBED=0
for key in "${EXCHANGE_CREDENTIALS[@]}"; do
  if grep -qx "$key" <<<"$NAMES"; then
    railway variable delete "$key" --project "$PROJECT" --service "$SERVICES_SERVICE" --environment "$ENV" >/dev/null
    note "removed $key from $SERVICES_SERVICE"
    SCRUBBED=1
  fi
done
if [[ "$SCRUBBED" == "1" ]]; then
  NAMES="$(services_var_names)" || { echo "ERROR: could not re-list $SERVICES_SERVICE variables in $ENV" >&2; exit 1; }
  for key in "${EXCHANGE_CREDENTIALS[@]}"; do
    if grep -qx "$key" <<<"$NAMES"; then
      echo "ERROR: $key is still set on $SERVICES_SERVICE in $ENV after delete" >&2
      exit 1
    fi
  done
fi

# Advisor credentials. The clone's advisor also starts with what the original's
# advisor holds: the brokerage signing key and the push-notification signing
# key. With the first, and the advisor DID the clone inherits along with it, a
# preview's advisor countersigns every dispatch as the brokerage it was cloned
# from, and a verifier that trusts that brokerage accepts the result. A preview
# runs a pull request's code, so it must hold neither. Delete both on every
# run, then redeploy the advisor so the running process stops holding them.
#
# Without them a preview's advisor runs as it does with neither configured: it
# attaches no countersignature and sends no code-identity challenge, so work
# brokered through a preview is best-effort only.
#
# Fails closed, like the exchange credentials above: a list that cannot be
# read, a delete that does not take, or a redeploy that does not start is an
# error, not a warning.
ADVISOR_CREDENTIALS=(
  COCORE_BROKERAGE_SIGNING_KEY_PEM
  APNS_AUTH_KEY
)

# Names (never values) of the non-empty variables on the advisor service.
advisor_var_names() {
  railway variables --project "$PROJECT" --service "$ADVISOR_SERVICE" --environment "$ENV" --json \
    | python3 -c "import sys,json
for k, v in json.load(sys.stdin).items():
    if v: print(k)"
}

ADVISOR_NAMES="$(advisor_var_names)" || {
  echo "ERROR: could not list $ADVISOR_SERVICE variables in $ENV; not continuing with advisor credentials possibly in place" >&2
  exit 1
}
ADVISOR_SCRUBBED=0
for key in "${ADVISOR_CREDENTIALS[@]}"; do
  if grep -qx "$key" <<<"$ADVISOR_NAMES"; then
    railway variable delete "$key" --project "$PROJECT" --service "$ADVISOR_SERVICE" --environment "$ENV" >/dev/null
    note "removed $key from $ADVISOR_SERVICE"
    ADVISOR_SCRUBBED=1
  fi
done
if [[ "$ADVISOR_SCRUBBED" == "1" ]]; then
  ADVISOR_NAMES="$(advisor_var_names)" || { echo "ERROR: could not re-list $ADVISOR_SERVICE variables in $ENV" >&2; exit 1; }
  for key in "${ADVISOR_CREDENTIALS[@]}"; do
    if grep -qx "$key" <<<"$ADVISOR_NAMES"; then
      echo "ERROR: $key is still set on $ADVISOR_SERVICE in $ENV after delete" >&2
      exit 1
    fi
  done
  # Not left to the redeploys at the end: those are skipped for an environment
  # that is already configured, and they do not cover the advisor.
  railway redeploy --project "$PROJECT" --service "$ADVISOR_SERVICE" --environment "$ENV" --yes >/dev/null || {
    echo "ERROR: $ADVISOR_SERVICE redeploy failed in $ENV; its running process still holds the removed credentials" >&2
    exit 1
  }
  note "$ADVISOR_SERVICE redeploying without them"
fi

# Idempotency guard: if AppView already targets its own DID, this env is
# configured — skip (no var writes, no redeploy). Lets the CI workflow run on
# every push harmlessly; it only acts on a freshly cloned env. Override with
# FORCE=1 to reconfigure regardless. An env that just had exchange credentials
# removed is NOT skipped: it needs the redeploy below for that to take effect.
if [[ "${FORCE:-0}" != "1" && "$SCRUBBED" != "1" && "$(get "$SERVICES_SERVICE" COCORE_APPVIEW_DID)" == "$SERVICES_DID" ]]; then
  bold "==> $ENV already configured ($SERVICES_SERVICE COCORE_APPVIEW_DID == $SERVICES_DID) — nothing to do"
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
bold "==> $ENV configured + redeploying"
note "client:   $CONSOLE_URL"
note "advisor:  $ADVISOR_URL"
note "appview:  $SERVICES_DID"
