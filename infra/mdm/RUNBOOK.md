# Secure Mode production cutover — runbook (2026-06-21)

Goal: make the guided **Secure Mode** wizard work end-to-end through the
console coordinator against the live `cocore-step-ca` + `cocore-nanomdm`
services, so an enrolling Mac earns `trustLevel: hardware-attested`.

The **code half is done** (this branch): the coordinator now mints a real
per-device SCEP+MDM+ACME enrollment profile, the wizard's HTTP-400 bug is
fixed (enrollmentId is returned in the JSON body), and there's a durable
chain store + an authenticated ingest endpoint for step-ca to post the
captured Apple x5c chain. What remains is **infra** — and the Railway API
token in `~/.zshenv` is **read-only**, so these steps are done by hand in
the Railway dashboard / with the `step` CLI. Nothing here transits a tool
call (secrets stay on your machine + the dashboard).

## Current live state (verified 2026-06-21)

- `cocore-step-ca` (`4de1dff8-…`) — UP, ACME `cocore-attest` serving via
  TCP proxy `reseau.proxy.rlwy.net:43462`. Root `6d7bcfec…` (still the
  2026-06-20 root). **EPHEMERAL** — volume `cocore-step-ca-volume`
  (`4ccbbb4b-…`) is detached (`serviceId: null`).
- `cocore-nanomdm` (`277e36ce-…`) — UP at
  `cocore-nanomdm-production.up.railway.app`, auth working. **EPHEMERAL** —
  no volume; push cert lives in file storage and dies on redeploy.
- `Client` (console, `e8f485a3-…`) — has the `/data` volume, so the new
  chain store persists for free.

> ⚠️ Re-initialising step-ca changes its **root fingerprint**, which
> breaks NanoMDM's baked `-ca` _and_ any Mac already trusting the old
> root. Do steps 1→2→3 as one sequence, then enroll. Don't redeploy
> step-ca after step 1.

---

## Step 1 — Persist step-ca (with SCEP + the attest webhook at boot)

1. **Attach the volume.** Railway → `cocore-step-ca` → Settings → Volumes →
   attach `cocore-step-ca-volume` at `/home/step`.
2. **Init-once env** (Variables): keep `RAILWAY_RUN_UID=0`,
   `DOCKER_STEPCA_INIT_REMOTE_MANAGEMENT=true`, and
   `DOCKER_STEPCA_INIT_DNS_NAMES=reseau.proxy.rlwy.net`. Redeploy → step-ca
   inits **into the volume** (now durable). This mints a **new root** —
   that's expected; capture it next.
3. **Capture the new root + intermediate:**
   ```sh
   curl -sk https://reseau.proxy.rlwy.net:43462/roots.pem  > ~/cocore-mdm/stepca-root.pem
   # intermediate is in ~/cocore-mdm/stepca-client after bootstrap, or:
   STEPPATH=~/cocore-mdm/stepca-client step ca bootstrap \
     --ca-url https://reseau.proxy.rlwy.net:43462 \
     --fingerprint <new-fingerprint-from-roots.pem> --force
   ```
4. **Re-add the provisioners so they exist AT BOOT** (the `/scep` route
   only mounts for provisioners present at boot — that was the blocker):
   ```sh
   STEPPATH=~/cocore-mdm/stepca-client step ca provisioner add cocore-attest \
     --type ACME --challenge device-attest-01 --attestation-format apple \
     --admin-provisioner admin --admin-subject step \
     --password-file ~/cocore-mdm/stepca-password.txt
   STEPPATH=~/cocore-mdm/stepca-client step ca provisioner add cocore-scep \
     --type SCEP --challenge "$(cat ~/cocore-mdm/scep-challenge.txt)" \
     --encryption-algorithm-identifier 2 \
     --admin-provisioner admin --admin-subject step \
     --password-file ~/cocore-mdm/stepca-password.txt
   ```
   Because the CA is now persistent, these survive restarts and `/scep`
   mounts at boot. Verify:
   ```sh
   curl -sk https://reseau.proxy.rlwy.net:43462/acme/cocore-attest/directory   # 200 JSON
   curl -sk https://reseau.proxy.rlwy.net:43462/scep/cocore-scep?operation=GetCACaps  # 200
   ```
5. **Wire the attestation webhook** on the `cocore-attest` provisioner so a
   successful `device-attest-01` posts the captured Apple x5c chain to the
   console ingest endpoint:

   ```sh
   STEPPATH=~/cocore-mdm/stepca-client step ca provisioner webhook add cocore-attest \
     cocore-chain --url https://cocore.dev/api/agent/mdm/attestation-chain \
     --kind ENRICHING \
     --bearer-token "$COCORE_MDM_CHAIN_INGEST_KEY"
   ```

   The webhook body must be `{ "serial": "<permanent-identifier>", "chain":
["<b64-DER-leaf>", …] }` (leaf-first Apple x5c). **Validate the payload
   shape** against your step-ca version — if it doesn't surface the Apple
   x5c directly, use the fallback shim below.

   _Fallback if the webhook can't carry the x5c:_ a 20-line poller that
   reads the issued order's attestation off step-ca's admin API by
   permanent-identifier (= serial) and `POST`s it to the same ingest URL.
   The console side is already done; only the source differs.

---

## Step 2 — Persist NanoMDM

1. **Add a Postgres** plugin to the project; attach to `cocore-nanomdm`.
2. **Storage DSN** (Variables): switch the container args to
   `-storage pgsql -dsn "$DATABASE_URL"` (keep `RAILWAY_RUN_UID=0`,
   `[::]:9000` bind, target port 9000).
3. **Re-bake `-ca`** = the **new** step-ca root+intermediate bundle from
   step 1.3 (the `~/cocore-mdm/nanomdm-deploy/` image bakes `ca.pem`).
   `railway up` the updated image.
4. **Re-upload the push cert once** (now durable on Postgres):
   ```sh
   cat ~/cocore-mdm/apns_push.pem ~/cocore-mdm/push.key | \
     curl -T - -u "nanomdm:$(cat ~/cocore-mdm/nanomdm-api-key.txt)" \
     https://cocore-nanomdm-production.up.railway.app/v1/pushcert      # 200 + topic
   ```

---

## Step 3 — Set the console (Client) env

Railway → `Client` → Variables. Paste the secrets yourself (they never
touch a tool call). Values come from `~/cocore-mdm/`:

```
COCORE_MDM_SCEP_URL=https://reseau.proxy.rlwy.net:43462/scep/cocore-scep
COCORE_MDM_SCEP_NAME=cocore-scep
COCORE_MDM_SCEP_CHALLENGE=<~/cocore-mdm/scep-challenge.txt>
COCORE_MDM_SERVER_URL=https://cocore-nanomdm-production.up.railway.app/mdm
COCORE_MDM_CHECKIN_URL=https://cocore-nanomdm-production.up.railway.app/mdm
COCORE_MDM_TOPIC=com.apple.mgmt.External.7e4125e2-8e2b-4a0d-a148-23c33073bc61
COCORE_MDM_ROOT_CA_PEM=<full PEM of ~/cocore-mdm/stepca-root.pem (step 1.3)>
COCORE_MDM_INTERMEDIATE_CA_PEM=<step-ca intermediate PEM, optional>
COCORE_MDM_ACME_URL=https://reseau.proxy.rlwy.net:43462/acme/cocore-attest/directory
COCORE_NANOMDM_URL=https://cocore-nanomdm-production.up.railway.app
COCORE_NANOMDM_API_KEY=<~/cocore-mdm/nanomdm-api-key.txt>
COCORE_MDM_CHAIN_INGEST_KEY=<generate a fresh 32+ char secret; same value used in step 1.5>
```

Redeploy the console. (The `/data` volume already backs the new
`mdm_attestation_chains` table — no extra volume needed.)

---

## Step 4 — Smoke test (no Mac required for 4a–4b)

**4a. Coordinator is live (not 503).** With any valid agent API key:

```sh
curl -s -X POST https://cocore.dev/api/agent/mdm/enroll-profile \
  -H "Authorization: Bearer $COCORE_API_KEY" -H 'content-type: application/json' \
  -d '{"serial":"H2WHW38LQ6NV","udid":"00008103-001869192E20801E"}' | jq '{enrollmentId, signed, len: (.profile|length)}'
```

Expect a JSON envelope with `enrollmentId` + a base64 `profile`. Decode it
and confirm it carries `com.apple.security.scep`, `com.apple.mdm`
(AccessRights 3, SignMessage), and `com.apple.security.acme` (Attest) — and
**no** `com.apple.security.pkcs12`. A `503 {missing:[…]}` means an env key
from step 3 is unset.

**4b. push-attestation no longer 400s:**

```sh
curl -s -X POST https://cocore.dev/api/agent/mdm/push-attestation \
  -H "Authorization: Bearer $COCORE_API_KEY" -H 'content-type: application/json' \
  -d '{"serial":"H2WHW38LQ6NV"}' | jq .   # → {queued:true, status:"bundled"}
```

**4c. Full run on the M1 (`H2WHW38LQ6NV`).** Open co/core → Status →
Security → **Enable Secure Mode**. Install the profile (Touch ID). The Mac
SCEP-enrolls, checks into NanoMDM, and runs `device-attest-01` against
step-ca on install. step-ca's webhook posts the x5c → the wizard's
chain poll (`GET …/attestation-chain?serial=H2WHW38LQ6NV`) returns
`status:"captured"` → provider flips to **hardware-attested**.

Watch:

- NanoMDM logs: `Authenticate serial_number=H2WHW38LQ6NV` + `TokenUpdate`.
- step-ca logs: `challenge device-attest-01 status=valid`.
- `curl …/attestation-chain?serial=H2WHW38LQ6NV` (with the agent key) →
  `{status:"captured", chain:[…]}`.

---

## Division of labour

- ✅ **Code (this branch):** SCEP/MDM/ACME enrollment profile, fail-closed
  503, wizard-400 fix (JSON envelope), push tolerance, durable chain store
  - authenticated ingest endpoint, unit tests.
- ⏳ **Infra (you, dashboard / `step` CLI):** steps 1–3 above, plus the one
  judgment call in 1.5 (does your step-ca's webhook surface the Apple x5c,
  or do you need the poller shim?).
- 🔁 **No app release needed** for initial enrollment — the shipped 0.9.23
  wizard drives this once the server + infra are in place.

---

## Option-B: key-bound hardware-attested (DeviceInformation + DeviceAttestationNonce)

The ACME flow above proves _genuine Apple hardware_ but its attestation can't
**bind to the receipt-signing key**: the ACME path attests an OS-managed P-384
key (not our P-256 signer), and its freshness = `sha256(challenge token)` (step-ca
chosen). App Attest — which lets an app bind an arbitrary key via clientDataHash —
is **iOS-only** (`DCAppAttestService.isSupported` is false on macOS, confirmed on
M1/macOS 26.4.1). So neither earns `hardware-attested` for the P-256 receipt key
on a Mac.

**The fix (no App Attest, no forked step-ca): MDM `DeviceInformation`
attestation with a key-bound nonce.** Apple's security guide: for
DeviceInformation attestation, _the leaf's freshness code = the
`DeviceAttestationNonce` the MDM sends_. Set

```
DeviceAttestationNonce = sha256(agent P-256 publicKey)
```

→ the leaf's freshness OID (1.2.840.113635.100.8.11.1) commits to the signing
key → the shipped verifiers' option-B check (`freshness == sha256(publicKey)`,
in mda.rs / verify-provider.ts / verify.py, and AppView verifyReceipt) bind it →
`hardware-attested`. Apple rate-limits this to **~1 attestation/device/7 days**,
so it's a weekly re-bind; the captured chain is reused across the 24h attestation
publishes while the signing key is stable.

### Wire-up (code is done; these are the config/ops steps)

1. **NanoMDM → console webhook.** Run NanoMDM with
   `-webhook-url 'https://cocore.dev/api/agent/mdm/nanomdm-webhook?key=<SECRET>'`
   and set the console env `COCORE_NANOMDM_WEBHOOK_KEY=<SECRET>` to the same
   value (NanoMDM doesn't send an Authorization header, so the secret rides in
   the URL `?key=`; a Bearer header is also accepted). The webhook captures the
   device's
   `DevicePropertiesAttestation` result and stores the chain keyed by serial —
   the same store the agent polls.
2. **Agent env** (set by the Secure Mode wizard / installer next to the existing
   chain-URL wiring):
   ```
   COCORE_MDA_REQUEST_URL=https://cocore.dev/api/agent/mdm/request-attestation
   COCORE_MDA_DEVICE_SERIAL=<device serial>
   COCORE_MDA_DEVICE_UDID=<NanoMDM enrollment UDID>
   COCORE_MDA_CHAIN_URL=https://cocore.dev/api/agent/mdm/attestation-chain?serial=<serial>
   COCORE_API_KEY=<agent bearer>            # already set
   ```
   On serve the agent POSTs its pubkey to `request-attestation` (best-effort,
   weekly), then polls `attestation-chain` as today.
3. **Flow:** agent → `request-attestation {serial, udid, publicKey}` → coordinator
   enqueues a `DeviceInformation` command (Queries: `DevicePropertiesAttestation`,
   `DeviceAttestationNonce = sha256(pubkey)`) via NanoMDM → device returns the
   Apple x5c → NanoMDM webhook → stored by serial → agent reads it →
   `attestation::build` binds via freshness (option B) → `hardware-attested`.

### ⚠️ Confirm the freshness bytes on the FIRST live capture

We carry the nonce as a base64 `<string>` and the verifiers expect the freshness
OID to contain the raw 32 bytes of `sha256(pubkey)`. Apple's exact storage of the
nonce→freshness bytes is the one unconfirmed detail. On the first captured leaf:

```sh
# leaf.pem = the captured Apple attestation leaf; pubkey = `cocore agent pubkey`
scripts/inspect-mda-freshness.sh leaf.pem "$(cocore agent pubkey)"
```

- **MATCH** → done, the shipped verifiers accept it as-is.
- **NO MATCH** → the script prints the actual freshness bytes vs `sha256(pubkey)`;
  adjust the single freshness normalizer (`provider/src/mda.rs::freshness_binds`,
  mirrored in `packages/sdk/src/verify-provider.ts::freshnessBindsKey` and
  `sdk/py/cocore/verify.py::_freshness_binds_key`) to fit, and re-run the
  cross-language fixtures.

### Division of labour (option-B)

- ✅ **Code (this branch):** `request-attestation` + `nanomdm-webhook` endpoints,
  the DeviceInformation command builder + nonce + webhook result parser
  (unit-tested), the agent's `request_attestation` trigger, the freshness-binding
  verifiers (all 4), and `inspect-mda-freshness.sh`.
- ⏳ **Infra/ops (you):** NanoMDM `-webhook-url` + `COCORE_NANOMDM_WEBHOOK_KEY`,
  the agent env wiring, and the one-capture freshness-bytes confirmation above.

---

## Option-B bring-up — corrected procedure (live-validated 2026-06-22)

Standing up the MDM backend durably surfaced several gotchas. This is the
working sequence; it supersedes the optimistic notes above.

**A. step-ca must be DURABLE + REMOTE-MANAGED.** The throwaway ephemeral
instance re-inits a new root + admin password on every redeploy and has no
admin API (`/admin/*` → 404), so provisioners can't be managed. On
`cocore-step-ca`: attach the volume at `/home/step` and set
`DOCKER_STEPCA_INIT_REMOTE_MANAGEMENT=true`, `RAILWAY_RUN_UID=0`,
`DOCKER_STEPCA_INIT_DNS_NAMES=reseau.proxy.rlwy.net,cocore-step-ca-production.up.railway.app,localhost`.
First boot prints the **root fingerprint** + **admin password** (capture both,
once). Bootstrap a context: `step ca bootstrap --ca-url <CA> --fingerprint <fp>`.

**B. SCEP needs an RSA decrypter (EC CA can't do SCEP key transport).** Symptom:
macOS profile install fails _"Unable to generate certificate signing request for
SCEP server"_; `GetCACert` returns the bare EC intermediate. Fix: an RSA
recipient cert the device encrypts the pkcsPKIEnvelope to.

```sh
openssl req -x509 -newkey rsa:2048 -keyout decrypter.key -out decrypter.crt -days 3650 -nodes \
  -subj "/CN=cocore-scep-decrypter" -addext "keyUsage=critical,keyEncipherment,digitalSignature"
ADMIN=(--admin-provisioner admin --admin-subject step --admin-password-file admin-pw.txt --ca-url <CA> --root root.pem)
step ca provisioner add cocore-attest --type ACME --challenge device-attest-01 --attestation-format apple "${ADMIN[@]}"
step ca provisioner add cocore-scep --type SCEP --challenge "$(cat scep-challenge.txt)" \
  --encryption-algorithm-identifier 2 --include-root \
  --scep-decrypter-certificate-file decrypter.crt --scep-decrypter-key-file decrypter.key "${ADMIN[@]}"
```

Verify: `GetCACert` now returns a 3-cert bundle led by `CN=cocore-scep-decrypter`
(key=RSA). ACME routes mount at runtime, but the **SCEP route only mounts at
boot — RESTART step-ca** after adding `cocore-scep` (a plain restart; the volume
means no re-init, root preserved).

**C. Re-sync the (new) root everywhere.** A fresh init mints a new root, so:
Client env `COCORE_MDM_ROOT_CA_PEM` + `COCORE_MDM_INTERMEDIATE_CA_PEM` = new
PEMs (redeploy Client); and re-bake NanoMDM `-ca` = intermediate+root
(`nanomdm-deploy/ca.pem`, then `railway up`). NanoMDM uses **file storage**
(ephemeral) — every redeploy wipes the push cert + enrollments, so **re-upload
the push cert after any NanoMDM deploy** (`…/v1/pushcert`) and enroll only after.
(Persist NanoMDM on Postgres — Step 2 — to stop this churn.)

**D. NanoMDM webhook.** `-webhook-url 'https://cocore.dev/api/agent/mdm/nanomdm-webhook?key=<SECRET>'`

- Client env `COCORE_NANOMDM_WEBHOOK_KEY=<SECRET>`. NanoMDM POSTs the URL
  verbatim (no query mangling), so the `?key=` secret survives; the event shape is
  `{topic, acknowledge_event:{udid, raw_payload:<base64 plist>}}`.

**E. The DeviceInformation command (the binding).** `DeviceAttestationNonce` is
`<data>` (raw 32 bytes = sha256(pubkey)); `Queries` must include BOTH
`DevicePropertiesAttestation` (the leaf chain) AND `SerialNumber` (the event only
carries the UDID, but the chain store is keyed by serial). Apple rate-limits this
to ~1/device/7 days.

**F. End-to-end (proven up to enrollment 2026-06-22).** `enroll-profile`
(use the Hardware UUID as the udid) → install the profile (Touch ID; SCEP now
succeeds) → `request-attestation {serial, udid, publicKey}` → NanoMDM pushes →
device returns the attestation → webhook stores by serial → agent polls
`attestation-chain?serial=…` → `scripts/inspect-mda-freshness.sh` confirms
`freshness == sha256(pubkey)`. Debug seam: set `COCORE_MDM_WEBHOOK_DEBUG=1` on
the Client and read the raw webhook payload via
`GET attestation-chain?serial=zzwebhookdebuglast`.

---

## Option-B productionization (agent auto-wiring) — 2026-06-22

The agent now **auto-derives** the option-B inputs on `serve`; no hand-set env
vars and no tray release are needed for the attestation loop:

- `mda_loader::acquire_auto` runs when no explicit `COCORE_MDA_*` env is set.
  It only proceeds if the Mac is **MDM-enrolled** (`profiles status -type
enrollment`), reads its own **serial** + **Hardware UUID** via `ioreg`
  (`IOPlatformSerialNumber` / `IOPlatformUUID`), and derives the coordinator
  URLs from the session console base (`session.api_base`) + session API key.
- It loads the captured chain from
  `…/api/agent/mdm/attestation-chain?serial=<serial>` and embeds it (binds via
  freshness in `attestation::build`). Only if **no** bound chain exists yet does
  it POST `…/api/agent/mdm/request-attestation` — throttled by a 6h local
  cooldown (`~/.cocore/.mda-last-request`) so we never burn Apple's ~1/device/7-day
  attestation quota once we hold a chain.
- Operator overrides still win: `COCORE_MDA_CERT_CHAIN_PATH` / `_CHAIN_URL` /
  `_ATTEST_BINARY` / `_REQUEST_URL` (+`_DEVICE_SERIAL`/`_DEVICE_UDID`) short-circuit
  the auto path.

So the **Secure Mode wizard's only required job is to enroll the device**
(install the profile); the serving agent picks up / requests the attestation
itself on its normal 23h refresh.

### Remaining ops to finish productionization

1. **Persist NanoMDM on Postgres (stop the ephemeral churn).** Add a Railway
   Postgres to the project, apply NanoMDM's pgsql schema, and switch the
   `cocore-nanomdm` Custom Start Command storage flags to
   `-storage pgsql -dsn "$DATABASE_URL"` (keep `-ca /app/ca.pem -api … -listen
[::]:9000 -webhook-url '…?key=…'`). Re-upload the push cert once (durable
   thereafter). Until this lands, every NanoMDM redeploy wipes enrollments +
   the push cert.
2. **Turn OFF the debug seam.** Remove `COCORE_MDM_WEBHOOK_DEBUG` from the
   `Client` service env (it stashes raw webhook bodies; debug-only).

## Secure Mode wizard failure codes (triage)

The wizard's "Attest now" button drives **option-B** directly: it reads the
agent's signing pubkey (`cocore agent pubkey`) and POSTs
`request-attestation {serial, udid, publicKey}`, so the MDM `DeviceInformation`
attestation binds to the signing key. Because Apple captures that attestation
asynchronously and rate-limits it (~1/device/7d), it commonly won't land inside
the wizard's 180s poll — so `chain-not-captured` is shown as a **pending**
("requested, will land in the background") state, not a red failure.

When the attesting step stalls on a genuine fault it classifies what it observed
into a stable code and `NSLog`s a full `co/core Secure Mode attestation failed
[...]` report (serial, enrolled, elapsed/polls, the `request-attestation`
response, the last `attestation-chain` poll). That report is in the user's log
file and (for faults) in the dialog / (for pending) under "Technical detail", so
it's copy-pasteable straight into an issue / a model. Codes:

| Code                             | What it means                                                                                                                                                                                                                                                                                                                                                   | Where to look                                                                                                                                                                     |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `secure-mode/not-enrolled`       | The Mac doesn't report MDM enrollment, so nothing can request an attestation.                                                                                                                                                                                                                                                                                   | Re-run enroll (Allow + Touch ID the profile); `profiles status -type enrollment`.                                                                                                 |
| `secure-mode/push-failed`        | `request-attestation` returned `status=error` / non-200 — NanoMDM enqueue/push failed.                                                                                                                                                                                                                                                                          | NanoMDM `/v1/enqueue` + `/v1/push`; that the device's UDID is a valid NanoMDM target.                                                                                             |
| `secure-mode/chain-store-error`  | The `attestation-chain` GET returned non-200 / `status=error`.                                                                                                                                                                                                                                                                                                  | Console chain store + the step-ca / NanoMDM attestation webhook ingest.                                                                                                           |
| `secure-mode/chain-not-captured` | Expected first-run outcome (shown as **pending**, not an error). Every poll was a clean 200 `pending`; the option-B request is in but Apple captures the attestation asynchronously + rate-limits it (~1/device/7d), so it rarely lands in the 180s window. The agent's background flow also re-requests ≤ every 6h and picks up the chain on its next refresh. | Agent log for `MDA auto:` lines (request/bind); with `COCORE_MDM_WEBHOOK_DEBUG` set, `GET attestation-chain?serial=zzwebhookdebuglast` to see whether NanoMDM is posting results. |

The classifier is `AttestationDiagnostic` in
`provider-shell/Sources/CoCoreShell/SecureModeWizard.swift` (pure value type —
the code/summary mapping lives there).

## Device identity certificate renewal

### Why it is needed

At enrollment the Mac gets an identity certificate from step-ca's SCEP
provisioner and signs every NanoMDM check-in with it. NanoMDM checks that
certificate's validity dates on each request. Once it expires, every check-in is
refused, so no command reaches the Mac again: not an attestation request, and
not a replacement certificate either. The Mac still reports itself enrolled, and
the only way back is for the owner to remove the profile and enroll again. The
Apple attestation has its own expiry and can only be refreshed over a working
check-in, so a Mac in this state falls back to self-attested.

The certificate therefore has to be replaced **while the old one still works**.

### What the console does

It sends the enrollment profile again, over MDM, as an `InstallProfile` command
(`buildIdentityRenewalProfile` in
`packages/console/src/lib/mdm-coordinator.server.ts`; the decision logic is in
`mdm-identity-renewal.server.ts`). macOS treats a profile with the same
top-level `PayloadIdentifier` as a replacement. Because it carries a SCEP
payload, the Mac creates a new key, enrolls it with the CA, and starts check-in
again with `Authenticate`, which is where NanoMDM records the new certificate.
The owner is not asked anything.

macOS rejects a replacement whose MDM payload has a different `Topic`,
`ServerURL` or `CheckInURL`, an added access right, or a changed per-user
capability. The replacement comes from the same renderer as the original, and
the console records the topic and URLs each device enrolled against
(`enrolled_binding`). That record is written once and never refreshed from
configuration, because the configured address may change while devices stay
enrolled at the one they were given:

- A device that sends `Authenticate` has just installed a profile this console
  rendered, so it is recorded at the configured address
  (`binding_confirmed = 1`). The `Authenticate` that follows a replacement
  keeps the address already on the row.
- A device first heard from through an ordinary check-in is recorded at the
  address configured at that moment, as an assumption
  (`binding_confirmed = 0`). If `COCORE_MDM_FORMER_HOSTS` names any host other
  than the current one, no assumption is made and the address stays empty.

A replacement goes only to a device whose recorded address equals the
configured one. These are skipped, with nothing sent to them at all:

- a device recorded at a different `Topic`, `ServerURL` or `CheckInURL`;
- a device with no address on record;
- a device whose address was only assumed, once `COCORE_MDM_FORMER_HOSTS`
  names a former host.

A skipped device keeps working until its certificate expires and then has to
enroll again (`COCORE_MDM_FORMER_HOSTS` is also how the app tells its owner).
So if the address is ever going to change, set `COCORE_MDM_FORMER_HOSTS` in the
same change as `COCORE_MDM_SERVER_URL`, and expect devices enrolled at the
earlier address to need re-enrolling: a replacement cannot move a device to
another address. To list the devices renewal will not touch, compare
`enrolled_binding` in `mdm_devices` with the current topic and URLs.

The replacement leaves out the ACME attestation payload. Nothing reads the
identity it creates, and a profile installs all-or-nothing.

To know what is due, the console keeps one row per enrolled device in its
SQLite table `mdm_devices`, written only from NanoMDM's webhook events: the
serial the device reported, when it last authenticated (the start of its
current certificate), when it last checked in, and the state of a renewal in
flight. This bookkeeping is always on. There is no scheduler; a device is
looked at when it checks in, when its agent reads its attestation chain (about
daily), and when its agent requests an attestation.

### Turning it on

Renewal is **off** unless this is set on the console:

| Variable                               | Meaning                                                                                                 |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS` | Replace a device's certificate once it is this many days old. Unset or `0` = never.                     |
| `COCORE_MDM_IDENTITY_RENEW_ONLY`       | Optional. Comma-separated serials. When set, only these devices get a replacement profile. For a trial. |

It also needs what the attestation flow already needs: the Secure Mode env
(Step 3), `COCORE_NANOMDM_URL` + `COCORE_NANOMDM_API_KEY`, and NanoMDM's
`-webhook-url` pointing at the console with `COCORE_NANOMDM_WEBHOOK_KEY`.

Choose a day count well inside the certificate's lifetime; about half leaves
room for a Mac that is switched off for weeks. The lifetime itself is the SCEP
provisioner's `claims` in step-ca (`defaultTLSCertDuration` /
`maxTLSCertDuration`). A longer lifetime only applies to certificates issued
after the change.

A device that enrolled before the console kept this table becomes known at its
next check-in, and is taken to have enrolled at the address configured then
(see above for when that assumption is not made). Its certificate's age is
unknown, so with renewal on it is renewed straight away, after one read-only
`DeviceInformation` query for its serial (the profile is keyed by serial, and
only the device's own answer is used). That query is sent to any such device
once renewal is on, whether or not it is in `COCORE_MDM_IDENTITY_RENEW_ONLY`.

### Try it on one Mac first

This path has unit tests but has **not yet been run against a real device**.
Treat the first run as the test, on a Mac you can re-enroll by hand:

1. Set `COCORE_MDM_IDENTITY_RENEW_ONLY=<that Mac's serial>` and
   `COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS` to the value you intend to keep.
2. Get the Mac to check in (a NanoMDM push to its id, or wait for its agent).
3. In the console log, in order: `[mdm] identity renewal queued: serial=…`, then
   `[mdm] device authenticated: serial=… (identity renewal confirmed)`. The
   second line is the one that matters: it means the Mac came back with its new
   certificate and NanoMDM accepted it.
4. On the Mac: `profiles status -type enrollment` still reports it enrolled and
   user approved; the profile is still listed in System Settings ▸ Device
   Management, can still be removed by the owner, and its identity certificate
   shows a new expiry date.
5. Confirm a later check-in works, e.g. an attestation request is answered.
6. Remove `COCORE_MDM_IDENTITY_RENEW_ONLY`.

If step 3 shows `queued` and then `identity renewal acknowledged` but never
`device authenticated`, the Mac took the profile without authenticating again.
If its check-ins have stopped, turn renewal off and re-enroll that Mac by
hand. If it goes on checking in, it kept its old certificate: the console does
not count that as a renewal (see below), and renewal is not doing its job on
that Mac.

### When it does not go through

`renewal_status`, `renewal_status_at` and `renewal_detail` in `mdm_devices`
hold the last outcome. A renewal is over only when the device sends
`Authenticate`, which clears all three.

- **The device refused the profile** (`[mdm] identity renewal refused by the
device: …`, with the device's own error text; status `error`). macOS keeps the
  old configuration when a replacement fails. The console tries again a day
  after each refusal. After three it drops to one try a week, and only for a
  device that has checked in since. It does not stop: a device left alone is
  certain to be locked out when its certificate expires.
- **Acknowledged, but no `Authenticate` followed** (status `acknowledged`, with
  `renewal_status_at` more than a few minutes old). The acknowledgement alone
  is not taken as a new certificate, so the certificate's recorded age does not
  change. After 15 minutes it counts as a failed try and is retried on the same
  schedule as a refusal, with `[mdm] identity renewal acknowledged earlier but
the device never authenticated …` in the log.
- **The command could not be queued** (`[mdm] identity renewal could not be
queued: …`; NanoMDM unreachable or refusing). Tried again a day later, as
  often as it takes. This does not count against the device.
- **Queued but never collected.** The command waits in NanoMDM's queue; the
  console pushes again at most every six hours when it hears about the device,
  and queues a fresh command after a week, three in all.
- **An owner enrolled again while a replacement was in flight, and the
  check-out was lost.** The `Authenticate` is read as that replacement landing,
  so the row keeps the address it had. If the configured address changed in
  between, the device is skipped until it next enrolls. Its row shows an
  `enrolled_binding` different from the current one although it has just
  authenticated. This errs toward sending nothing.
- **The certificate already expired.** Nothing here can reach that Mac. Its
  owner has to remove the profile and enroll again.

A device that authenticates (a renewal landing, or a re-enrollment) has its
command queue emptied by NanoMDM. The console therefore lets the next
attestation request for that serial queue a new command at once instead of
treating it as a repeat.
