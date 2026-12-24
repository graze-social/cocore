// POST /api/agent/mdm/nanomdm-webhook
//
// Capture sink for the option-B DeviceInformation attestation flow. NanoMDM is
// configured (`-webhook-url`) to POST MDM events here; when a device's
// DeviceInformation command result carries a `DevicePropertiesAttestation`
// chain (the Apple x5c we requested with a key-bound nonce in
// agent.mdm.request-attestation), we persist it keyed by serial — the same
// store the agent polls via agent.mdm.attestation-chain.
//
// Every device-channel event (Authenticate, TokenUpdate, a command result,
// CheckOut) is also written to the enrolled-devices table: when the device last
// authenticated and last checked in. That is what lets its identity certificate
// be replaced before it expires (mdm-identity-renewal.server.ts); the check for
// whether one is due runs after we answer, never holding up NanoMDM.
//
// Auth: COCORE_NANOMDM_WEBHOOK_KEY bearer (constant-time, fail-closed when
// unset) — NanoMDM infra, not an agent.
//
// This mirrors the step-ca attestation webhook (agent.mdm.attestation-chain
// POST) for the ACME flow; the DeviceInformation flow's chain comes back over
// MDM instead of out-of-band from the CA.

import { createFileRoute } from "@tanstack/react-router";

import {
  authenticateNanomdmWebhook,
  ingestAttestationChain,
  isValidSerial,
  maybeStashWebhookDebug,
  mdmJson,
  parseNanomdmAttestationWebhook,
} from "@/lib/mdm-coordinator.server.ts";
import {
  parseNanomdmDeviceEvent,
  recordMdmDeviceEvent,
  renewIdentityInBackground,
} from "@/lib/mdm-identity-renewal.server.ts";

export const Route = createFileRoute("/api/agent/mdm/nanomdm-webhook")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        if (!authenticateNanomdmWebhook(request)) {
          return mdmJson({ error: "invalid or missing nanomdm-webhook bearer" }, 401);
        }
        const rawBody = await request.text();
        // Debug seam (COCORE_MDM_WEBHOOK_DEBUG): stash the raw payload so a new
        // device's exact webhook shape is inspectable via
        // GET attestation-chain?serial=zzwebhookdebuglast. No-op in prod.
        maybeStashWebhookDebug(rawBody, new Date().toISOString());
        let body: unknown;
        try {
          body = JSON.parse(rawBody);
        } catch {
          return mdmJson({ error: "body must be JSON" }, 400);
        }

        // Bookkeeping first, and on its own: a failure here must not cost us
        // the attestation capture below.
        try {
          const event = parseNanomdmDeviceEvent(body);
          if (event) {
            recordMdmDeviceEvent(event);
            // Not on Authenticate (the certificate is brand new, and NanoMDM
            // holds the enrollment disabled until its TokenUpdate) nor on
            // CheckOut (the device is gone).
            if (event.kind === "token-update" || event.kind === "connect") {
              renewIdentityInBackground({ udid: event.udid });
            }
          }
        } catch (e) {
          console.warn(`[mdm] could not record a device event: ${(e as Error).message}`);
        }

        const parsed = parseNanomdmAttestationWebhook(body);
        // Not an attestation result → ACK so NanoMDM doesn't retry.
        if (!parsed) return mdmJson({ ok: true, captured: false });

        if (!isValidSerial(parsed.serial)) {
          // We got a chain but couldn't tie it to a serial — don't store
          // unkeyed; report so the operator can inspect the webhook shape.
          return mdmJson(
            { ok: false, captured: false, detail: "attestation chain present but no valid serial" },
            422,
          );
        }
        ingestAttestationChain(parsed.serial, parsed.chain, new Date().toISOString());
        return mdmJson({
          ok: true,
          captured: true,
          serial: parsed.serial,
          certs: parsed.chain.length,
        });
      },
    },
  },
});
