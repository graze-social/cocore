// `GET /agent/policy` — the agent/app update policy. Public (no auth);
// it's just version metadata.
//
//   { "latest": "v0.7.1", "minSupported": "0.0.0", "notice": null,
//     "mdmHost": "mdm.example.test", "mdmFormerHosts": [] }
//
// - latest:       the newest release tag (from the GitHub-releases proxy).
// - minSupported: clients older than this MUST update before they can
//                 keep serving — the remote "force update" lever. Set via
//                 the COCORE_MIN_AGENT_VERSION env on the console; bump it
//                 when you need to deprecate older agents. Defaults to
//                 0.0.0 (no floor).
// - notice:       optional non-blocking message the app/CLI surfaces as a
//                 banner (e.g. a deprecation heads-up). COCORE_AGENT_NOTICE.
// - mdmHost:      hostname of the device-management address Secure Mode
//                 enrollments are issued with today (from
//                 COCORE_MDM_SERVER_URL), or null when it isn't configured.
// - mdmFormerHosts: hostnames that address used before
//                 (COCORE_MDM_FORMER_HOSTS, comma-separated; [] when unset).
//                 A Mac still enrolled at one of these must remove its
//                 profile and enroll again — macOS can't re-point an
//                 installed profile — so the app uses the pair to tell its
//                 owner. Hostnames only. See lib/mdm-policy-hosts.ts.
//
// The two mdm* fields are additive and optional: clients that predate them
// ignore them, and clients treat a missing field as "nothing to do".
//
// Clients normalize a leading "v" and compare semver-ish.

import { createFileRoute } from "@tanstack/react-router";

import { latestTag } from "@/lib/github-releases.server.ts";
import { mdmPolicyHosts } from "@/lib/mdm-policy-hosts.ts";

export const Route = createFileRoute("/agent/policy")({
  server: {
    handlers: {
      GET: async () => {
        let latest = "";
        try {
          latest = await latestTag();
        } catch {
          // Release lookup down → still return a usable policy (no latest,
          // so clients won't think they're behind), with the floor intact.
        }
        const minSupported = process.env["COCORE_MIN_AGENT_VERSION"] ?? "0.0.0";
        const notice = process.env["COCORE_AGENT_NOTICE"] || null;
        const { mdmHost, mdmFormerHosts } = mdmPolicyHosts();
        const policy = { latest, minSupported, notice, mdmHost, mdmFormerHosts };
        return new Response(JSON.stringify(policy), {
          status: 200,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "public, max-age=300",
          },
        });
      },
    },
  },
});
