// The device-management part of `GET /agent/policy`: where co/core's device
// management lives now, and which addresses it has used before.
//
// Why the app needs this. A management profile carries the address it was
// issued with, and macOS does not let that address be changed once the profile
// is installed. So if the management address changes, a Mac that enrolled
// earlier keeps talking to the previous one until its owner removes the
// profile and enrolls again — and nothing on the Mac says so. With these two
// facts the app can compare them against the address in its own enrollment
// and tell the owner, instead of letting Secure Mode lapse without a word.
//
// Both values come from settings and are reduced to bare lower-case hostnames
// before they are published: never a scheme, port, path, query string or
// credentials. This endpoint is public.
//
//   COCORE_MDM_SERVER_URL    the management address new enrollments are
//                            issued with (also read by the coordinator).
//   COCORE_MDM_FORMER_HOSTS  optional, comma-separated: hostnames this
//                            deployment's management address used before.
//                            Entries may be bare hostnames or full URLs, but
//                            never with credentials: a list with an `@`
//                            anywhere in it is ignored whole (see below).

export interface MdmPolicyHosts {
  /** Host of the current management address, or null when it isn't set. */
  mdmHost: string | null;
  /** Hosts the management address used before. Never contains `mdmHost`. */
  mdmFormerHosts: string[];
}

/** A list this long is a misconfiguration; don't echo all of it. */
const MAX_FORMER_HOSTS = 32;

const HAS_SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;

/** DNS hostname (or dotted IPv4): labels of letters, digits and inner hyphens. */
const HOSTNAME =
  /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

/**
 * The bare lower-case hostname of `value`, which may be a full URL or just a
 * host (with or without a port). Returns null for anything that doesn't name
 * a plain hostname, so a malformed setting is dropped rather than published.
 */
export function mdmHostOf(value: string | null | undefined): string | null {
  const raw = value?.trim();
  if (!raw) return null;
  let hostname: string;
  try {
    hostname = new URL(HAS_SCHEME.test(raw) ? raw : `https://${raw}`).hostname;
  } catch {
    return null;
  }
  const host = hostname.toLowerCase().replace(/\.$/, "");
  return HOSTNAME.test(host) ? host : null;
}

/**
 * The entries of the former-hosts setting, or none at all if the setting
 * contains credentials.
 *
 * The list is split on commas before any entry is parsed, so a URL whose
 * credentials contain a comma falls apart into pieces that each look like a
 * hostname: `https://to,ken@old.example.test` would publish `to`. No rule
 * applied to one piece at a time can catch that — the piece before the `@` is
 * a perfectly clean hostname. Credentials have no place in this list, so if
 * there is an `@` anywhere in it we publish none of it: the app then shows no
 * re-enroll prompt, which is the safe way for a malformed setting to fail.
 */
function formerHostEntries(setting: string | undefined): string[] {
  if (!setting || setting.includes("@")) return [];
  return setting.split(",");
}

/** Resolve the policy's device-management hosts from settings. */
export function mdmPolicyHosts(
  env: Record<string, string | undefined> = process.env,
): MdmPolicyHosts {
  const mdmHost = mdmHostOf(env["COCORE_MDM_SERVER_URL"]);
  const former = new Set<string>();
  for (const entry of formerHostEntries(env["COCORE_MDM_FORMER_HOSTS"])) {
    const host = mdmHostOf(entry);
    // The current host is never "former", whatever the setting says: listing
    // it must not make the app ask anyone to leave the address in use.
    if (host && host !== mdmHost) former.add(host);
  }
  return { mdmHost, mdmFormerHosts: [...former].slice(0, MAX_FORMER_HOSTS) };
}

/**
 * Whether the settings say the management address was ever a different one.
 *
 * Certificate renewal asks this before it takes a Mac's enrollment address on
 * trust (mdm-identity-renewal.server.ts). A replacement profile must name the
 * address the Mac enrolled at, so a wrong "no" here can send a Mac a profile
 * naming an address it never used.
 *
 * It therefore fails the other way from the published list above. There, an
 * entry that cannot be read is dropped and the app shows no prompt. Here it
 * counts as a former address. Only a list that is empty, or names nothing but
 * the current host, is a "no".
 */
export function formerMdmAddressDeclared(
  env: Record<string, string | undefined> = process.env,
): boolean {
  const mdmHost = mdmHostOf(env["COCORE_MDM_SERVER_URL"]);
  return (env["COCORE_MDM_FORMER_HOSTS"] ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .some((entry) => entry.length > 0 && (mdmHost === null || mdmHostOf(entry) !== mdmHost));
}
