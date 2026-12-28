// Requests to the public bsky appview (`public.api.bsky.app`), bounded in time.
//
// The console asks it for display identity (handle, name, avatar) at sign-in,
// on a session read that still misses one of those fields, and whenever a
// page lists people. It is best-effort decoration everywhere: every caller
// already degrades to "no profile" when the request fails.
//
// What none of them had was a time limit. A request that connected and then
// never got a response held its caller open for as long as the HTTP client
// was willing to wait, which is minutes: a sign-in, a session read, or a
// page's server function, and through a `Promise.all` fan-out every sibling
// lookup that had already answered.
//
// Each request gets BSKY_PUBLIC_TIMEOUT_MS for the whole exchange, headers
// and body, and after that is treated like any other failure.
//
// Abandoned requests are reported, in batches: a page that lists fifty people
// makes fifty lookups at once, and when bsky goes quiet all fifty give up in
// the same instant. One line with a count says what fifty lines would.

import { warnFields } from "@/lib/slow-log.server.ts";

export const BSKY_PUBLIC_HOST = "https://public.api.bsky.app";

/** Well above a healthy answer (tens to a few hundred ms) and short enough
 *  that a page waiting on one lookup still renders promptly without it. */
export const BSKY_PUBLIC_TIMEOUT_MS = 3_000;

/** How long abandoned requests are gathered before one line reports them. */
const REPORT_WINDOW_MS = 1_000;

interface AbandonedTally {
  count: number;
  maxMs: number;
  limitMs: number;
}

/** Abandoned requests not yet reported, by request path. */
const unreported = new Map<string, AbandonedTally>();
let reportTimer: ReturnType<typeof setTimeout> | undefined;

function noteAbandoned(path: string, ms: number, limitMs: number): void {
  const tally = unreported.get(path);
  if (tally) {
    tally.count += 1;
    tally.maxMs = Math.max(tally.maxMs, ms);
  } else {
    unreported.set(path, { count: 1, maxMs: ms, limitMs });
  }
  if (reportTimer === undefined) {
    reportTimer = setTimeout(reportAbandoned, REPORT_WINDOW_MS);
    // Reporting must never be the thing that keeps the process alive.
    reportTimer.unref();
  }
}

/** Write one line per request path for everything gathered so far. */
function reportAbandoned(): void {
  if (reportTimer !== undefined) {
    clearTimeout(reportTimer);
    reportTimer = undefined;
  }
  for (const [path, tally] of unreported) {
    // Path only: the query carries a handle or DID, which stays out of logs.
    warnFields("bsky public lookups abandoned", {
      path,
      count: tally.count,
      maxMs: tally.maxMs,
      limitMs: tally.limitMs,
    });
  }
  unreported.clear();
}

/** Test seam: report now instead of at the end of the window. */
export function __reportAbandonedNowForTests(): void {
  reportAbandoned();
}

/**
 * GET `url` and parse the JSON body.
 *
 * Resolves the parsed body on a 2xx answer and `null` on anything else: a
 * non-2xx status, a network failure, a body that is not JSON, or no complete
 * answer within `timeoutMs`. Never rejects, so a caller cannot be taken down
 * by an upstream it only uses for decoration.
 */
export async function bskyPublicGetJson(
  url: URL,
  timeoutMs: number = BSKY_PUBLIC_TIMEOUT_MS,
): Promise<unknown> {
  const startedAt = Date.now();
  try {
    const res = await fetch(url, {
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return null;
    // The signal covers the body too. A response whose headers arrived but
    // whose body never finishes rejects here, inside the try, not later in
    // some caller that is no longer listening.
    return (await res.json()) as unknown;
  } catch (e) {
    if ((e as { name?: string } | null)?.name === "TimeoutError") {
      noteAbandoned(url.pathname, Date.now() - startedAt, timeoutMs);
    }
    return null;
  }
}
