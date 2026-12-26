// How long cocore's Node HTTP servers hold an idle keep-alive connection,
// from one setting shared by every service.
//
// Node ends a keep-alive connection once it has sat idle for
// `server.keepAliveTimeout`, 5 seconds by default. A reverse proxy that keeps
// its own connections to the server open for longer can pick one to reuse in
// the instant Node is ending it. The request sent on it is lost and the proxy
// answers the client 502. The remedy is for the server to hold idle
// connections longer than the proxy in front of it does.
//
// `COCORE_HTTP_KEEP_ALIVE_TIMEOUT_MS` sets that hold, in milliseconds, for
// every HTTP listener of the process. Set it above the proxy's own idle
// timeout. Unset or empty, each server keeps Node's default and nothing
// changes.
//
// Only `keepAliveTimeout` is set. An idle connection is not subject to
// `headersTimeout` on the Node this repo pins (checked on 22: with a headers
// timeout of 1 s and a keep-alive of 20 s, a request sent after 9 idle
// seconds is served), so that one does not have to be raised alongside.
//
// Kept free of Effect and OpenTelemetry imports: the console's Vite config
// loads this file to configure its preview server.

const KEEP_ALIVE_TIMEOUT_ENV = "COCORE_HTTP_KEEP_ALIVE_TIMEOUT_MS";

/** One day. No proxy holds an idle connection that long, so anything above
 *  it is a slip of the keyboard, and it stays well inside what a Node timer
 *  can count (2^31 - 1 ms). */
const MAX_KEEP_ALIVE_TIMEOUT_MS = 24 * 60 * 60 * 1000;

/** The configured hold in milliseconds, or `undefined` when the setting is
 *  absent or empty.
 *
 *  Throws on any other value that is not a whole number of milliseconds from
 *  1 to a day. A process told to hold idle connections must not start up
 *  holding them for Node's default instead: the 502s the setting exists to
 *  prevent would come back with nothing in the log to explain them. Call it
 *  before the server listens, so a bad value stops the start. */
export function keepAliveTimeoutFromEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): number | undefined {
  const raw = env[KEEP_ALIVE_TIMEOUT_ENV]?.trim();
  if (raw === undefined || raw === "") return undefined;
  const ms = /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
  if (!Number.isSafeInteger(ms) || ms < 1 || ms > MAX_KEEP_ALIVE_TIMEOUT_MS) {
    throw new Error(
      `${KEEP_ALIVE_TIMEOUT_ENV} must be a whole number of milliseconds from 1 to ` +
        `${MAX_KEEP_ALIVE_TIMEOUT_MS}, got ${JSON.stringify(raw)}`,
    );
  }
  return ms;
}

/** Hold idle keep-alive connections on `server` for `ms`. `undefined` leaves
 *  the server as it is. Returns `ms`, for the caller's start-up log line. */
export function applyKeepAliveTimeout(
  server: { keepAliveTimeout: number },
  ms: number | undefined,
): number | undefined {
  if (ms !== undefined) server.keepAliveTimeout = ms;
  return ms;
}
