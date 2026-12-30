// AppView PDS-write endpoints.
//
// Internal HTTP RPCs (NOT XRPC/lexicon methods) that write ATProto
// records to a user's PDS via a DPoP-bound OAuth session the AppView
// owns. Two auth modes share the exact same write core:
//
//   * /pds/{create,put,delete}Record — bearer API key (cocore-...). The
//     key resolves to a DID against the AppView's AccountStore. Used by
//     callers that hold an AppView-minted key directly.
//
//   * /internal/pds/{create,put,delete}Record — internal shared secret +
//     an asserted `did` in the body. Used by the console, which resolves
//     its own bearer key -> DID and forwards the write here so the
//     OAuth/DPoP session work (and its single-writer refresh) lives only
//     in the AppView. This is how existing console-minted keys keep
//     working with zero customer churn: the console stays the key store,
//     the AppView owns the write. /internal/* is private-network only.
//
// Only `dev.cocore.*` collections are writable.
//
// After a write the PDS accepts, the route asks the caller's repo for proof
// of what the written path now holds and brings this AppView's own index in
// line with it: a proven create or update is indexed, a proven delete drops
// the row (see indexer/write-confirm.ts). The PDS's answer alone changes
// nothing in the index. The route waits a short while for that, so a read
// that follows the write normally sees it; the wire intake carries the same
// change later and is the backstop.
//
// These are an @effect/platform HttpRouter: each route is an Effect that
// returns an HttpServerResponse. `buildPdsRouter` exposes the CANONICAL
// `/pds/*` paths and the parent re-adds the `/api/*` alias via
// `HttpRouter.prefixAll`. `buildProxyAliasRouter` exposes the DEPRECATED
// legacy `dev.cocore.proxy.*` XRPC paths (same bearer auth, same write
// cores) so agents built before the `/api/pds/*` cutover keep writing
// while they upgrade — see its doc comment. Because this is a write
// proxy, every distinct error path is preserved exactly: 401 (bad bearer
// / dead session), 400 (bad body / args / missing did), 403 (bad internal
// secret), and the upstream PDS status passed through (5xx collapsed to 502).

import type { Did } from "@atcute/lexicons";
import { timingSafeEqual } from "node:crypto";
import { HttpRouter, HttpServerRequest, type HttpServerResponse } from "@effect/platform";
import { Effect } from "effect";
import { logWarn } from "@cocore/o11y";
import { withRecordType } from "@cocore/sdk/record-type";

import type { AccountStore } from "../operational/account-store.ts";
import {
  type AppviewOAuthClient,
  type RestoredSession,
  restoreSession,
} from "../auth/oauth-client.ts";
import { bearer, err, header, jsonBody, ok, searchParams } from "../api/http-app.ts";
import type { RecordPath } from "../indexer/jetstream-intake.ts";
import { reportNotConfirmed } from "../indexer/write-confirm.ts";

const COLLECTION_PREFIX = "dev.cocore.";

/** How long a write route waits for the index to be brought in line before
 *  it answers. A proof normally arrives well inside this. Past it the route
 *  answers anyway and the confirmation finishes on its own. */
const DEFAULT_INDEX_WAIT_MS = 2_000;

/** The index this AppView serves its reads from, as far as a write needs it.
 *  A route says which path it wrote or deleted; the index asks the repo for
 *  proof and follows that, not the PDS's answer. The `WriteConfirmer` is one.
 *  Neither call rejects. */
export interface WriteIndex {
  written(path: RecordPath, cid: string): Promise<unknown>;
  deleted(path: RecordPath): Promise<unknown>;
}

export interface PdsWriteContext {
  accounts: AccountStore;
  oauth: AppviewOAuthClient;
  /** This AppView's own index. After a write the PDS accepts, it is brought
   *  in line with what the caller's repo provably holds, so a read that
   *  follows the write sees it without waiting for the wire intake. When
   *  unset, writes still land on the PDS and the intake catches up. */
  index?: WriteIndex;
  /** Override for how long a route waits on `index` before answering. */
  indexWaitMs?: number;
}

// ---- small helpers --------------------------------------------------

/** True when the request method is anything other than POST. All write
 *  routes are POST-only; the old hand-rolled `post()` wrapper returned 405
 *  for everything else and a test still asserts that, so the routes mount
 *  via `HttpRouter.all` and guard on this. */
const methodNotPost = Effect.map(
  HttpServerRequest.HttpServerRequest,
  (req) => req.method !== "POST",
);

function secretEquals(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

// The write routes used to tell the index about a write by POSTing to the
// bridge's `dev.cocore.bridge.publish` / `.unpublish` routes, with no
// credentials. Those routes have required the internal API key since the
// 2026-07 hardening, so every such call was answered 401. For a create or
// an update the wire intake indexed the record a moment later anyway. For a
// delete nothing did: the intake ignored deletes, the refusal was never
// looked at, and the row stayed in the index for good. The index is this
// AppView's own store, so the write path now reaches it directly, and it
// does so with a proof from the repo in hand, never with the PDS's answer.

/** A record key as the AT Protocol spells one. Keeps a URI's last segment
 *  from being taken for a key when it is not one. */
const RECORD_KEY = /^[A-Za-z0-9._:~-]{1,512}$/;

/** The path of one record in `did`'s repo, or null when `rkey` is not a
 *  record key. */
function recordPath(did: string, collection: string, rkey: unknown): RecordPath | null {
  if (typeof rkey !== "string" || !RECORD_KEY.test(rkey) || rkey === "." || rkey === "..") {
    return null;
  }
  return { did, collection, rkey };
}

/** The path of a record the PDS says it wrote for `did`, or null when the
 *  URI it returned is not one in that account's repo and that collection.
 *  A create with no rkey learns its key from the PDS; nothing else about
 *  the address is the PDS's to choose. */
function writtenPath(did: string, collection: string, uri: unknown): RecordPath | null {
  const prefix = `at://${did}/${collection}/`;
  if (typeof uri !== "string" || !uri.startsWith(prefix)) return null;
  return recordPath(did, collection, uri.slice(prefix.length));
}

/** Run one call into the index so that nothing it does can fail the write
 *  it follows: a throw or a rejection is counted and logged, and the
 *  returned promise always resolves. */
function settled(
  op: "publish" | "unpublish",
  at: { collection: string; did: string },
  start: () => Promise<unknown>,
): Promise<void> {
  try {
    return start().then(
      () => {},
      (e: unknown) => reportNotConfirmed(op, at, e),
    );
  } catch (e) {
    reportNotConfirmed(op, at, e);
    return Promise.resolve();
  }
}

/** Start bringing the index in line with a create or update the PDS just
 *  accepted for `did`. `out` is the PDS's answer: its URI is used only if
 *  it names a record in `did`'s own repo and in the collection that was
 *  written, and then only to learn the record key. Resolves when the index
 *  has followed the write or could not; never rejects. Shared with the
 *  inference dispatch route, which writes job records the same way. */
export function followWritten(
  index: WriteIndex | undefined,
  did: string,
  collection: string,
  out: { uri?: unknown; cid?: unknown },
): Promise<void> {
  if (!index) return Promise.resolve();
  const at = { collection, did };
  const path = writtenPath(did, collection, out.uri);
  const cid = out.cid;
  if (!path || typeof cid !== "string" || cid.length === 0) {
    reportNotConfirmed("publish", at, "the PDS answered with no usable uri and cid");
    return Promise.resolve();
  }
  return settled("publish", at, () => index.written(path, cid));
}

/** Start bringing the index in line with a delete: the PDS deleted the
 *  record, or says it holds none. Resolves like {@link followWritten}. */
function followDeleted(
  index: WriteIndex | undefined,
  did: string,
  collection: string,
  rkey: string,
): Promise<void> {
  if (!index) return Promise.resolve();
  const path = recordPath(did, collection, rkey);
  // No record can sit at a key that is not one, so no row can either.
  if (!path) return Promise.resolve();
  return settled("unpublish", path, () => index.deleted(path));
}

/** Wait for the index to follow a write, but not for long: the PDS write
 *  has already happened and is reported as the success it is either way. */
async function withinBudget(ctx: PdsWriteContext, following: Promise<void>): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const waited = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, ctx.indexWaitMs ?? DEFAULT_INDEX_WAIT_MS);
  });
  await Promise.race([following, waited]);
  clearTimeout(timer);
}

function isAllowedCollection(c: unknown): c is string {
  return typeof c === "string" && c.startsWith(COLLECTION_PREFIX);
}

// ---- body validation (shared by both auth modes) --------------------

interface CreateArgs {
  collection: string;
  record: Record<string, unknown>;
  rkey?: string;
}
interface PutArgs {
  collection: string;
  rkey: string;
  record: Record<string, unknown>;
  swapRecord?: string;
}
interface DeleteArgs {
  collection: string;
  rkey: string;
  swapRecord?: string;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function parseCreate(b: Record<string, unknown>): CreateArgs | string {
  if (!isAllowedCollection(b.collection)) return `collection must start with ${COLLECTION_PREFIX}`;
  if (!isRecord(b.record)) return "record must be a non-null object";
  if (b.rkey !== undefined && typeof b.rkey !== "string")
    return "rkey must be a string when provided";
  return {
    collection: b.collection,
    record: withRecordType(b.collection, b.record),
    ...(typeof b.rkey === "string" ? { rkey: b.rkey } : {}),
  };
}

function parsePut(b: Record<string, unknown>): PutArgs | string {
  if (!isAllowedCollection(b.collection)) return `collection must start with ${COLLECTION_PREFIX}`;
  if (typeof b.rkey !== "string" || b.rkey.length === 0)
    return "rkey required (use createRecord for fresh rkeys)";
  if (!isRecord(b.record)) return "record must be a non-null object";
  if (b.swapRecord !== undefined && typeof b.swapRecord !== "string")
    return "swapRecord must be a string when provided";
  return {
    collection: b.collection,
    rkey: b.rkey,
    record: withRecordType(b.collection, b.record),
    ...(typeof b.swapRecord === "string" ? { swapRecord: b.swapRecord } : {}),
  };
}

function parseDelete(b: Record<string, unknown>): DeleteArgs | string {
  if (!isAllowedCollection(b.collection)) return `collection must start with ${COLLECTION_PREFIX}`;
  if (typeof b.rkey !== "string" || b.rkey.length === 0) return "rkey required";
  if (b.swapRecord !== undefined && typeof b.swapRecord !== "string")
    return "swapRecord must be a string when provided";
  return {
    collection: b.collection,
    rkey: b.rkey,
    ...(typeof b.swapRecord === "string" ? { swapRecord: b.swapRecord } : {}),
  };
}

// ---- write cores (given an authenticated DID + session) -------------
//
// Each returns the HttpServerResponse to send. The upstream PDS status is
// passed through verbatim (5xx collapsed to 502) via `err`, matching the
// previous `json(res, ...)` passthrough byte-for-byte.

/** Diagnostic metadata captured while a write talks to the user's PDS, then
 *  annotated onto the route span by {@link runCore}. Splitting the upstream
 *  round-trip out from the span's total duration is what lets you tell a slow
 *  PDS host (high `pds.upstream_ms`, concentrated on one `pds.did`) from our
 *  own overhead or a DPoP refresh. */
interface PdsMeta {
  upstreamMs?: number;
  upstreamStatus?: number;
  restoreMs?: number;
}

/** Slower than this and the restore almost certainly did network work — a DID
 *  document resolve, an auth-server metadata fetch, or a token refresh with a
 *  DPoP nonce handshake — rather than reading a still-valid stored token.
 *  Tunable without a deploy: set COCORE_SLOW_CALL_LOG_MS=0 to log every
 *  restore while chasing a latency problem. */
function slowRestoreThresholdMs(): number {
  const raw = Number(process.env["COCORE_SLOW_CALL_LOG_MS"]);
  return Number.isFinite(raw) && raw >= 0 ? raw : 750;
}

/** Time `restoreSession`, recording ms on `meta`.
 *
 *  Every proxied call restores before it can talk to the PDS, and nothing
 *  caches that. `pds.upstream_ms` already isolates the PDS round-trip, so
 *  without this the restore is invisible — folded into the span's total and
 *  indistinguishable from our own overhead. Signed-in console pages were
 *  measured at 3.7s best case and 8-10s worst, bimodal, against a PDS that
 *  answers in ~235ms; this is the number that says whether restore explains
 *  the gap. Observes only — behaviour is identical to calling it directly. */
function timedRestore(ctx: PdsWriteContext, did: string, meta: PdsMeta) {
  return Effect.gen(function* () {
    const start = Date.now();
    const restored = yield* Effect.tryPromise({
      try: () =>
        restoreSession(ctx.oauth, did as Did, {
          // Make session-info agree with reality so the console logs the
          // user out on their next request instead of 401ing every write.
          onNeedsReauth: (d) => ctx.accounts.deleteOAuthSession(d),
        }),
      catch: (e) => e,
    }).pipe(Effect.either);
    const ms = Date.now() - start;
    meta.restoreMs = ms;
    yield* Effect.annotateCurrentSpan("pds.restore_ms", ms);
    // Warn (not debug) so it lands in service logs without a trace backend
    // attached — this is the live readout while we chase signed-in latency.
    if (ms >= slowRestoreThresholdMs()) {
      yield* logWarn("slow oauth session restore", { did, ms, outcome: restored._tag });
    }
    return restored;
  });
}

/** Time one DPoP-authed call to the user's PDS, recording the upstream HTTP
 *  status and round-trip ms on `meta`. Behaviour is identical to calling
 *  `session.handle` directly — this only observes. */
async function pdsCall(
  session: RestoredSession,
  path: string,
  init: Parameters<RestoredSession["handle"]>[1],
  meta: PdsMeta,
): Promise<Awaited<ReturnType<RestoredSession["handle"]>>> {
  const start = Date.now();
  try {
    const r = await session.handle(path, init);
    meta.upstreamStatus = r.status;
    return r;
  } finally {
    meta.upstreamMs = Date.now() - start;
  }
}

async function doCreate(
  ctx: PdsWriteContext,
  did: string,
  session: RestoredSession,
  a: CreateArgs,
  meta: PdsMeta,
): Promise<HttpServerResponse.HttpServerResponse> {
  const r = await pdsCall(
    session,
    `/xrpc/com.atproto.repo.createRecord`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        repo: did,
        collection: a.collection,
        record: a.record,
        ...(a.rkey ? { rkey: a.rkey } : {}),
      }),
    },
    meta,
  );
  if (!r.ok) {
    const text = await r.text().catch(() => "");
    return err(r.status >= 500 ? 502 : r.status, {
      error: "PdsError",
      message: `createRecord ${a.collection}: ${text.slice(0, 300)}`,
    });
  }
  const out = (await r.json()) as {
    uri: string;
    cid: string;
    commit?: { cid: string; rev: string };
  };
  await withinBudget(ctx, followWritten(ctx.index, did, a.collection, out));
  return ok({ uri: out.uri, cid: out.cid, commit: out.commit });
}

async function doPut(
  ctx: PdsWriteContext,
  did: string,
  session: RestoredSession,
  a: PutArgs,
  meta: PdsMeta,
): Promise<HttpServerResponse.HttpServerResponse> {
  const r = await pdsCall(
    session,
    `/xrpc/com.atproto.repo.putRecord`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        repo: did,
        collection: a.collection,
        rkey: a.rkey,
        record: a.record,
        ...(a.swapRecord ? { swapRecord: a.swapRecord } : {}),
      }),
    },
    meta,
  );
  if (!r.ok) {
    const text = await r.text().catch(() => "");
    return err(r.status >= 500 ? 502 : r.status, {
      error: "PdsError",
      message: `putRecord ${a.collection}: ${text.slice(0, 300)}`,
    });
  }
  const out = (await r.json()) as { uri: string; cid: string };
  // The path is the one this route asked for; only the CID is the PDS's.
  await withinBudget(
    ctx,
    followWritten(ctx.index, did, a.collection, {
      uri: `at://${did}/${a.collection}/${a.rkey}`,
      cid: out.cid,
    }),
  );
  return ok({ uri: out.uri, cid: out.cid });
}

async function doDelete(
  ctx: PdsWriteContext,
  did: string,
  session: RestoredSession,
  a: DeleteArgs,
  meta: PdsMeta,
): Promise<HttpServerResponse.HttpServerResponse> {
  const uri = `at://${did}/${a.collection}/${a.rkey}`;
  const r = await pdsCall(
    session,
    `/xrpc/com.atproto.repo.deleteRecord`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        repo: did,
        collection: a.collection,
        rkey: a.rkey,
        ...(a.swapRecord ? { swapRecord: a.swapRecord } : {}),
      }),
    },
    meta,
  );
  if (!r.ok) {
    const text = await r.text().catch(() => "");
    // Already-gone collapses to success so the agent's dedup loop moves on.
    if (r.status === 404 || /not.*locate|InvalidSwap|not.*found/i.test(text)) {
      // A failed swap says the repo holds a DIFFERENT version at this path,
      // not nothing: the version the caller named is gone, which is all the
      // caller asked, but the index row belongs to a record that still
      // exists and stays.
      //
      // Any other answer here is only a claim that the path is empty, and
      // it need not even come from the PDS (a proxy in front of it answers
      // 404 too). The row goes only if the repo proves the path empty.
      if (!/InvalidSwap/i.test(text)) {
        await withinBudget(ctx, followDeleted(ctx.index, did, a.collection, a.rkey));
      }
      return ok({ uri, alreadyGone: true });
    }
    return err(r.status >= 500 ? 502 : r.status, {
      error: "PdsError",
      message: `deleteRecord ${a.collection}: ${text.slice(0, 300)}`,
    });
  }
  await withinBudget(ctx, followDeleted(ctx.index, did, a.collection, a.rkey));
  return ok({ uri });
}

// ---- shared route bodies --------------------------------------------

type WriteCore<A> = (
  ctx: PdsWriteContext,
  did: string,
  session: RestoredSession,
  a: A,
  meta: PdsMeta,
) => Promise<HttpServerResponse.HttpServerResponse>;

/** Invoke a write-core, converting an unexpected promise rejection into a
 *  structured 502 rather than an Effect defect. `Effect.promise` treats a
 *  rejection as an unrecoverable defect, which the HTTP server renders as an
 *  opaque `{unhandled:true,message:"HTTPError"}` 500 — exactly what the
 *  exchange-bootstrap proxyCreate failure surfaced as. A throw from
 *  `session.handle`, `r.json()`, or the OAuth layer should be a legible
 *  upstream error, not a mystery 500. */
function runCore(
  op: string,
  meta: PdsMeta,
  run: () => Promise<HttpServerResponse.HttpServerResponse>,
): Effect.Effect<HttpServerResponse.HttpServerResponse> {
  return Effect.tryPromise({
    try: run,
    catch: (e) =>
      err(502, {
        error: "PdsWriteFailed",
        message: `${op}: ${e instanceof Error ? e.message : String(e)}`,
      }),
  }).pipe(
    Effect.merge,
    // Annotate the upstream PDS round-trip even when it errored — a 4xx/5xx
    // upstream or a slow host is exactly what we want on the span.
    Effect.tap(() =>
      Effect.gen(function* () {
        if (meta.upstreamMs !== undefined)
          yield* Effect.annotateCurrentSpan("pds.upstream_ms", meta.upstreamMs);
        if (meta.upstreamStatus !== undefined)
          yield* Effect.annotateCurrentSpan("pds.upstream_status", meta.upstreamStatus);
        if (meta.restoreMs !== undefined)
          yield* Effect.annotateCurrentSpan("pds.restore_ms", meta.restoreMs);
      }),
    ),
  );
}

/** Restore the session for `did`, or a non-2xx response: 401 when the
 *  session is simply gone, 502 when the restore itself throws (so a broken
 *  OAuth layer is a legible error, not an unhandled defect). */
function sessionOr401(ctx: PdsWriteContext, did: string, meta: PdsMeta = {}) {
  return Effect.gen(function* () {
    const restored = yield* timedRestore(ctx, did, meta);
    if (restored._tag === "Left") {
      const e = restored.left;
      return {
        ok: false as const,
        res: err(502, {
          error: "SessionRestoreFailed",
          message: `restore session for ${did}: ${e instanceof Error ? e.message : String(e)}`,
        }),
      };
    }
    if (!restored.right)
      return {
        ok: false as const,
        res: err(401, {
          error: "AuthRequired",
          message: "underlying ATProto session no longer valid; re-authenticate",
        }),
      };
    return { ok: true as const, session: restored.right };
  });
}

/** Bearer-key route: token -> DID -> session, then body -> args -> core.
 *  Order matches the previous hand-rolled handler exactly. */
function bearerRoute<A extends { collection: string }>(
  ctx: PdsWriteContext,
  op: string,
  parse: (b: Record<string, unknown>) => A | string,
  core: WriteCore<A>,
) {
  return Effect.gen(function* () {
    if (yield* methodNotPost) return err(405, { error: "MethodNotAllowed" });

    const token = yield* bearer;
    if (!token)
      return err(401, { error: "AuthRequired", message: "missing Authorization: Bearer header" });
    const resolved = ctx.accounts.resolveBearerKey(token);
    if (!resolved) return err(401, { error: "AuthRequired", message: "invalid API key" });

    const meta: PdsMeta = {};
    const session = yield* sessionOr401(ctx, resolved.did, meta);
    if (!session.ok) return session.res;

    const parsed = yield* Effect.either(jsonBody);
    if (parsed._tag === "Left")
      return err(400, { error: "InvalidRequest", message: parsed.left.message });

    const a = parse(parsed.right as Record<string, unknown>);
    if (typeof a === "string") return err(400, { error: "InvalidRequest", message: a });

    yield* Effect.annotateCurrentSpan("pds.did", resolved.did);
    yield* Effect.annotateCurrentSpan("pds.collection", a.collection);
    return yield* runCore(op, meta, () => core(ctx, resolved.did, session.session, a, meta));
  }).pipe(Effect.withSpan(`appview.pds.${op}`));
}

/** Internal-secret route: shared-secret header + asserted `did` in body,
 *  then args -> session -> core. Order matches the previous handler. */
function internalRoute<A extends { collection: string }>(
  ctx: PdsWriteContext,
  secret: string,
  op: string,
  parse: (b: Record<string, unknown>) => A | string,
  core: WriteCore<A>,
) {
  return Effect.gen(function* () {
    if (yield* methodNotPost) return err(405, { error: "MethodNotAllowed" });

    const presented = yield* header("x-cocore-internal-secret");
    if (typeof presented !== "string" || !secretEquals(presented, secret))
      return err(403, { error: "Forbidden" });

    const parsed = yield* Effect.either(jsonBody);
    if (parsed._tag === "Left")
      return err(400, { error: "InvalidRequest", message: parsed.left.message });
    const b = parsed.right as Record<string, unknown>;

    if (typeof b.did !== "string" || !b.did.startsWith("did:"))
      return err(400, { error: "InvalidRequest", message: "did required" });
    const did = b.did;

    const a = parse(b);
    if (typeof a === "string") return err(400, { error: "InvalidRequest", message: a });

    const meta: PdsMeta = {};
    const session = yield* sessionOr401(ctx, did, meta);
    if (!session.ok) return session.res;

    yield* Effect.annotateCurrentSpan("pds.did", did);
    yield* Effect.annotateCurrentSpan("pds.collection", a.collection);
    return yield* runCore(op, meta, () => core(ctx, did, session.session, a, meta));
  }).pipe(Effect.withSpan(`appview.internal.pds.${op}`));
}

// ---- internal single-owner session proxy ----------------------------
//
// At login the console hands every user OAuth session here, making the
// AppView the SOLE owner/refresher (refresh tokens are single-use; two
// refreshers cannibalize one token — see the module header). But the
// console UI still needs to read/write the user's PDS (profile, provider
// records, friends, terms, avatar) and mint service-auth JWTs. Rather than
// the console holding a live session and refreshing in parallel, it wraps a
// thin `AppviewBackedSession` whose every `.handle()` lands here. We
// restore the owned session and replay the exact request, returning the
// upstream status + body verbatim — so the console refreshes NOTHING.
//
// The path is allowlisted to the operations the console legitimately
// performs as the user: `com.atproto.repo.*` (record CRUD + uploadBlob)
// and `com.atproto.server.getServiceAuth` (scoped service-auth minting).
// The internal secret is the trust boundary (private-network only), same
// as the write endpoints; the allowlist keeps this from becoming a
// god-mode XRPC proxy.

const ALLOWED_PROXY_PREFIXES = [
  "/xrpc/com.atproto.repo.",
  "/xrpc/com.atproto.server.getServiceAuth",
];

function isAllowedProxyPath(p: string): boolean {
  return ALLOWED_PROXY_PREFIXES.some((pre) => p.startsWith(pre));
}

interface ProxyEnvelope {
  did: string;
  path: string;
  method: string;
  /** Request body forwarded verbatim (already serialized by the console).
   *  Mutually exclusive with `blobB64`. */
  bodyText?: string;
  /** base64 request body for binary ops (uploadBlob). */
  blobB64?: string;
  /** Upstream Content-Type for the request body. */
  contentType?: string;
}

function parseProxy(b: Record<string, unknown>): ProxyEnvelope | string {
  if (typeof b.did !== "string" || !b.did.startsWith("did:")) return "did required";
  if (typeof b.path !== "string") return "path required";
  if (!isAllowedProxyPath(b.path)) return "path not allowed";
  const method = typeof b.method === "string" ? b.method.toUpperCase() : "GET";
  if (b.bodyText !== undefined && typeof b.bodyText !== "string")
    return "bodyText must be a string";
  if (b.blobB64 !== undefined && typeof b.blobB64 !== "string") return "blobB64 must be a string";
  if (b.contentType !== undefined && typeof b.contentType !== "string")
    return "contentType must be a string";
  return {
    did: b.did,
    path: b.path,
    method,
    ...(typeof b.bodyText === "string" ? { bodyText: b.bodyText } : {}),
    ...(typeof b.blobB64 === "string" ? { blobB64: b.blobB64 } : {}),
    ...(typeof b.contentType === "string" ? { contentType: b.contentType } : {}),
  };
}

/** `POST /internal/pds/proxy` — replay a single allowlisted XRPC call using
 *  the AppView-owned session for the asserted DID. The response is an
 *  internal-200 envelope `{ status, bodyText, contentType }` carrying the
 *  UPSTREAM PDS status, so the console shim can reconstruct the exact
 *  `Response` the local session would have produced (incl. a 401 for a dead
 *  session). A restore throw — not an upstream 4xx/5xx — is the only thing
 *  that surfaces as an internal non-2xx. */
function internalProxyRoute(ctx: PdsWriteContext, secret: string) {
  return Effect.gen(function* () {
    if (yield* methodNotPost) return err(405, { error: "MethodNotAllowed" });

    const presented = yield* header("x-cocore-internal-secret");
    if (typeof presented !== "string" || !secretEquals(presented, secret))
      return err(403, { error: "Forbidden" });

    const parsed = yield* Effect.either(jsonBody);
    if (parsed._tag === "Left")
      return err(400, { error: "InvalidRequest", message: parsed.left.message });
    const a = parseProxy(parsed.right as Record<string, unknown>);
    if (typeof a === "string") return err(400, { error: "InvalidRequest", message: a });

    const meta: PdsMeta = {};
    const restored = yield* timedRestore(ctx, a.did, meta);
    if (restored._tag === "Left") {
      const e = restored.left;
      return err(502, {
        error: "SessionRestoreFailed",
        message: `restore session for ${a.did}: ${e instanceof Error ? e.message : String(e)}`,
      });
    }
    if (!restored.right)
      return ok({
        status: 401,
        bodyText: JSON.stringify({
          error: "AuthRequired",
          message: "underlying ATProto session no longer valid; re-authenticate",
        }),
        contentType: "application/json",
      });
    const session = restored.right;

    yield* Effect.annotateCurrentSpan("pds.did", a.did);
    return yield* runCore("proxy", meta, async () => {
      const init = {
        method: a.method,
        headers: a.contentType ? { "content-type": a.contentType } : {},
        body:
          a.blobB64 !== undefined
            ? Buffer.from(a.blobB64, "base64")
            : a.bodyText !== undefined
              ? a.bodyText
              : undefined,
      } as Parameters<RestoredSession["handle"]>[1];
      const r = await pdsCall(session, a.path, init, meta);
      const bodyText = await r.text().catch(() => "");
      return ok({
        status: r.status,
        bodyText,
        contentType: r.headers?.get?.("content-type") ?? "application/json",
      });
    });
  }).pipe(Effect.withSpan("appview.internal.pds.proxy"));
}

/** `GET /internal/pds/session-info?did=` — NON-refreshing read of the owned
 *  session blob. `present` is true only when a stored session still carries
 *  a refresh token (the honest "is the user logged in" signal without
 *  rotating anything); `aud` is the user's PDS URL for display. Lets the
 *  console decide auth without ever calling restore(). */
function internalSessionInfoRoute(ctx: PdsWriteContext, secret: string) {
  return Effect.gen(function* () {
    const presented = yield* header("x-cocore-internal-secret");
    if (typeof presented !== "string" || !secretEquals(presented, secret))
      return err(403, { error: "Forbidden" });

    const sp = yield* searchParams;
    const did = sp.get("did");
    if (!did || !did.startsWith("did:"))
      return err(400, { error: "InvalidRequest", message: "did required" });

    const raw = ctx.accounts.getOAuthSession(did);
    if (!raw) return ok({ present: false, aud: null });
    let aud: string | null = null;
    let hasRefresh = false;
    try {
      const parsed = JSON.parse(raw) as {
        tokenSet?: { aud?: string; refresh_token?: string };
      };
      aud = typeof parsed.tokenSet?.aud === "string" ? parsed.tokenSet.aud : null;
      hasRefresh = Boolean(parsed.tokenSet?.refresh_token);
    } catch {
      /* malformed blob → treat as absent */
    }
    return ok({ present: hasRefresh, aud });
  }).pipe(Effect.withSpan("appview.internal.pds.sessionInfo"));
}

// ---- router builders ------------------------------------------------

/** Public, bearer-key-authed `/pds/*` write endpoints. Canonical paths
 *  only; the parent re-adds `/api/*` aliases via `HttpRouter.prefixAll`. */
export function buildPdsRouter(ctx: PdsWriteContext): HttpRouter.HttpRouter<never, never> {
  return HttpRouter.empty.pipe(
    HttpRouter.all("/pds/createRecord", bearerRoute(ctx, "createRecord", parseCreate, doCreate)),
    HttpRouter.all("/pds/putRecord", bearerRoute(ctx, "putRecord", parsePut, doPut)),
    HttpRouter.all("/pds/deleteRecord", bearerRoute(ctx, "deleteRecord", parseDelete, doDelete)),
  );
}

/** DEPRECATED legacy aliases: `dev.cocore.proxy.{create,put,delete}Record`.
 *  Mounted (with the parent's `/api` prefix) at
 *  `/api/xrpc/dev.cocore.proxy.*` to match the path the console served
 *  before the `/api/pds/*` cutover. They reuse the same bearer-authed
 *  write cores as {@link buildPdsRouter}, so behavior is identical — only
 *  the URL differs. They exist solely so agents still on the old path keep
 *  writing while they upgrade; the canonical surface is `/api/pds/*`.
 *
 *  Removal plan: these stay until usage drains. Watch
 *  `url.path = /api/xrpc/dev.cocore.proxy.*` (or the `deprecated.proxyAlias`
 *  span attribute) in Honeycomb; once it hits zero across a release cycle,
 *  delete this builder and its mount in server.ts. Do NOT add new callers. */
export function buildProxyAliasRouter(ctx: PdsWriteContext): HttpRouter.HttpRouter<never, never> {
  const tag = Effect.annotateCurrentSpan("deprecated.proxyAlias", true);
  return HttpRouter.empty.pipe(
    HttpRouter.all(
      "/xrpc/dev.cocore.proxy.createRecord",
      Effect.zipRight(tag, bearerRoute(ctx, "createRecord", parseCreate, doCreate)),
    ),
    HttpRouter.all(
      "/xrpc/dev.cocore.proxy.putRecord",
      Effect.zipRight(tag, bearerRoute(ctx, "putRecord", parsePut, doPut)),
    ),
    HttpRouter.all(
      "/xrpc/dev.cocore.proxy.deleteRecord",
      Effect.zipRight(tag, bearerRoute(ctx, "deleteRecord", parseDelete, doDelete)),
    ),
  );
}

/** Private, internal-secret-authed `/internal/pds/*` write endpoints. The
 *  caller (the console) asserts the record's owning `did` in the body
 *  after resolving its own bearer key. Only served on the private :8081
 *  listener. */
export function buildInternalPdsRouter(
  ctx: PdsWriteContext,
  secret: string,
): HttpRouter.HttpRouter<never, never> {
  return HttpRouter.empty.pipe(
    HttpRouter.all(
      "/internal/pds/createRecord",
      internalRoute(ctx, secret, "createRecord", parseCreate, doCreate),
    ),
    HttpRouter.all(
      "/internal/pds/putRecord",
      internalRoute(ctx, secret, "putRecord", parsePut, doPut),
    ),
    HttpRouter.all(
      "/internal/pds/deleteRecord",
      internalRoute(ctx, secret, "deleteRecord", parseDelete, doDelete),
    ),
    // Single-owner session proxy + non-refreshing liveness read: let the
    // console run its UI/inference PDS ops and check session liveness
    // through the AppView's owned session, so it never refreshes itself.
    HttpRouter.all("/internal/pds/proxy", internalProxyRoute(ctx, secret)),
    HttpRouter.get("/internal/pds/session-info", internalSessionInfoRoute(ctx, secret)),
  );
}
