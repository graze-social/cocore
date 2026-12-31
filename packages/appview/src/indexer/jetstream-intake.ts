// JetstreamIntake: a filtered wire transport for the Indexer.
//
// RelayFirehose subscribes to the relay's full `subscribeRepos` stream and
// discards everything outside `dev.cocore.*` — on the order of 160 GiB a day
// to keep a few hundred records. This module asks a Jetstream instance to do
// the filtering upstream instead, which brings the stream to well under
// 1 GiB a day.
//
// Jetstream is NOT an authenticated transport: it re-encodes commits as JSON
// and drops the signed commit and MST proof. So we never index what it
// sends. A Jetstream commit event is treated purely as a HINT that
// `at://did/collection/rkey` now has a given CID. For each hint we:
//
//   1. resolve the author's DID document (PDS endpoint + signing key);
//   2. fetch a proof for that one record from the author's own PDS
//      (`com.atproto.sync.getRecord` → a CAR holding the signed commit, the
//      MST path and the record block);
//   3. verify it with `verifyProofs` — the same check @atproto/sync runs on
//      relay commits: commit DID, commit signature, MST path → CID;
//   4. decode the record from the verified block with `cborToLexRecord`.
//
// The (uri, cid, body) that reach the Indexer are therefore byte-for-byte
// what the relay path produces, so the federation invariant holds on either
// transport. A hostile or buggy Jetstream can at worst WITHHOLD hints; it
// cannot make us index a record its author did not sign.
//
// A delete event is a hint too: that `at://did/collection/rkey` is gone. We
// fetch the same proof and drop the indexed row only when the author's
// signed commit shows NOTHING at that path. `sync.getRecord` answers a
// missing record with exactly that: the commit and the MST path to where
// the key would sit. So a forged delete hint cannot evict a record its
// author still holds either.
//
// A delete hint that ends with no answer either way (the PDS served no
// proof, served one that does not verify, or stayed unreachable) leaves the
// row, and is handed to `onUnprovenDelete` so the question is not lost: a
// PDS serves no proof for an account that has just gone inactive, and the
// row would otherwise be served again when the account returns.
//
// The same goes for a create or an update that ends with no answer either
// way. Nothing is indexed, and the hint is handed to `onUnprovenWrite`: the
// record would otherwise never be indexed, because nothing announces it a
// second time when its account is active again.
//
// Delivery is at-least-once. The persisted cursor never moves past an event
// that is still being verified or retried, and a reconnect rewinds a few
// seconds, so a crash or a flaky PDS replays rather than drops. Indexing is
// idempotent (store.upsert is keyed by uri), so replays are harmless.

import { IdResolver, MemoryCache } from "@atproto/identity";
import {
  MST,
  MemoryBlockstore,
  RepoVerificationError,
  cborToLexRecord,
  def,
  formatDataKey,
  readCar,
  readCarWithRoot,
  verifyProofs,
} from "@atproto/repo";
import { logWarn, makeRuntime, metrics, record, type O11yRuntime } from "@cocore/o11y";
import type { Firehose as CocoreFirehose, IndexedRecord, RecordDeletion } from "@cocore/sdk";
import { Effect, Fiber, Metric } from "effect";

import { ALL_COLLECTIONS, RECONNECT_SCHEDULE, superviseRelay } from "./relay-firehose.ts";

const runtime: O11yRuntime = makeRuntime({ serviceName: "cocore-appview" });

/** Bluesky's public Jetstream instances. Cursors are wall-clock microseconds,
 *  so they are portable across instances and we can rotate on reconnect. */
const DEFAULT_JETSTREAM_SERVICES = [
  "wss://jetstream2.us-west.bsky.network/subscribe",
  "wss://jetstream1.us-west.bsky.network/subscribe",
  "wss://jetstream2.us-east.bsky.network/subscribe",
  "wss://jetstream1.us-east.bsky.network/subscribe",
] as const;

/** Rewind applied to the cursor on every (re)connect, per Jetstream's own
 *  guidance, so playback is gapless across instances whose clocks differ. */
const REWIND_US = 5_000_000;
/** With no stored cursor (first boot on this transport) replay this far back
 *  so the switch from the relay leaves no gap. */
const DEFAULT_LOOKBACK_MS = 60 * 60 * 1000;
/** A first event this far past the requested cursor means the instance no
 *  longer holds the window we asked for: events were missed. */
const GAP_WARN_US = 10 * 60 * 1_000_000;
/** Jetstream sends #identity/#account events for every repo regardless of
 *  the collection filter, so a healthy socket is never quiet for long. */
const DEFAULT_STALL_MS = 90_000;
const CURSOR_PERSIST_MS = 5_000;
const LIVENESS_SAMPLE_EVERY = 500;
const PROOF_TIMEOUT_MS = 10_000;
const PROOF_MAX_BYTES = 5 * 1024 * 1024;
/** Backoff between attempts for one hint when the PDS or PLC is unreachable.
 *  About 23 minutes in total, then the hint is dropped and logged. */
const DEFAULT_RETRY_DELAYS_MS = [
  5_000, 15_000, 45_000, 120_000, 300_000, 300_000, 300_000, 300_000,
] as const;
const RECENT_KEYS_MAX = 2_000;

// ---------------------------------------------------------------- wire ----

export type JetstreamEvent =
  | {
      kind: "commit";
      timeUs: number;
      did: string;
      operation: string;
      collection: string;
      rkey: string;
      cid: string | undefined;
    }
  /** An account's hosting status changed. What the event claims (`active`,
   *  `status`) is not kept: the account's PDS is asked instead. */
  | { kind: "account"; timeUs: number; did: string }
  | { kind: "other"; timeUs: number };

/** Parse one Jetstream text frame. Returns null for anything that is not a
 *  well-formed event; the caller ignores those. */
export function parseJetstreamEvent(raw: string): JetstreamEvent | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;
  const evt = parsed as { kind?: unknown; did?: unknown; time_us?: unknown; commit?: unknown };
  if (typeof evt.time_us !== "number" || !Number.isFinite(evt.time_us)) return null;
  if (evt.kind === "account" && typeof evt.did === "string") {
    return { kind: "account", timeUs: evt.time_us, did: evt.did };
  }
  if (evt.kind !== "commit") return { kind: "other", timeUs: evt.time_us };
  const commit = evt.commit as
    | { operation?: unknown; collection?: unknown; rkey?: unknown; cid?: unknown }
    | undefined;
  if (
    typeof evt.did !== "string" ||
    !commit ||
    typeof commit.operation !== "string" ||
    typeof commit.collection !== "string" ||
    typeof commit.rkey !== "string"
  ) {
    return null;
  }
  return {
    kind: "commit",
    timeUs: evt.time_us,
    did: evt.did,
    operation: commit.operation,
    collection: commit.collection,
    rkey: commit.rkey,
    cid: typeof commit.cid === "string" ? commit.cid : undefined,
  };
}

/** Subscribe URL for a Jetstream instance, filtered to `collections`. */
export function buildSubscribeUrl(
  service: string,
  collections: readonly string[],
  cursorUs?: number,
): string {
  const url = new URL(service);
  for (const c of collections) url.searchParams.append("wantedCollections", c);
  if (cursorUs !== undefined) {
    url.searchParams.set("cursor", String(Math.max(0, Math.floor(cursorUs))));
  }
  return url.toString();
}

// -------------------------------------------------------------- cursor ----

/** Tracks the highest cursor that is safe to persist: every event at or
 *  before it has been fully handled. Events that need async work (`begin`)
 *  hold the cursor back until they `end`, however long their retries take. */
export class CursorTracker {
  private last: number | undefined;
  private inflight = new Map<number, number>();

  constructor(initial?: number) {
    this.last = initial;
  }

  /** An event that needed no async work. */
  observe(timeUs: number): void {
    if (this.last === undefined || timeUs > this.last) this.last = timeUs;
  }

  begin(timeUs: number): void {
    this.observe(timeUs);
    this.inflight.set(timeUs, (this.inflight.get(timeUs) ?? 0) + 1);
  }

  end(timeUs: number): void {
    const n = this.inflight.get(timeUs);
    if (n === undefined) return;
    if (n <= 1) this.inflight.delete(timeUs);
    else this.inflight.set(timeUs, n - 1);
  }

  pending(): number {
    let n = 0;
    for (const count of this.inflight.values()) n += count;
    return n;
  }

  safe(): number | undefined {
    let oldest: number | undefined;
    for (const timeUs of this.inflight.keys()) {
      if (oldest === undefined || timeUs < oldest) oldest = timeUs;
    }
    return oldest === undefined ? this.last : oldest - 1;
  }
}

// -------------------------------------------------------- verification ----

/** Where a record lives: all a delete hint names. */
export interface RecordPath {
  did: string;
  collection: string;
  rkey: string;
}

export interface RecordHint extends RecordPath {
  cid: string;
}

/** Network seams. Production uses `defaultIntakeDeps()`; tests inject fakes. */
export interface IntakeDeps {
  resolveIdentity: (
    did: string,
    forceRefresh?: boolean,
  ) => Promise<{ pds: string; signingKey: string }>;
  /** Proof CAR for one record path, or null when the PDS will not serve one
   *  (no such repo, taken down, deactivated). A reference PDS answers a path
   *  that holds no record with a proof of that, not with null. Throws on
   *  anything that may succeed later (network, 429, 5xx). */
  fetchRecordProof: (pds: string, path: RecordPath) => Promise<Uint8Array | null>;
}

export type VerifyOutcome =
  | { kind: "verified"; record: IndexedRecord }
  /** The author's repo no longer holds this CID at this path (updated or
   *  deleted since the hint), or never did. Nothing to index. */
  | { kind: "superseded" }
  /** The PDS served no proof, so nothing says what the path holds. Nothing
   *  to index, and nothing learned. */
  | { kind: "unproven" }
  /** The PDS returned a proof that does not verify against the author's
   *  signing key, even after re-resolving the DID document. */
  | { kind: "rejected"; reason: string };

/** A create or update the index heard of and could not prove: where the
 *  record is said to be, and the CID it is said to have. */
export interface UnprovenWrite {
  uri: string;
  cid: string;
  collection: string;
  repo: string;
  rkey: string;
}

/** Fetch and verify one hinted record. Throws only for transient failures
 *  (identity resolution, network, PDS 5xx); the caller retries those. */
export async function fetchVerifiedRecord(
  deps: IntakeDeps,
  hint: RecordHint,
): Promise<VerifyOutcome> {
  const attempt = async (forceRefresh: boolean): Promise<VerifyOutcome | "bad-proof"> => {
    const { pds, signingKey } = await deps.resolveIdentity(hint.did, forceRefresh);
    const proof = await deps.fetchRecordProof(pds, hint);
    if (proof === null) return { kind: "unproven" };

    let blocks: Awaited<ReturnType<typeof readCar>>["blocks"];
    try {
      // Verifies every block's bytes against its CID.
      ({ blocks } = await readCar(proof));
    } catch {
      return "bad-proof";
    }
    const claimed = blocks.entries().find((entry) => entry.cid.toString() === hint.cid);
    if (!claimed) return { kind: "superseded" };

    try {
      const { verified } = await verifyProofs(
        proof,
        [{ collection: hint.collection, rkey: hint.rkey, cid: claimed.cid }],
        hint.did,
        signingKey,
      );
      if (verified.length !== 1) return { kind: "superseded" };
    } catch (err) {
      if (err instanceof RepoVerificationError) return "bad-proof";
      throw err;
    }

    return {
      kind: "verified",
      record: {
        uri: `at://${hint.did}/${hint.collection}/${hint.rkey}`,
        cid: hint.cid,
        collection: hint.collection,
        repo: hint.did,
        rkey: hint.rkey,
        body: cborToLexRecord(claimed.bytes),
      },
    };
  };

  const first = await attempt(false);
  if (first !== "bad-proof") return first;
  // The signing key may have rotated, or the repo moved PDS. Re-resolve once.
  const second = await attempt(true);
  if (second !== "bad-proof") return second;
  return {
    kind: "rejected",
    reason: "proof does not verify against the signing key in the DID document",
  };
}

export type PathOutcome =
  /** The author's signed commit holds this record at the path. */
  | { kind: "verified"; record: IndexedRecord }
  /** The author's signed commit holds nothing at the path. */
  | { kind: "absent" }
  /** The PDS served no proof, so nothing says what the path holds. */
  | { kind: "unproven" }
  /** The PDS returned a proof that does not verify against the author's
   *  signing key, even after re-resolving the DID document. */
  | { kind: "rejected"; reason: string };

/** Fetch and verify what one path holds in its author's repo right now,
 *  whatever CID that is. For a path the index was told about and could not
 *  see: the answer is the repo's, so it does not matter which hint was heard
 *  last. Throws only for transient failures; the caller retries those. */
export async function fetchVerifiedRecordAt(
  deps: IntakeDeps,
  path: RecordPath,
): Promise<PathOutcome> {
  const attempt = async (forceRefresh: boolean): Promise<PathOutcome | "bad-proof"> => {
    const { pds, signingKey } = await deps.resolveIdentity(path.did, forceRefresh);
    const proof = await deps.fetchRecordProof(pds, path);
    if (proof === null) return { kind: "unproven" };

    // From here on there is no request, only arithmetic over the bytes the
    // PDS served. Whatever fails is the proof's fault, not a passing one.
    try {
      // Verifies every block's bytes against its CID.
      const { root, blocks } = await readCarWithRoot(proof);
      // Read, and not yet believed: what the commit in the proof says the
      // path holds. That is the one claim to have checked. A claim for each
      // block in the proof would let a padded proof cost a decode per block.
      const storage = new MemoryBlockstore(blocks);
      const commit = await storage.readObj(root, def.commit);
      const said = await MST.load(storage, commit.data).get(
        formatDataKey(path.collection, path.rkey),
      );
      // The check: the commit is this author's, signed by the key in their
      // DID document, and its tree holds exactly that at the path.
      const { verified } = await verifyProofs(
        proof,
        [{ collection: path.collection, rkey: path.rkey, cid: said }],
        path.did,
        signingKey,
      );
      if (verified.length !== 1) return "bad-proof";
      if (said === null) return { kind: "absent" };
      const bytes = blocks.get(said);
      if (!bytes) return "bad-proof";
      return {
        kind: "verified",
        record: {
          uri: `at://${path.did}/${path.collection}/${path.rkey}`,
          cid: said.toString(),
          collection: path.collection,
          repo: path.did,
          rkey: path.rkey,
          body: cborToLexRecord(bytes),
        },
      };
    } catch {
      return "bad-proof";
    }
  };

  const first = await attempt(false);
  if (first !== "bad-proof") return first;
  // The signing key may have rotated, or the repo moved PDS. Re-resolve once.
  const second = await attempt(true);
  if (second !== "bad-proof") return second;
  return {
    kind: "rejected",
    reason: "the proof served does not verify against the author's DID document",
  };
}

export type DeletionOutcome =
  /** The author's signed commit holds nothing at this path. */
  | { kind: "deleted" }
  /** The repo holds a record at this path (again): it was re-created since
   *  the hint, or the hint was false. The row stays. */
  | { kind: "superseded" }
  /** The PDS served no proof, so nothing says the record is gone. The row
   *  stays. */
  | { kind: "unproven" }
  /** The PDS returned a proof that does not verify against the author's
   *  signing key, even after re-resolving the DID document. */
  | { kind: "rejected"; reason: string };

/** Fetch and verify that one hinted path is empty in its author's repo.
 *  Throws only for transient failures; the caller retries those. */
export async function fetchVerifiedDeletion(
  deps: IntakeDeps,
  path: RecordPath,
): Promise<DeletionOutcome> {
  const attempt = async (forceRefresh: boolean): Promise<DeletionOutcome | "bad-proof"> => {
    const { pds, signingKey } = await deps.resolveIdentity(path.did, forceRefresh);
    const proof = await deps.fetchRecordProof(pds, path);
    if (proof === null) return { kind: "unproven" };

    try {
      // Verifies every block's bytes against its CID.
      await readCar(proof);
    } catch {
      return "bad-proof";
    }
    try {
      // A null CID claims absence: the commit is signed by the author and
      // its MST has no entry for this key.
      const { verified } = await verifyProofs(
        proof,
        [{ collection: path.collection, rkey: path.rkey, cid: null }],
        path.did,
        signingKey,
      );
      return verified.length === 1 ? { kind: "deleted" } : { kind: "superseded" };
    } catch (err) {
      if (err instanceof RepoVerificationError) return "bad-proof";
      throw err;
    }
  };

  const first = await attempt(false);
  if (first !== "bad-proof") return first;
  // The signing key may have rotated, or the repo moved PDS. Re-resolve once.
  const second = await attempt(true);
  if (second !== "bad-proof") return second;
  return {
    kind: "rejected",
    reason: "proof does not verify against the signing key in the DID document",
  };
}

/** A PDS endpoint comes out of a DID document, which anyone can write. Only
 *  fetch from public https origins so a crafted document cannot point the
 *  AppView at loopback, link-local or in-cluster addresses. */
export function isPublicHttpsOrigin(endpoint: string): boolean {
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    return false;
  }
  if (url.protocol !== "https:") return false;
  const host = url.hostname.toLowerCase();
  if (host === "localhost" || !host.includes(".")) return false;
  if (/^[\d.]+$/.test(host) || host.startsWith("[")) return false;
  return !/\.(localhost|local|internal|svc|lan|home|arpa)$/.test(host);
}

/** How long a cached DID document is used as is, and how long at most. Short
 *  on purpose: the document names the key every proof is checked against,
 *  and a key that has been rotated away must stop being accepted soon. */
const IDENTITY_FRESH_MS = 60_000;
const IDENTITY_MAX_MS = 5 * 60_000;

/** Production network seams: PLC / did:web via @atproto/identity, and the
 *  author's PDS over HTTPS.
 *
 *  `cacheIdentity` keeps resolved DID documents for a few minutes. The
 *  intake does without. The write routes ask for a proof on every write an
 *  account makes, and would otherwise resolve the same document each time.
 *  A proof that fails against a cached document is tried once more against
 *  a fresh one (`forceRefresh`), so a rotated key is picked up at once. */
export function defaultIntakeDeps(opts: { cacheIdentity?: boolean } = {}): IntakeDeps {
  const idResolver = new IdResolver({
    timeout: 5_000,
    ...(opts.cacheIdentity
      ? { didCache: new MemoryCache(IDENTITY_FRESH_MS, IDENTITY_MAX_MS) }
      : {}),
  });
  return {
    resolveIdentity: async (did, forceRefresh) => {
      const data = await idResolver.did.resolveAtprotoData(did, forceRefresh);
      return { pds: data.pds, signingKey: data.signingKey };
    },
    fetchRecordProof: async (pds, path) => {
      if (!isPublicHttpsOrigin(pds)) {
        console.error(`repo proof: not fetching ${path.did} from non-public PDS "${pds}"`);
        return null;
      }
      const url = new URL("/xrpc/com.atproto.sync.getRecord", pds);
      url.searchParams.set("did", path.did);
      url.searchParams.set("collection", path.collection);
      url.searchParams.set("rkey", path.rkey);
      const res = await fetch(url, {
        headers: { accept: "application/vnd.ipld.car" },
        signal: AbortSignal.timeout(PROOF_TIMEOUT_MS),
      });
      if (res.status === 429 || res.status >= 500) {
        throw new Error(`getRecord ${res.status} from ${url.host}`);
      }
      // Any other non-2xx is the PDS saying it will not serve this record
      // (RecordNotFound, RepoNotFound, takendown, deactivated).
      if (!res.ok) return null;
      const bytes = new Uint8Array(await res.arrayBuffer());
      if (bytes.byteLength > PROOF_MAX_BYTES) {
        throw new Error(`getRecord proof from ${url.host} is ${bytes.byteLength} bytes`);
      }
      return bytes;
    },
  };
}

// -------------------------------------------------------------- socket ----

interface IntakeSocket {
  close(): void;
}

export interface SocketHandlers {
  onMessage: (data: string) => void;
  /** The socket is gone, for any reason. Called at most once. */
  onClose: (reason: string) => void;
}

export type SocketFactory = (url: string, handlers: SocketHandlers) => IntakeSocket;

const webSocketFactory: SocketFactory = (url, handlers) => {
  const ws = new WebSocket(url);
  ws.addEventListener("message", (ev) => {
    if (typeof ev.data === "string") handlers.onMessage(ev.data);
  });
  ws.addEventListener("close", (ev) => handlers.onClose(`closed code=${ev.code}`));
  ws.addEventListener("error", () => handlers.onClose("socket error"));
  return { close: () => ws.close() };
};

// -------------------------------------------------------------- intake ----

export interface JetstreamIntakeOpts {
  /** Jetstream subscribe URLs, tried in rotation. Defaults to Bluesky's
   *  public instances. */
  services?: readonly string[];
  /** Cocore Firehose to fan verified records and verified deletions into.
   *  Omit to run in shadow mode: records are fetched and verified, reported
   *  through `onRecord`, and never dispatched; deletions are verified and
   *  counted, and nothing is removed. */
  out?: CocoreFirehose;
  /** Called for every verified record, before dispatch. */
  onRecord?: (rec: IndexedRecord, eventTimeMs: number) => void;
  /** Called for every hint that ended without a record to index. */
  onSkipped?: (
    rec: { uri: string; cid: string },
    reason: "superseded" | "rejected" | "dropped",
    eventTimeMs: number,
  ) => void;
  /** Called for every delete hint that ended with no answer either way: the
   *  author's PDS served no proof, served one that does not verify, or
   *  stayed unreachable past the retry budget. The row was left in place.
   *  The callee remembers the path, so the proof is asked for again when the
   *  account's PDS says it is active (see account-status.ts). It must return
   *  quickly. Omit in shadow mode. */
  onUnprovenDelete?: (del: RecordDeletion) => void;
  /** The same for a create or update hint: nothing was indexed, and the
   *  callee remembers the hint so the proof is asked for again. Called only
   *  for the newest hint in hand for its record: when a later one arrived
   *  meanwhile, that one says what the path holds. It must return quickly.
   *  Omit in shadow mode. */
  onUnprovenWrite?: (write: UnprovenWrite) => void;
  /** Called with the DID of every account event. Jetstream sends these for
   *  every repo on the network, whatever the collection filter, and like
   *  everything it sends they are unauthenticated: the callee asks the
   *  account's PDS (see account-status.ts). It must return quickly and
   *  remember the DID itself; the cursor moves on as soon as it returns.
   *  Omit in shadow mode. */
  onAccount?: (did: string) => void;
  /** Stored cursor (unix microseconds). Absent → start `lookbackMs` ago. */
  initialCursor?: number;
  lookbackMs?: number;
  /** Durably store the cursor. Called every few seconds when it has moved. */
  setCursor?: (cursorUs: number) => Promise<void>;
  deps?: IntakeDeps;
  connect?: SocketFactory;
  retryDelaysMs?: readonly number[];
  stallMs?: number;
}

export interface JetstreamIntakeStats {
  hints: number;
  verified: number;
  /** Record hints with nothing to index: the repo holds something else at
   *  that path by now, or its PDS served no proof at all. Delete hints for a
   *  path that holds a record again are counted here too. */
  superseded: number;
  rejected: number;
  retried: number;
  dropped: number;
  gaps: number;
  /** Delete hints whose record the author's repo provably no longer holds. */
  deleted: number;
  /** Delete hints that removed nothing: the PDS served no proof that the
   *  record is gone. Each is passed to `onUnprovenDelete`, as is a delete
   *  hint counted under `rejected` or `dropped`. */
  unproven: number;
  pending: number;
  cursorUs: number | null;
}

interface Job {
  /** A create or update carries the CID to verify; a delete carries none. */
  hint: RecordHint | RecordPath;
  uri: string;
  key: string;
  timeUs: number;
  attempt: number;
}

function isRecordHint(hint: RecordHint | RecordPath): hint is RecordHint {
  return "cid" in hint;
}

function uriOf(path: RecordPath): string {
  return `at://${path.did}/${path.collection}/${path.rkey}`;
}

/** What a delete hint is keyed by where a record hint has its CID. It is
 *  not a CID, so the two kinds of key cannot collide. */
const DELETE_KEY = "deleted";

export class JetstreamIntake {
  private services: readonly string[];
  private opts: JetstreamIntakeOpts;
  private deps: IntakeDeps;
  private connect: SocketFactory;
  private retryDelays: readonly number[];
  private stallMs: number;
  private wanted: Set<string>;
  private tracker: CursorTracker;
  private fiber?: Fiber.RuntimeFiber<void, unknown>;
  private persistTimer?: ReturnType<typeof setInterval>;
  private retryTimers = new Set<ReturnType<typeof setTimeout>>();
  /** Hints being verified or waiting on a retry, by `uri@cid`. */
  private active = new Set<string>();
  /** Hints recently settled, so a reconnect rewind does not refetch them. */
  private recent = new Set<string>();
  /** The key of the newest hint in hand for each URI that has one. */
  private latest = new Map<string, string>();
  /** Keys of hints in hand that were seen again while in hand. */
  private seenAgain = new Set<string>();
  /** Verification runs one hint at a time, first attempts and retries
   *  alike, each from its fetch to its effect on the index. A hint's answer
   *  is the repo at the moment its PDS was asked, so two of them overlapping
   *  could apply the older answer last. */
  private queue: Promise<void> = Promise.resolve();
  private attempts = 0;
  private lastPersisted: number | undefined;
  private lastEventAt = 0;
  private eventCount = 0;
  private stopped = false;
  private counts = {
    hints: 0,
    verified: 0,
    superseded: 0,
    rejected: 0,
    retried: 0,
    dropped: 0,
    gaps: 0,
    deleted: 0,
    unproven: 0,
  };

  constructor(opts: JetstreamIntakeOpts = {}) {
    this.opts = opts;
    this.services =
      opts.services && opts.services.length > 0 ? opts.services : DEFAULT_JETSTREAM_SERVICES;
    this.deps = opts.deps ?? defaultIntakeDeps();
    this.connect = opts.connect ?? webSocketFactory;
    this.retryDelays = opts.retryDelaysMs ?? DEFAULT_RETRY_DELAYS_MS;
    this.stallMs = opts.stallMs ?? DEFAULT_STALL_MS;
    this.wanted = new Set<string>(ALL_COLLECTIONS);
    const lookbackMs = opts.lookbackMs ?? DEFAULT_LOOKBACK_MS;
    this.tracker = new CursorTracker(opts.initialCursor ?? (Date.now() - lookbackMs) * 1000);
  }

  start(): void {
    if (this.fiber) return;
    this.stopped = false;
    this.persistTimer = setInterval(() => void this.persistCursor(), CURSOR_PERSIST_MS);
    this.fiber = runtime.runFork(superviseRelay(() => this.connectOnce(), RECONNECT_SCHEDULE));
  }

  async stop(): Promise<void> {
    this.stopped = true;
    const fiber = this.fiber;
    this.fiber = undefined;
    if (this.persistTimer) clearInterval(this.persistTimer);
    for (const timer of this.retryTimers) clearTimeout(timer);
    this.retryTimers.clear();
    if (fiber) await runtime.runPromise(Fiber.interrupt(fiber)).catch(() => {});
    // Let the hint in hand finish so its cursor movement is not lost.
    await this.queue.catch(() => {});
    await this.persistCursor();
  }

  /** Same shape as `RelayFirehose.getLiveness()`. */
  getLiveness(): { lastEventAt: string | null; idleMs: number | null } {
    if (this.lastEventAt === 0) return { lastEventAt: null, idleMs: null };
    return {
      lastEventAt: new Date(this.lastEventAt).toISOString(),
      idleMs: Date.now() - this.lastEventAt,
    };
  }

  getStats(): JetstreamIntakeStats {
    return {
      ...this.counts,
      pending: this.tracker.pending(),
      cursorUs: this.tracker.safe() ?? null,
    };
  }

  /** Resolves once every hint received so far has been verified, dropped or
   *  parked on a retry timer. */
  async idle(): Promise<void> {
    await this.queue;
  }

  /** One subscription attempt. The supervisor retries this same Effect value,
   *  so the instance and cursor are chosen inside `suspend`: each attempt
   *  rotates to the next instance and resumes from the current safe cursor. */
  private connectOnce(): Effect.Effect<void, Error> {
    return Effect.suspend(() => {
      const service = this.services[this.attempts % this.services.length] ?? this.services[0]!;
      this.attempts += 1;
      const safe = this.tracker.safe();
      const cursor = safe === undefined ? undefined : Math.max(0, safe - REWIND_US);
      return this.subscribe(service, cursor);
    });
  }

  private subscribe(service: string, cursor: number | undefined): Effect.Effect<void, Error> {
    const url = buildSubscribeUrl(service, ALL_COLLECTIONS, cursor);

    return Effect.async<void, Error>((resume) => {
      let settled = false;
      let first = true;
      let lastMessageAt = Date.now();
      let socket: IntakeSocket | undefined;
      let watchdog: ReturnType<typeof setInterval> | undefined;

      const end = (reason: string | null) => {
        if (settled) return;
        settled = true;
        if (watchdog) clearInterval(watchdog);
        socket?.close();
        if (reason !== null) resume(Effect.fail(new Error(reason)));
      };

      socket = this.connect(url, {
        onMessage: (data) => {
          if (settled) return;
          lastMessageAt = Date.now();
          const evt = parseJetstreamEvent(data);
          if (!evt) return;
          if (first) {
            first = false;
            if (cursor !== undefined && evt.timeUs - cursor > GAP_WARN_US) {
              this.reportGap(service, cursor, evt.timeUs);
            }
          }
          this.handleEvent(evt);
        },
        onClose: (reason) => end(`jetstream ${service}: ${reason}`),
      });
      if (settled) socket.close();

      watchdog = setInterval(
        () => {
          if (Date.now() - lastMessageAt > this.stallMs) {
            end(`jetstream ${service}: no events for ${this.stallMs}ms`);
          }
        },
        Math.max(1_000, Math.floor(this.stallMs / 4)),
      );

      return Effect.sync(() => end(null));
    }).pipe(
      Effect.withSpan("jetstream.subscribe", { attributes: { "jetstream.service": service } }),
      Effect.tapError((err) =>
        logWarn("jetstream-intake subscription dropped; reconnecting", {
          service,
          cursor: this.tracker.safe(),
          error: err.message,
        }),
      ),
    );
  }

  private reportGap(service: string, cursor: number, firstUs: number): void {
    this.counts.gaps += 1;
    record(runtime, Metric.increment(metrics.intakeRecords("gap")));
    runtime.runFork(
      logWarn("jetstream-intake cursor is older than the instance retains; events were missed", {
        service,
        cursor,
        firstEventUs: firstUs,
        gapSeconds: Math.round((firstUs - cursor) / 1_000_000),
      }),
    );
  }

  private handleEvent(evt: JetstreamEvent): void {
    if (evt.kind === "account") this.noteAccount(evt.did);
    this.lastEventAt = Date.now();
    if (++this.eventCount % LIVENESS_SAMPLE_EVERY === 0) {
      record(runtime, Metric.increment(metrics.relayEvents));
    }
    if (evt.kind !== "commit" || !this.wanted.has(evt.collection)) {
      // #identity / #account noise, and anything outside the cocore
      // collections.
      this.tracker.observe(evt.timeUs);
      return;
    }
    const path: RecordPath = { did: evt.did, collection: evt.collection, rkey: evt.rkey };
    const uri = uriOf(path);
    let hint: RecordHint | RecordPath;
    let key: string;
    if (evt.operation === "delete") {
      hint = path;
      key = `${uri}@${DELETE_KEY}`;
    } else if ((evt.operation === "create" || evt.operation === "update") && evt.cid) {
      hint = { ...path, cid: evt.cid };
      key = `${uri}@${evt.cid}`;
    } else {
      this.tracker.observe(evt.timeUs);
      return;
    }
    const inHand = this.active.has(key);
    if (!inHand && this.recent.has(key)) {
      this.tracker.observe(evt.timeUs);
      return;
    }
    // `recent` exists so a reconnect's replay is not fetched twice. It must
    // not outlive a change of state at the same URI: after a delete, the
    // same bytes written again carry the same CID and have to be indexed
    // again; after a write, a second delete has to be acted on again.
    if (isRecordHint(hint)) this.recent.delete(`${uri}@${DELETE_KEY}`);
    else this.forgetRecent(uri);
    // This event is now the newest thing known about the URI. Only the hint
    // that is still the newest when it settles is remembered (see `settle`).
    this.latest.set(uri, key);
    if (inHand) {
      // The same hint is in hand already. Its PDS may have been asked before
      // this event happened (a delete, a write back, and this second delete,
      // all while the first delete waits on a retry), so what it brings back
      // can predate this event. Have it ask once more when it is done.
      this.seenAgain.add(key);
      this.tracker.observe(evt.timeUs);
      return;
    }
    this.counts.hints += 1;
    this.active.add(key);
    this.tracker.begin(evt.timeUs);
    const job: Job = { hint, uri, key, timeUs: evt.timeUs, attempt: 0 };
    this.enqueue(job);
  }

  /** Put a hint at the back of the queue. A failure inside one hint must
   *  not end the chain: every later hint would be skipped. */
  private enqueue(job: Job): void {
    this.queue = this.queue
      .then(() => this.process(job))
      .catch((e: unknown) => {
        console.error(`jetstream-intake: ${job.key} failed: ${(e as Error).message}`);
      });
  }

  /** Forget every settled hint for one URI. */
  private forgetRecent(uri: string): void {
    const prefix = `${uri}@`;
    for (const key of this.recent) {
      if (key.startsWith(prefix)) this.recent.delete(key);
    }
  }

  private async process(job: Job): Promise<void> {
    if (this.stopped) return;
    const hint = job.hint;
    if (!isRecordHint(hint)) {
      await this.processDeletion(job, hint);
      return;
    }
    let outcome: VerifyOutcome;
    try {
      outcome = await fetchVerifiedRecord(this.deps, hint);
    } catch (err) {
      this.retryOrDrop(job, err);
      return;
    }
    if (outcome.kind === "verified") {
      this.counts.verified += 1;
      try {
        this.opts.onRecord?.(outcome.record, Math.floor(job.timeUs / 1000));
      } catch (e) {
        console.error(`jetstream-intake: onRecord failed: ${(e as Error).message}`);
      }
      if (this.opts.out) await this.opts.out.dispatch(outcome.record);
    } else if (outcome.kind === "superseded" || outcome.kind === "unproven") {
      // Counted together, as they always were: either way there was no
      // record to index. Only the second leaves a question behind.
      this.counts.superseded += 1;
      this.reportSkipped(job, "superseded");
      if (outcome.kind === "unproven") this.noteUnprovenWrite(job, hint);
    } else {
      this.counts.rejected += 1;
      console.error(`jetstream-intake: rejected ${job.key}: ${outcome.reason}`);
      this.reportSkipped(job, "rejected");
      this.noteUnprovenWrite(job, hint);
    }
    const counted = outcome.kind === "unproven" ? "superseded" : outcome.kind;
    record(runtime, Metric.increment(metrics.intakeRecords(counted)));
    this.finish(job);
  }

  /** A delete hint: remove the indexed row only on proof that the author's
   *  repo holds nothing at that path. Every other outcome leaves the row,
   *  and one that leaves the question open is passed on to be asked again. */
  private async processDeletion(job: Job, path: RecordPath): Promise<void> {
    let outcome: DeletionOutcome;
    try {
      outcome = await fetchVerifiedDeletion(this.deps, path);
    } catch (err) {
      this.retryOrDrop(job, err);
      return;
    }
    if (outcome.kind === "deleted") {
      this.counts.deleted += 1;
      const deletion: RecordDeletion = {
        uri: uriOf(path),
        collection: path.collection,
        repo: path.did,
        rkey: path.rkey,
      };
      if (this.opts.out) await this.opts.out.dispatchDelete(deletion);
    } else if (outcome.kind === "superseded") {
      this.counts.superseded += 1;
    } else if (outcome.kind === "unproven") {
      this.counts.unproven += 1;
      console.error(
        `jetstream-intake: delete hint for ${uriOf(path)} left alone: its PDS served no proof that the record is gone`,
      );
      this.noteUnprovenDelete(path);
    } else {
      this.counts.rejected += 1;
      console.error(`jetstream-intake: rejected ${job.key}: ${outcome.reason}`);
      this.noteUnprovenDelete(path);
    }
    record(runtime, Metric.increment(metrics.intakeRecords(outcome.kind)));
    this.finish(job);
  }

  private noteUnprovenDelete(path: RecordPath): void {
    try {
      this.opts.onUnprovenDelete?.({
        uri: uriOf(path),
        collection: path.collection,
        repo: path.did,
        rkey: path.rkey,
      });
    } catch (e) {
      console.error(`jetstream-intake: onUnprovenDelete failed: ${(e as Error).message}`);
    }
  }

  private noteUnprovenWrite(job: Job, hint: RecordHint): void {
    // Only the newest hint for a record is worth asking about again. If a
    // later one arrived while this one was in hand (an update, or a delete),
    // that one says what the path holds now, and is remembered in its turn
    // if it cannot be proven either.
    if (this.latest.get(job.uri) !== job.key) return;
    try {
      this.opts.onUnprovenWrite?.({
        uri: job.uri,
        cid: hint.cid,
        collection: hint.collection,
        repo: hint.did,
        rkey: hint.rkey,
      });
    } catch (e) {
      console.error(`jetstream-intake: onUnprovenWrite failed: ${(e as Error).message}`);
    }
  }

  /** A hint has its answer. If the same hint arrived again while it was in
   *  hand, the answer may be older than that arrival: ask once more. */
  private finish(job: Job): void {
    if (this.seenAgain.delete(job.key) && !this.stopped) {
      job.attempt = 0;
      this.enqueue(job);
      return;
    }
    this.settle(job);
  }

  private retryOrDrop(job: Job, err: unknown): void {
    const message = err instanceof Error ? err.message : String(err);
    const delay = this.retryDelays[job.attempt];
    if (delay === undefined) {
      this.counts.dropped += 1;
      record(runtime, Metric.increment(metrics.intakeRecords("dropped")));
      console.error(
        `jetstream-intake: giving up on ${job.key} after ${job.attempt + 1} attempts: ${message}`,
      );
      this.reportSkipped(job, "dropped");
      // A hint that was never answered is still a question.
      if (isRecordHint(job.hint)) this.noteUnprovenWrite(job, job.hint);
      else this.noteUnprovenDelete(job.hint);
      // `finish`, not `settle`: if the same hint arrived again while this one
      // was failing, that arrival has had no attempt of its own yet.
      this.finish(job);
      return;
    }
    job.attempt += 1;
    this.counts.retried += 1;
    const timer = setTimeout(() => {
      this.retryTimers.delete(timer);
      // Through the queue, like a first attempt. Run on its own, a retry's
      // fetch could overlap a newer hint for the same record and land after
      // it: a delete's proof of absence applied over a record that had been
      // written back in between, or the reverse.
      this.enqueue(job);
    }, delay);
    this.retryTimers.add(timer);
  }

  private reportSkipped(job: Job, reason: "superseded" | "rejected" | "dropped"): void {
    // `onSkipped` reports records that were hinted and not indexed. A delete
    // hint never had a record to index.
    if (!isRecordHint(job.hint)) return;
    const { cid } = job.hint;
    try {
      this.opts.onSkipped?.({ uri: uriOf(job.hint), cid }, reason, Math.floor(job.timeUs / 1000));
    } catch (e) {
      console.error(`jetstream-intake: onSkipped failed: ${(e as Error).message}`);
    }
  }

  private settle(job: Job): void {
    this.active.delete(job.key);
    this.seenAgain.delete(job.key);
    // Remember a hint as handled only if nothing newer arrived for its URI
    // while it was in hand. A delete that waited on a retry and finishes
    // after the record was written back must not leave its key behind: the
    // next real delete of that record would look like a replay of it and be
    // skipped. The same goes for a write that finishes after a delete.
    if (this.latest.get(job.uri) === job.key) {
      this.latest.delete(job.uri);
      this.recent.add(job.key);
      if (this.recent.size > RECENT_KEYS_MAX) {
        const oldest = this.recent.values().next().value;
        if (oldest !== undefined) this.recent.delete(oldest);
      }
    }
    this.tracker.end(job.timeUs);
  }

  private async persistCursor(): Promise<void> {
    const cursor = this.tracker.safe();
    if (cursor === undefined || cursor === this.lastPersisted || !this.opts.setCursor) return;
    try {
      await this.opts.setCursor(cursor);
      this.lastPersisted = cursor;
    } catch (e) {
      console.error(`jetstream-intake: setCursor failed: ${(e as Error).message}`);
    }
  }

  private noteAccount(did: string): void {
    try {
      this.opts.onAccount?.(did);
    } catch (e) {
      console.error(`jetstream-intake: onAccount failed: ${(e as Error).message}`);
    }
  }
}
