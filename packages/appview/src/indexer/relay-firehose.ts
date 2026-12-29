// RelayFirehose: real wire transport for the Indexer.
//
// Wraps @atproto/sync's Firehose so cocore code can subscribe to a
// relay's `com.atproto.sync.subscribeRepos` stream and dispatch
// every cocore record into our in-process Firehose (the seam in
// @cocore/sdk/firehose). Once started, two AppView operators
// running this against the same relay get byte-identical state for
// every cocore record — that's the federation invariant the
// project leans on.
//
// Each #commit event carries an array of ops; we filter to cocore
// collections and convert creates and updates into IndexedRecord shapes,
// and deletes into RecordDeletion shapes, so the index stops holding a
// record its author removed.

import {
  Firehose as AtFirehose,
  FirehoseSubscriptionError,
  MemoryRunner,
  type Event as AtEvent,
} from "@atproto/sync";
import { IdResolver } from "@atproto/identity";
import { logWarn, makeRuntime, metrics, record, type O11yRuntime } from "@cocore/o11y";
import {
  COLLECTIONS,
  type CollectionId,
  type Firehose as CocoreFirehose,
  type IndexedRecord,
  type RecordDeletion,
} from "@cocore/sdk";
import { Effect, Fiber, Metric, Schedule } from "effect";

/** All cocore collections the firehose listens for. `COLLECTIONS`
 *  itself only enumerates `dev.cocore.compute.*` (the receipt-side
 *  records); we additionally subscribe to the account lexicons
 *  (profile, tokenGrant, friend, tokenPatronage) so the AppView's
 *  discovery directory + profile pages + incoming-friends UI have
 *  the data they need. New account NSIDs land here when they ship. */
const ACCOUNT_COLLECTIONS = [
  "dev.cocore.account.profile",
  "dev.cocore.account.tokenGrant",
  "dev.cocore.account.tokenPatronage",
  "dev.cocore.account.friend",
] as const;

/** Shared with the Jetstream intake so both transports index the same set. */
export const ALL_COLLECTIONS = [...COLLECTIONS, ...ACCOUNT_COLLECTIONS];

const COLLECTION_SET = new Set<string>(ALL_COLLECTIONS);

// One o11y runtime for the module — provides the tracing layer that
// `Effect.withSpan` reports through and the logger `logWarn` flows to.
// A no-op until OTEL_EXPORTER_OTLP_* is set (see @cocore/o11y).
const runtime: O11yRuntime = makeRuntime({ serviceName: "cocore-appview" });

// Supervised reconnect backoff for the relay subscription. Jittered
// exponential starting at 1s, capped at 30s via `either(spaced(30s))`
// (`either` takes the shorter of the two delays, so once the
// exponential growth passes 30s the 30s schedule wins). Recurs
// forever, so a dropped subscription always tries to reconnect.
export const RECONNECT_SCHEDULE = Schedule.exponential("1 second").pipe(
  Schedule.jittered,
  Schedule.either(Schedule.spaced("30 seconds")),
);

/** Signals a relay subscription that ENDED cleanly rather than errored — the
 *  @atproto/sync stream's `start()` promise resolved (server close, idle
 *  cutoff, graceful EOF). We convert it into a retryable failure so the
 *  supervised backoff reconnects; see `start()`. Before this, a clean end
 *  silently terminated the supervisor fiber and the relay never came back —
 *  the indexer-starvation half of the 2026-06 settlement stall. */
export class RelayStreamEnded extends Error {
  constructor(message = "relay subscription ended; reconnecting") {
    super(message);
    this.name = "RelayStreamEnded";
  }
}

/** Compose one relay connection attempt into a forever-reconnecting
 *  supervised effect. The fix at the heart of the 2026-06 indexer stall: a
 *  CLEAN stream end (connect resolves) is turned into a `RelayStreamEnded`
 *  failure so `Effect.retry` reconnects it — previously only an ERROR triggered
 *  a reconnect, so a graceful upstream close silently ended the supervisor and
 *  the relay never came back. A drop (connect fails) retries as before.
 *  `onAttemptEnd` fires once per terminated attempt (clean or errored) for
 *  logging. Exported so the reconnect-on-clean-end contract is unit-testable
 *  without a live socket. */
export function superviseRelay<E>(
  connect: () => Effect.Effect<void, E>,
  schedule: Schedule.Schedule<unknown, unknown>,
  onAttemptEnd?: (err: E | RelayStreamEnded) => void,
): Effect.Effect<void, E | RelayStreamEnded> {
  return connect().pipe(
    Effect.zipRight(Effect.fail(new RelayStreamEnded())),
    Effect.tapError((err) => (onAttemptEnd ? Effect.sync(() => onAttemptEnd(err)) : Effect.void)),
    Effect.retry(schedule),
  );
}

/** One-line description of a per-event relay error. @atproto/sync wraps the
 *  real failure (`cause`) in a generic "error in parsing and authenticating
 *  firehose event", so logging `message` alone hides what actually went wrong
 *  — the blind spot in the 2026-11-30 AppView OOM, where that line flooded the
 *  log with no way to tell a bad signature from a failed DID lookup. Parse
 *  errors also carry the raw event; include its repo + seq so a flood can be
 *  attributed to specific repos. */
export function describeRelayError(err: Error): string {
  const parts = [err.message];
  const cause = (err as { cause?: unknown }).cause;
  if (cause !== undefined) {
    const name = cause instanceof Error && cause.name !== "Error" ? `${cause.name}: ` : "";
    parts.push(`cause=${name}${cause instanceof Error ? cause.message : String(cause)}`);
  }
  const event = (err as { event?: { repo?: unknown; did?: unknown; seq?: unknown } }).event;
  if (event && typeof event === "object") {
    const repo = event.repo ?? event.did;
    if (typeof repo === "string") parts.push(`repo=${repo}`);
    if (typeof event.seq === "number") parts.push(`seq=${event.seq}`);
  }
  return parts.join(" ");
}

// Record one relay liveness tick every Nth upstream event. The full
// bsky.network firehose fires constantly, so a sampled counter stays cheap
// while still dropping to zero the instant the feed dies — exactly what a
// "RATE_SUM == 0 over N minutes" alert needs to catch a dead indexer.
const LIVENESS_SAMPLE_EVERY = 500;

export interface RelayFirehoseOpts {
  /** WebSocket URL of the relay. e.g. `wss://bsky.network` or
   *  `ws://localhost:NNNN` for the dev PDS. */
  service: string;
  /** Cocore Firehose to fan events into. */
  out: CocoreFirehose;
  /** When true, accept commit events without verifying the signing
   *  key against the publishing DID's document. Use this for
   *  test PDSes (where the IdResolver can't reach a real PLC) and
   *  trusted local relays. Defaults to false in production. */
  unauthenticatedCommits?: boolean;
  /** Optional cursor seed. If absent, starts from the relay's
   *  current head (no backfill). */
  initialCursor?: number;
  /** Hook for the operator to persist the cursor. Called after
   *  every successful event handle. The default no-op is fine for
   *  in-memory tests; production implementations should durably
   *  store this so a restart resumes where it left off. */
  setCursor?: (cursor: number) => Promise<void>;
  /** Called for every cocore record just before it is dispatched, with the
   *  relay's event time. Used to compare this transport against the
   *  Jetstream intake while that runs in shadow mode. */
  onRecord?: (rec: IndexedRecord, eventTimeMs: number) => void;
  /** Called with the DID of every `#account` event. The event is the
   *  relay's unsigned word about its own copy of the account, so it is
   *  passed on only as a prompt to ask the account's PDS (see
   *  account-status.ts). It must return quickly: the relay sends the
   *  account events of every repo on the network. */
  onAccount?: (did: string) => void;
}

export class RelayFirehose {
  private inner: AtFirehose;
  private opts: RelayFirehoseOpts;
  private idResolver: IdResolver;
  private runner: MemoryRunner;
  /** Fiber running the supervised reconnect loop; set by `start()`. */
  private fiber?: Fiber.RuntimeFiber<void, unknown>;
  /** Wall-clock ms of the last upstream event consumed; 0 until the first.
   *  Drives `getLiveness()` — a large idle while the process is up means the
   *  feed has gone silent. */
  private lastEventAt = 0;
  /** Rolling event counter for liveness-tick sampling. */
  private eventCount = 0;

  constructor(opts: RelayFirehoseOpts) {
    this.opts = opts;
    this.idResolver = new IdResolver();
    const setCursor = opts.setCursor ?? (async () => {});
    let lastCursor: number | undefined = opts.initialCursor;
    this.runner = new MemoryRunner({ setCursor });

    this.inner = new AtFirehose({
      service: opts.service,
      idResolver: this.idResolver,
      runner: this.runner,
      unauthenticatedCommits: opts.unauthenticatedCommits ?? false,
      filterCollections: ALL_COLLECTIONS,
      // Drop #identity events before @atproto/sync parses them. Parsing one
      // resolves the DID document over the network (3s timeout) — for EVERY
      // identity event on the whole relay, not just cocore repos — and we
      // discard the result below. A bulk identity wave upstream on
      // 2026-11-30 turned that into dozens of timed-out PLC lookups per
      // second alongside a heap OOM every ~2.5h. #account and #sync stay on:
      // they parse without network and are what keeps `lastEventAt` fresh
      // (filtered commits never reach `handleEvent`).
      excludeIdentity: true,
      handleEvent: async (evt: AtEvent) => {
        if (evt.event === "create" || evt.event === "update" || evt.event === "delete") {
          const commit = evt as AtCommitEvt;
          if (!COLLECTION_SET.has(commit.collection)) return;
          await dispatchRelayCommit(commit, opts.out, opts.onRecord);
        }
        // #identity, #account and #sync events are not indexed.
        const seq = (evt as { seq?: number }).seq;
        if (typeof seq === "number") lastCursor = seq;
        // Liveness: any consumed event (any collection) proves the feed is
        // alive. Stamp the time and tick a sampled counter so a silent feed
        // is observable (idleMs climbs; the counter's rate falls to zero).
        this.lastEventAt = Date.now();
        if (++this.eventCount % LIVENESS_SAMPLE_EVERY === 0) {
          record(runtime, Metric.increment(metrics.relayEvents));
        }
        if (evt.event === "account") opts.onAccount?.(evt.did);
      },
      onError: (err: Error) => {
        // A subscription-level error means the upstream connection
        // dropped/failed. @atproto/sync would otherwise swallow it and
        // recurse internally on a fixed delay; instead we re-throw so
        // it escapes `start()` and the supervised loop below reconnects
        // it with jittered exponential backoff + tracing. Per-event
        // errors (validation/parse/handler) are recoverable — log and
        // keep consuming the stream.
        if (err instanceof FirehoseSubscriptionError) throw err;
        // eslint-disable-next-line no-console
        console.error("relay-firehose error:", describeRelayError(err));
      },
    });
    void lastCursor;
  }

  /** Run one subscription attempt. `inner.start()` resolves only on a
   *  clean abort (via `stop()`); a dropped subscription rejects it (the
   *  `onError` re-throw above). On interruption the finalizer aborts the
   *  live connection so `stop()` can wind the WS down cleanly.
   *
   *  Re-running `inner.start()` re-iterates the underlying subscription,
   *  which re-reads the cursor from the shared `MemoryRunner` — so a
   *  reconnect resumes from the persisted cursor, never from head. */
  private connectOnce(): Effect.Effect<void, unknown> {
    return Effect.async<void, unknown>((resume) => {
      let settled = false;
      const attempt = this.inner.start();
      attempt.then(
        () => {
          if (!settled) {
            settled = true;
            resume(Effect.void);
          }
        },
        (err: unknown) => {
          if (!settled) {
            settled = true;
            resume(Effect.fail(err));
          }
        },
      );
      return Effect.promise(async () => {
        settled = true;
        // `destroy()` aborts the subscription, then waits for `start()` to
        // see an AbortError. An abort that lands while the socket is still
        // connecting surfaces as "WebSocket was closed before the connection
        // was established" instead: `start()` rejects and `destroy()` never
        // resolves. The attempt is over once `start()` settles either way,
        // so wait for whichever comes first.
        const over = attempt.then(
          () => {},
          () => {},
        );
        await Promise.race([this.inner.destroy(), over]);
      });
    }).pipe(
      Effect.withSpan("relay.subscribe", { attributes: { "relay.service": this.opts.service } }),
      Effect.tapError((err) =>
        logWarn("relay-firehose subscription dropped; reconnecting", {
          service: this.opts.service,
          cursor: this.runner.getCursor(),
          error: err instanceof Error ? err.message : String(err),
        }),
      ),
    );
  }

  start(): void {
    if (this.fiber) return;
    // Supervise the connection so it reconnects on ANY termination — a clean
    // stream end (connectOnce resolves) as well as a drop (connectOnce
    // fails). See `superviseRelay`: before it, a graceful upstream close
    // silently ended the supervisor fiber and the relay never came back. An
    // intentional `stop()` interrupts the fiber before the fail/retry runs,
    // so it still winds down cleanly. connectOnce already logs its own drops;
    // we log the clean-end case here.
    const supervised = superviseRelay(
      () => this.connectOnce(),
      RECONNECT_SCHEDULE,
      (err) => {
        if (err instanceof RelayStreamEnded) {
          runtime.runFork(
            logWarn("relay-firehose subscription ended; reconnecting", {
              service: this.opts.service,
              cursor: this.runner.getCursor(),
            }),
          );
        }
      },
    );
    this.fiber = runtime.runFork(supervised);
  }

  /** Relay liveness snapshot for health/admin endpoints. `lastEventAt` is
   *  null until the first event; `idleMs` is ms since the last consumed
   *  event. While the process is up, a large `idleMs` means the upstream
   *  feed has gone silent — the indexer is no longer being fed, even if the
   *  socket looks connected. */
  getLiveness(): { lastEventAt: string | null; idleMs: number | null } {
    if (this.lastEventAt === 0) return { lastEventAt: null, idleMs: null };
    return {
      lastEventAt: new Date(this.lastEventAt).toISOString(),
      idleMs: Date.now() - this.lastEventAt,
    };
  }

  async stop(): Promise<void> {
    const fiber = this.fiber;
    this.fiber = undefined;
    if (fiber) {
      // Interrupting runs `connectOnce`'s finalizer, which aborts the
      // live subscription (resolving `inner.destroy()`); if we're mid
      // backoff it just cancels the sleep.
      await runtime.runPromise(Fiber.interrupt(fiber)).catch(() => {});
    } else {
      await this.inner.destroy();
    }
  }
}

/** One op of a relay commit, as @atproto/sync hands it over. In production
 *  (`unauthenticatedCommits: false`) the library has already checked the op
 *  against the commit's signed MST: a create or update holds that CID at that
 *  path, and a delete holds nothing there. */
export interface AtCommitEvt {
  event: "create" | "update" | "delete";
  did: string;
  collection: string;
  rkey: string;
  cid?: { toString(): string } | null;
  record?: unknown;
  uri?: { toString(): string };
  /** RFC3339 time the relay stamped on the event. */
  time?: string;
}

/** Fan one cocore commit op into the cocore Firehose: a create or update as
 *  a record, a delete as a deletion. Exported so the routing is testable
 *  without a relay socket. */
export async function dispatchRelayCommit(
  commit: AtCommitEvt,
  out: CocoreFirehose,
  onRecord?: (rec: IndexedRecord, eventTimeMs: number) => void,
): Promise<void> {
  if (commit.event === "delete") {
    await out.dispatchDelete(toCocoreDeletion(commit));
    return;
  }
  const rec = toCocoreIndexedRecord(commit);
  if (onRecord) {
    const at = commit.time ? Date.parse(commit.time) : Number.NaN;
    onRecord(rec, Number.isFinite(at) ? at : Date.now());
  }
  await out.dispatch(rec);
}

function toCocoreDeletion(evt: AtCommitEvt): RecordDeletion {
  return {
    uri: evt.uri ? evt.uri.toString() : `at://${evt.did}/${evt.collection}/${evt.rkey}`,
    collection: evt.collection,
    repo: evt.did,
    rkey: evt.rkey,
  };
}

function toCocoreIndexedRecord(evt: AtCommitEvt): IndexedRecord {
  const uri = evt.uri ? evt.uri.toString() : `at://${evt.did}/${evt.collection}/${evt.rkey}`;
  const cid = evt.cid ? evt.cid.toString() : "";
  return {
    uri,
    cid,
    collection: evt.collection as CollectionId,
    repo: evt.did,
    rkey: evt.rkey,
    body: evt.record,
  };
}
