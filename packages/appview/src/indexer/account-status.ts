// AccountFollower: keeps the index in step with each account's standing at
// its own PDS.
//
// Both wire transports carry `#account` events: an account was deleted,
// taken down, suspended, deactivated, or is active again. Without acting on
// them, every `dev.cocore.*` row such an account wrote stays in the index
// and keeps being served, which contradicts the first invariant (the PDS is
// the source of truth, the AppView is a cache).
//
// An account event is NOT signed, on either transport, and it reports the
// status "at the host which emitted the event" (the subscribeRepos lexicon's
// own words): a relay that takes an account down says so even while the
// account's PDS still serves it. So an event is treated only as a hint to go
// and look. What it claims is never used. For each hint about an account
// the index holds rows for, we:
//
//   1. resolve the account's DID document for its PDS endpoint;
//   2. ask that PDS for `com.atproto.sync.getRepoStatus`;
//   3. act on the PDS's answer, whatever the event said.
//
// What each answer does:
//
//   active                              rows that were set aside come back
//   deactivated, suspended, takendown   rows are set aside: kept, not served
//   deleted, or the PDS has no such     every row the account owns is
//     repo (`RepoNotFound`)             deleted from the index
//   anything else                       nothing changes
//
// The middle three can all be undone at the PDS, and nothing in this AppView
// can re-read a whole repo to rebuild what a purge would have dropped. So
// their rows are moved out of the served table instead of deleted (see
// `records_set_aside` in store.ts) and moved back when the PDS says
// `active` again. A forged or mistaken event therefore costs one request to
// a PDS and changes nothing.
//
// The answer is the PDS's plain word over TLS. It is not a signed proof the
// way a record's is: see docs/appview-intake.md, "Accounts".
//
// Events are not enough on their own. An account that was already gone
// when this code first ran never sends one, and an event can be lost in a
// stream gap. So on a slow schedule the follower also sweeps: it asks about
// every account the index serves rows for, one at a time. Nothing announced
// what a sweep finds, so a sweep never deletes on a single answer: an
// account it finds deleted is set aside, and deleted when a later look
// agrees.

import { IdResolver } from "@atproto/identity";
import { makeRuntime, metrics, record, type O11yRuntime } from "@cocore/o11y";
import type { Firehose as CocoreFirehose } from "@cocore/sdk";
import { Metric } from "effect";

import type { Store } from "../store.ts";
import { isPublicHttpsOrigin } from "./jetstream-intake.ts";

const runtime: O11yRuntime = makeRuntime({ serviceName: "cocore-appview" });

const STATUS_TIMEOUT_MS = 10_000;
/** A getRepoStatus answer is four short fields. */
const STATUS_MAX_BYTES = 64 * 1024;
/** Backoff between attempts for one account when its PDS or PLC is
 *  unreachable. The same schedule the Jetstream intake uses for a record:
 *  about 23 minutes in total, then the check is dropped and logged. */
const DEFAULT_RETRY_DELAYS_MS = [
  5_000, 15_000, 45_000, 120_000, 300_000, 300_000, 300_000, 300_000,
] as const;
/** Rows moved or deleted per transaction. A batch this size takes a few
 *  milliseconds, so a busy provider's rows never hold the event loop. */
const DEFAULT_BATCH_ROWS = 1_000;
/** How often every set-aside account is asked about again. The event that
 *  says an account is back can be missed (a stream gap, a PDS that was
 *  unreachable past the retry budget); this bounds how long such an account
 *  stays hidden. */
const DEFAULT_RECHECK_MS = 6 * 60 * 60 * 1000;
/** A record arriving for a set-aside account prompts a new look, but not
 *  more often than this: a replay can deliver hundreds at once. */
const RECORD_RECHECK_QUIET_MS = 60_000;
/** How long after `start()` the follower first looks at whether a sweep is
 *  due. Long enough that a process which keeps restarting never starts one,
 *  and that the intake's catch-up after a deploy is not competing with it. */
const DEFAULT_SWEEP_DELAY_MS = 5 * 60 * 1000;
/** How often a running process looks at whether a sweep is due. */
const SWEEP_DUE_LOOK_MS = 60 * 60 * 1000;
/** Pause between two accounts of a sweep. With the request time this comes
 *  to two or three accounts a second: gentle on plc.directory and on a PDS
 *  that hosts many of them. */
const DEFAULT_SWEEP_GAP_MS = 250;
/** Store key for when the last sweep finished (unix ms). Kept in the store
 *  so a restart does not start another one. */
const SWEEP_FINISHED_KEY = "account_sweep_finished_ms";

// ------------------------------------------------------------- standing ----

/** Statuses a PDS can undo: the account still exists there. */
const REVERSIBLE = new Set(["takendown", "suspended", "deactivated"]);
/** XRPC error names some PDS implementations answer with instead of a
 *  status body. */
const ERROR_STATUS: Record<string, string> = {
  RepoTakendown: "takendown",
  RepoSuspended: "suspended",
  RepoDeactivated: "deactivated",
};

/** What an account's own PDS says about it, reduced to what the index does
 *  with the answer. */
export type AccountStanding =
  | { kind: "active" }
  /** Deactivated, suspended or taken down: the account exists and may come
   *  back. */
  | { kind: "inactive"; status: string }
  /** Deleted: the PDS says so, or says it has no such repo. */
  | { kind: "deleted" }
  /** An answer that does not say whether the account's records should be
   *  served (`desynchronized`, `throttled`, an endpoint that is not
   *  implemented, a body that is not a status). Nothing is changed on it. */
  | { kind: "unclear"; detail: string };

/** One answer to `com.atproto.sync.getRepoStatus`: the HTTP status and the
 *  decoded JSON body (null when there was none). */
export interface RepoStatusAnswer {
  httpStatus: number;
  body: unknown;
}

/** Read a getRepoStatus answer. Pure, so every branch is testable. */
export function standingFromRepoStatus(did: string, answer: RepoStatusAnswer): AccountStanding {
  const body =
    answer.body && typeof answer.body === "object"
      ? (answer.body as { did?: unknown; active?: unknown; status?: unknown; error?: unknown })
      : {};
  if (answer.httpStatus !== 200) {
    const error = typeof body.error === "string" ? body.error : null;
    // A reference PDS deletes the account row before it emits the `deleted`
    // event, so afterwards this is how it answers: there is no such repo.
    if (error === "RepoNotFound") return { kind: "deleted" };
    const status = error === null ? undefined : ERROR_STATUS[error];
    if (status !== undefined) return { kind: "inactive", status };
    return { kind: "unclear", detail: `HTTP ${answer.httpStatus}${error ? ` ${error}` : ""}` };
  }
  if (body.did !== did) return { kind: "unclear", detail: "the answer is about another account" };
  if (body.active === true) return { kind: "active" };
  if (body.active !== false) return { kind: "unclear", detail: "no `active` field in the answer" };
  if (body.status === "deleted") return { kind: "deleted" };
  if (typeof body.status === "string" && REVERSIBLE.has(body.status)) {
    return { kind: "inactive", status: body.status };
  }
  return { kind: "unclear", detail: `status ${JSON.stringify(body.status ?? null)}` };
}

/** Network seams. Production uses `defaultAccountStatusDeps()`; tests inject
 *  fakes. */
export interface AccountStatusDeps {
  /** The PDS endpoint in the account's DID document. Throws when the
   *  document cannot be resolved right now. */
  resolvePds: (did: string) => Promise<string>;
  /** That PDS's answer to getRepoStatus. Throws on anything that may succeed
   *  later (network, 429, 5xx). */
  fetchRepoStatus: (pds: string, did: string) => Promise<RepoStatusAnswer>;
}

/** Ask an account's own PDS for its standing. Throws only for transient
 *  failures; the caller retries those. */
export async function fetchAccountStanding(
  deps: AccountStatusDeps,
  did: string,
): Promise<AccountStanding> {
  const pds = await deps.resolvePds(did);
  return standingFromRepoStatus(did, await deps.fetchRepoStatus(pds, did));
}

async function readCapped(res: Response, maxBytes: number): Promise<string | null> {
  const reader = res.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** The production `fetchRepoStatus`, over the given `fetch`. */
export function repoStatusFetcher(
  fetchImpl: typeof fetch = fetch,
): AccountStatusDeps["fetchRepoStatus"] {
  return async (pds, did) => {
    // A PDS endpoint comes out of a DID document, which anyone can write.
    if (!isPublicHttpsOrigin(pds)) return { httpStatus: 0, body: { error: "NonPublicPds" } };
    const url = new URL("/xrpc/com.atproto.sync.getRepoStatus", pds);
    url.searchParams.set("did", did);
    const res = await fetchImpl(url, {
      headers: { accept: "application/json" },
      // A redirect could lead anywhere, an internal address included.
      redirect: "manual",
      signal: AbortSignal.timeout(STATUS_TIMEOUT_MS),
    });
    if (res.status === 429 || res.status >= 500) {
      throw new Error(`getRepoStatus ${res.status} from ${url.host}`);
    }
    const text = await readCapped(res, STATUS_MAX_BYTES);
    if (text === null) return { httpStatus: 0, body: { error: "AnswerTooLarge" } };
    let body: unknown = null;
    try {
      body = JSON.parse(text);
    } catch {
      // Not JSON: read as an answer with no body.
    }
    return { httpStatus: res.status, body };
  };
}

function defaultAccountStatusDeps(): AccountStatusDeps {
  // No DID cache is configured, so every check reads the current document:
  // an account that moved PDS is asked about at the PDS it moved to.
  const idResolver = new IdResolver({ timeout: 5_000 });
  return {
    resolvePds: async (did) => (await idResolver.did.resolveAtprotoData(did)).pds,
    fetchRepoStatus: repoStatusFetcher(),
  };
}

// ------------------------------------------------------------- follower ----

export interface AccountFollowerOpts {
  /** The index to keep in step. */
  store: Store;
  deps?: AccountStatusDeps;
  retryDelaysMs?: readonly number[];
  batchRows?: number;
  /** Interval between re-checks of every set-aside account. 0 turns the
   *  re-check off. */
  recheckMs?: number;
  /** Sweep every account the index serves when the last sweep finished
   *  longer ago than this. 0 (the default) never sweeps on a schedule. */
  sweepEveryMs?: number;
  /** How long after `start()` to first look at whether a sweep is due. */
  sweepDelayMs?: number;
  /** Pause between two accounts of a sweep. */
  sweepGapMs?: number;
  log?: (line: string) => void;
  now?: () => number;
}

export interface AccountFollowerStats {
  /** Account events (and records from a set-aside account) that led to a
   *  status check. Events for accounts the index holds nothing for are not
   *  counted. */
  hints: number;
  /** Checks that found the account active with nothing to bring back. */
  active: number;
  /** Checks that found the account active and brought its rows back. */
  restored: number;
  /** Checks that found the account inactive at its PDS, and a sweep's
   *  first sight of a deleted one. */
  setAside: number;
  /** Checks that found the account deleted. */
  purged: number;
  unclear: number;
  retried: number;
  /** Checks given up on because the PDS or PLC stayed unreachable: past the
   *  retry budget, or on a sweep's one attempt. The account's rows were
   *  left as they were. */
  dropped: number;
  /** Checks queued, running or waiting on a retry. */
  pending: number;
  /** Accounts whose rows are set aside right now. */
  inactiveAccounts: number;
  sweep: {
    running: boolean;
    /** Sweeps that reached the end since this process started. */
    completed: number;
    /** Accounts asked about by the sweep that is running, or by the last
     *  one this process ran. After a full sweep this is how many accounts
     *  the index serves. */
    asked: number;
    /** When a sweep last reached the end, in this process or an earlier
     *  one. Null if none ever has. */
    lastFinishedAt: string | null;
  };
}

interface Check {
  /** Another hint arrived after this check was sent: look once more. */
  again: boolean;
  attempt: number;
  timer?: ReturnType<typeof setTimeout>;
  /** Asked by a sweep, and no event about the account has arrived since.
   *  Such a check is tried once (the next sweep is its retry) and does not
   *  delete on a first `deleted` answer. */
  sweep: boolean;
}

export class AccountFollower {
  private store: Store;
  private deps: AccountStatusDeps;
  private retryDelays: readonly number[];
  private batchRows: number;
  private recheckMs: number;
  private log: (line: string) => void;
  private now: () => number;
  /** One entry per account with a check queued, running or waiting. */
  private checks = new Map<string, Check>();
  /** Checks run one at a time, in arrival order. */
  private queue: Promise<void> = Promise.resolve();
  /** When each set-aside account was last asked about because of a record,
   *  or last confirmed inactive. */
  private lastLookAt = new Map<string, number>();
  private recheckTimer?: ReturnType<typeof setInterval>;
  private sweepEveryMs: number;
  private sweepDelayMs: number;
  private sweepGapMs: number;
  private sweepTimers: Array<ReturnType<typeof setTimeout>> = [];
  /** The sweep that is running, if one is. */
  private sweeping?: Promise<number>;
  /** Ends the pause between two accounts of a sweep early. */
  private wake?: () => void;
  private sweepsCompleted = 0;
  private sweepAsked = 0;
  private stopped = false;
  private counts = {
    hints: 0,
    active: 0,
    restored: 0,
    setAside: 0,
    purged: 0,
    unclear: 0,
    retried: 0,
    dropped: 0,
  };

  constructor(opts: AccountFollowerOpts) {
    this.store = opts.store;
    this.deps = opts.deps ?? defaultAccountStatusDeps();
    this.retryDelays = opts.retryDelaysMs ?? DEFAULT_RETRY_DELAYS_MS;
    this.batchRows = Math.max(1, opts.batchRows ?? DEFAULT_BATCH_ROWS);
    this.recheckMs = opts.recheckMs ?? DEFAULT_RECHECK_MS;
    this.sweepEveryMs = Math.max(0, opts.sweepEveryMs ?? 0);
    this.sweepDelayMs = Math.max(0, opts.sweepDelayMs ?? DEFAULT_SWEEP_DELAY_MS);
    this.sweepGapMs = Math.max(0, opts.sweepGapMs ?? DEFAULT_SWEEP_GAP_MS);
    this.log = opts.log ?? ((line) => console.error(line));
    this.now = opts.now ?? (() => Date.now());
  }

  /** Pick up the checks a previous run left unfinished, and start the
   *  periodic re-check of set-aside accounts and the sweep schedule. */
  start(): void {
    this.stopped = false;
    for (const did of this.store.pendingAccountChecks()) this.schedule(did);
    if (this.recheckMs > 0 && !this.recheckTimer) {
      this.recheckTimer = setInterval(() => this.recheckInactive(), this.recheckMs);
      this.recheckTimer.unref();
    }
    if (this.sweepEveryMs > 0 && this.sweepTimers.length === 0) {
      const look = () => this.sweepIfDue();
      this.sweepTimers = [
        setTimeout(look, this.sweepDelayMs),
        setInterval(look, Math.min(this.sweepEveryMs, SWEEP_DUE_LOOK_MS)),
      ];
      for (const timer of this.sweepTimers) timer.unref();
    }
  }

  /** Stop looking. Checks that have not finished stay queued in the store
   *  and are picked up by the next `start()`. */
  async stop(): Promise<void> {
    this.stopped = true;
    if (this.recheckTimer) clearInterval(this.recheckTimer);
    this.recheckTimer = undefined;
    // clearTimeout ends an interval too.
    for (const timer of this.sweepTimers) clearTimeout(timer);
    this.sweepTimers = [];
    this.wake?.();
    for (const check of this.checks.values()) {
      if (check.timer) clearTimeout(check.timer);
    }
    this.checks.clear();
    // Wait for the check in hand. One that is still asking its PDS ends
    // there; one that is moving rows finishes the move.
    await this.queue;
    // A sweep sees `stopped` before its next account and ends unfinished,
    // so the next process starts one from the top.
    await this.sweeping?.catch(() => {});
  }

  /** An intake saw an account event for this DID. Cheap and synchronous for
   *  the accounts the index holds nothing for, which is nearly all of them:
   *  both transports deliver the account events of the whole network. The
   *  check is written to the store before this returns, so the intake's
   *  cursor may move on. */
  hint(did: string): void {
    if (this.stopped || !this.store.tracksRepo(did)) return;
    this.counts.hints += 1;
    this.store.queueAccountCheck(did);
    this.schedule(did);
  }

  /** Watch the cocore Firehose for records from an account whose rows are
   *  set aside. A PDS takes no writes from an inactive account, so such a
   *  record means either a replay of an old commit or an account that is
   *  back without our having heard. Ask again, so an account does not stay
   *  hidden because one event was missed. Returns the unsubscribe fn. */
  subscribe(firehose: CocoreFirehose): () => void {
    return firehose.on(null, async (rec) => {
      if (this.store.inactiveStatus(rec.repo) === null) return;
      const last = this.lastLookAt.get(rec.repo);
      if (last !== undefined && this.now() - last < RECORD_RECHECK_QUIET_MS) return;
      // Stamped before the answer is in: a replay for an account whose PDS
      // is not answering must not turn into a request per record.
      this.lastLookAt.set(rec.repo, this.now());
      this.hint(rec.repo);
    });
  }

  /** Ask again about every account whose rows are set aside. */
  recheckInactive(): void {
    for (const did of this.store.inactiveRepos()) this.hint(did);
  }

  /** Start a sweep unless one is running or one finished within the last
   *  `sweepEveryMs`. */
  sweepIfDue(): void {
    if (this.stopped || this.sweepEveryMs <= 0 || this.sweeping) return;
    const age = this.now() - this.lastSweepFinishedMs();
    // A finish time in the future (a clock that was set back) counts as due.
    if (age >= 0 && age < this.sweepEveryMs) return;
    this.sweep().catch((err) => this.log(`accounts: sweep failed: ${(err as Error).message}`));
  }

  /** Ask about every account the index serves rows for, one at a time, and
   *  resolve with how many were asked about. The accounts whose rows are
   *  set aside are not part of it: `recheckInactive` covers those. A call
   *  while a sweep is running returns that sweep. */
  sweep(): Promise<number> {
    this.sweeping ??= this.runSweep().finally(() => {
      this.sweeping = undefined;
    });
    return this.sweeping;
  }

  getStats(): AccountFollowerStats {
    const finished = this.lastSweepFinishedMs();
    return {
      ...this.counts,
      pending: this.checks.size,
      inactiveAccounts: this.store.inactiveRepos().length,
      sweep: {
        running: this.sweeping !== undefined,
        completed: this.sweepsCompleted,
        asked: this.sweepAsked,
        lastFinishedAt: finished > 0 ? new Date(finished).toISOString() : null,
      },
    };
  }

  /** Resolves once every check asked for so far has finished or is parked
   *  on a retry timer. */
  async idle(): Promise<void> {
    let seen: Promise<void> | undefined;
    while (seen !== this.queue) {
      seen = this.queue;
      await seen;
    }
  }

  private lastSweepFinishedMs(): number {
    const stored = Number(this.store.getCursor(SWEEP_FINISHED_KEY));
    return Number.isFinite(stored) && stored > 0 ? stored : 0;
  }

  private async runSweep(): Promise<number> {
    if (this.stopped) return 0;
    const startedAt = this.now();
    this.sweepAsked = 0;
    // The next account is read from the store only when its turn comes, so
    // an account whose rows went away during the sweep is not asked about.
    let did = this.store.nextServedRepo("");
    while (did !== null) {
      this.schedule(did, true);
      this.sweepAsked += 1;
      // One account at a time. An event that arrives meanwhile waits behind
      // at most this one request, not behind the whole index.
      await this.queue;
      if (this.stopped) return this.sweepAsked;
      if (this.sweepGapMs > 0) await this.pause(this.sweepGapMs);
      if (this.stopped) return this.sweepAsked;
      did = this.store.nextServedRepo(did);
    }
    this.store.setCursor(SWEEP_FINISHED_KEY, String(this.now()));
    this.sweepsCompleted += 1;
    const seconds = Math.round((this.now() - startedAt) / 1000);
    this.log(`accounts: sweep asked about ${this.sweepAsked} accounts in ${seconds}s`);
    return this.sweepAsked;
  }

  private pause(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer);
        this.wake = undefined;
        resolve();
      };
      const timer = setTimeout(done, ms);
      this.wake = done;
    });
  }

  private schedule(did: string, sweep = false): void {
    const existing = this.checks.get(did);
    if (!existing) {
      const check: Check = { again: false, attempt: 0, sweep };
      this.checks.set(did, check);
      this.enqueue(did, check);
      return;
    }
    // A sweep leaves an account that is already being looked at alone.
    if (sweep) return;
    // An event about an account a sweep has in hand: from here on it is an
    // announced change, with the retries and the effect of one.
    existing.sweep = false;
    if (existing.timer) {
      // Waiting on a retry. News about the account is a reason to look now.
      clearTimeout(existing.timer);
      existing.timer = undefined;
      existing.attempt = 0;
      this.enqueue(did, existing);
      return;
    }
    existing.again = true;
  }

  private enqueue(did: string, check: Check): void {
    this.queue = this.queue
      .then(() => this.run(did, check))
      // `run` handles what it expects to fail. Anything else must not end
      // every check queued behind this one. The check stays in the store.
      .catch((err) => {
        this.checks.delete(did);
        this.log(`accounts: check of ${did} failed: ${(err as Error).message}`);
      });
  }

  private async run(did: string, check: Check): Promise<void> {
    if (this.stopped) return;
    check.again = false;
    let standing: AccountStanding;
    try {
      standing = await fetchAccountStanding(this.deps, did);
    } catch (err) {
      if (this.stopped) return;
      if (check.sweep) this.leaveForNextSweep(did, err);
      else this.retryOrDrop(did, check, err);
      return;
    }
    // Stopped while the PDS was answering: start nothing now. The check is
    // still queued in the store for the next start.
    if (this.stopped) return;
    try {
      await this.apply(did, standing, check.sweep);
    } catch (err) {
      // A store failure. The check stays queued in the store for the next
      // start; do not spin on it here.
      this.log(`accounts: could not apply ${standing.kind} to ${did}: ${(err as Error).message}`);
      this.checks.delete(did);
      return;
    }
    if (check.again && !this.stopped) {
      this.enqueue(did, check);
      return;
    }
    this.checks.delete(did);
    // A sweep's check was never written to the store.
    if (!check.sweep) this.store.clearAccountCheck(did);
  }

  private async apply(did: string, standing: AccountStanding, sweep: boolean): Promise<void> {
    if (standing.kind === "active") {
      this.lastLookAt.delete(did);
      const was = this.store.inactiveStatus(did);
      if (was === null) {
        this.tick("active");
        return;
      }
      const rows = await this.drain(
        (limit) => this.store.restoreRows(did, limit),
        // The account is served again from here.
        () => this.store.clearRepoInactive(did),
      );
      this.tick("restored");
      this.log(`accounts: ${did} is active again at its PDS (was ${was}); ${rows} rows restored`);
      return;
    }
    if (standing.kind === "inactive") {
      await this.setAside(did, standing.status, "");
      return;
    }
    if (standing.kind === "deleted") {
      // Nothing announced this deletion: a sweep found it. A PDS that was
      // wiped, or is answering for the wrong accounts, says `RepoNotFound`
      // as well, and a purge cannot be undone. So the first such answer
      // only sets the rows aside. They are deleted when a later look (the
      // re-check of set-aside accounts, or an account event) agrees.
      if (sweep && this.store.inactiveStatus(did) !== "deleted") {
        await this.setAside(did, "deleted", " until a second look agrees");
        return;
      }
      this.lastLookAt.delete(did);
      // Hold anything that arrives during the purge out of the served table.
      this.store.markRepoInactive(did, "deleted");
      const rows = await this.drain(
        (limit) => this.store.purgeRepoRows(did, limit),
        // No tombstone is kept: if the account ever exists again at its PDS,
        // its records are indexed like anyone's.
        () => this.store.clearRepoInactive(did),
      );
      this.tick("purged");
      this.log(`accounts: ${did} is deleted at its PDS; ${rows} rows removed from the index`);
      return;
    }
    this.tick("unclear");
    this.log(`accounts: no usable status for ${did} from its PDS (${standing.detail}); no change`);
  }

  private async setAside(did: string, status: string, note: string): Promise<void> {
    const was = this.store.inactiveStatus(did);
    // Mark first: from here on anything indexed for the account is set
    // aside too, so the loop below ends with nothing of it served.
    this.store.markRepoInactive(did, status);
    const rows = await this.drain((limit) => this.store.setAsideRows(did, limit));
    this.lastLookAt.set(did, this.now());
    this.tick("setAside");
    if (was !== status || rows > 0) {
      this.log(`accounts: ${did} is ${status} at its PDS; ${rows} rows set aside${note}`);
    }
  }

  /** Repeat a limited store step until it has nothing left, yielding to the
   *  event loop between batches. `done` runs in the same synchronous step as
   *  the batch that found nothing left, so no write can land between the
   *  two. */
  private async drain(step: (limit: number) => number, done?: () => void): Promise<number> {
    let total = 0;
    for (;;) {
      const n = step(this.batchRows);
      if (n === 0) {
        done?.();
        return total;
      }
      total += n;
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
  }

  private retryOrDrop(did: string, check: Check, err: unknown): void {
    const message = err instanceof Error ? err.message : String(err);
    const delay = this.retryDelays[check.attempt];
    if (delay === undefined) {
      this.tick("dropped");
      this.log(
        `accounts: giving up on the status of ${did} after ${check.attempt + 1} attempts: ${message}; its rows are left as they are`,
      );
      this.checks.delete(did);
      this.store.clearAccountCheck(did);
      return;
    }
    check.attempt += 1;
    this.counts.retried += 1;
    check.timer = setTimeout(() => {
      check.timer = undefined;
      this.enqueue(did, check);
    }, delay);
  }

  /** A sweep's check that could not be made. It is not retried: the next
   *  sweep asks again. */
  private leaveForNextSweep(did: string, err: unknown): void {
    const message = err instanceof Error ? err.message : String(err);
    this.tick("dropped");
    this.log(
      `accounts: sweep could not ask about ${did}: ${message}; its rows are left as they are`,
    );
    this.checks.delete(did);
  }

  private tick(
    outcome: "active" | "restored" | "setAside" | "purged" | "unclear" | "dropped",
  ): void {
    this.counts[outcome] += 1;
    record(
      runtime,
      Metric.increment(metrics.intakeAccounts(outcome === "setAside" ? "set_aside" : outcome)),
    );
  }
}
