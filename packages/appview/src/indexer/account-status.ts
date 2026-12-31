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
//   deleted, or the PDS has no such     rows are set aside at once, and
//     repo (`RepoNotFound`)             deleted from the index once the PDS
//                                       has said so for the whole grace
//                                       period
//   anything else                       nothing changes
//
// Nothing in this AppView can re-read a whole repo to rebuild what a purge
// dropped, so rows are moved out of the served table instead of deleted (see
// `records_set_aside` in store.ts) and moved back when the PDS says
// `active` again. A forged or mistaken event therefore costs one request to
// a PDS and changes nothing.
//
// The answer is the PDS's plain word over TLS. It is not a signed proof the
// way a record's is: see docs/appview-intake.md, "Accounts". A PDS that was
// restored from an old backup, or answers for the wrong instance, says
// `RepoNotFound` about an account that still exists. That is why no answer
// deletes anything by itself: a deleted account's rows stop being served on
// the first such answer, which nobody can tell from a purge, and are only
// removed when the account's PDS still says so after the grace period
// (days), with no other answer in between.
//
// Events are not enough on their own. An account that was already gone
// when this code first ran never sends one, and an event can be lost in a
// stream gap. So on a slow schedule the follower also sweeps: it asks about
// every account the index serves rows for, one at a time. And the accounts
// whose rows are set aside are asked about again every few hours, which is
// what brings back an account whose return was never announced and what
// removes a deleted account's rows once the grace period is over. Both
// schedules keep their last run in the store, so a process that restarts
// often still runs them.
//
// The service's own accounts (the exchange's, the treasury's) are exempt:
// whatever a PDS says about them, their rows stay served, and the answer is
// logged as an alarm instead. Hiding the exchange's settlements because its
// PDS misanswered during an incident would break settlement for everyone.
//
// Deletes that could not be proven are settled here too. A record's row is
// removed only on a signed proof that its path is empty, and a PDS serves no
// record proof for an account that is inactive. So a record deleted just
// before its account went inactive cannot be proven gone when the index
// hears of the delete: its row stays, is set aside with the account's other
// rows, and would be served again when they come back. The index remembers
// such a delete instead (`unproven_deletes` in store.ts). Whenever an
// account's PDS says `active`, which is when it serves record proofs again,
// the proof is asked for once more for each delete remembered for that
// account, before any of its set-aside rows return. The row goes only when
// the signed commit shows nothing at that path, exactly as on the intake.
//
// A PDS can answer for the account and still not for the record: a 5xx or a
// 429 on the proof, or no answer in time. The answer about the account
// stands all the same. From then on the account is held as `returning`, not
// under the status it had, so a deleted account's count towards removal has
// ended. Its rows wait for the proof while the look is retried, half an hour
// at most, and are then served again whatever became of the proof: an
// account its PDS says is active is not kept hidden for want of a proof
// about one of its records. The delete stays remembered, and the next look
// asks again.
//
// Writes that could not be proven are settled here as well. A record is
// indexed only on a signed proof that its repo holds it, and a PDS that
// serves no proof of a delete for an inactive account serves none of a
// write either. So a record written just before its account went inactive
// is not indexed when the index hears of it, and nothing announces it a
// second time when the account returns. The index remembers the path of
// such a write (`unproven_writes` in store.ts). Whenever the account's PDS
// says `active`, the proof of what each remembered path holds is asked for,
// and a record the signed commit shows there is sent on to be indexed,
// exactly as on the intake. What is indexed is what the repo holds now, so
// the order the hints were heard in does not matter. That is done after the
// account's rows are served again, not before: a record that is only late
// keeps nothing waiting. One look gives an account's writes a limited time
// and then lets the other accounts go first.

import { IdResolver } from "@atproto/identity";
import { makeRuntime, metrics, record, type O11yRuntime } from "@cocore/o11y";
import type { Firehose as CocoreFirehose } from "@cocore/sdk";
import { Metric } from "effect";

import type { Store } from "../store.ts";
import {
  defaultIntakeDeps,
  fetchVerifiedDeletion,
  fetchVerifiedRecordAt,
  isPublicHttpsOrigin,
  type DeletionOutcome,
  type IntakeDeps,
  type RecordPath,
  type PathOutcome,
} from "./jetstream-intake.ts";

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
/** How long after `start()` the follower first looks at whether that
 *  re-check is due. Short: it asks about a handful of accounts, and a
 *  process that is restarted every few hours must still get to it. */
const DEFAULT_RECHECK_DELAY_MS = 60 * 1000;
/** How often a running process looks at whether the re-check is due. */
const RECHECK_DUE_LOOK_MS = 15 * 60 * 1000;
/** Store key for when the set-aside accounts were last asked about again
 *  (unix ms). Kept in the store because an in-process timer never fires in
 *  a process that is redeployed more often than the interval. */
const RECHECK_AT_KEY = "account_recheck_ms";
/** How long an account's PDS must have said "deleted" before its rows are
 *  removed from the index. Until then they are set aside, where no read
 *  serves them, so waiting shows nothing to anyone. */
const DEFAULT_DELETE_GRACE_MS = 7 * 24 * 60 * 60 * 1000;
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
/** How many times the proof for a remembered delete or write is asked for
 *  again while the account's PDS says the account is active and still serves
 *  no usable proof. A reference PDS answers the first of them. One that
 *  answers a missing record with an error never will, and without a limit
 *  every record deleted there would cost a request on every look at its
 *  account, for good. After the last one the delete is forgotten and the row
 *  stays, or the write is forgotten and is not indexed, which is what
 *  happened to every one of them before they were remembered. */
const UNPROVEN_ASKS = 3;

/** How many proof requests may fail in one pass over an account's remembered
 *  deletes, or its remembered writes, before the pass stops asking. One that
 *  fails is passed over, so the ones after it do not wait behind it. A few
 *  failing in one pass is a PDS that is unwell or is limiting requests, and
 *  the rest would only fail one by one. */
const UNANSWERED_PER_PASS = 3;

/** The error a pass ends with when some of its proof requests failed. */
function unansweredProofs(failed: unknown[]): Error {
  const first = failed[0];
  const message = first instanceof Error ? first.message : String(first);
  if (failed.length === 1) return first instanceof Error ? first : new Error(message);
  return new Error(`${failed.length} proof requests failed, the first with: ${message}`);
}

/** How long one pass spends on an account's remembered writes before it
 *  lets the checks queued behind it go first. Checks run one at a time, so a
 *  PDS that answers each request slowly would otherwise keep every other
 *  account's set-aside or return waiting. The rest are asked about in a
 *  further pass of the same look. */
const WRITES_PASS_MS = 30_000;
/** How long a write stays remembered for an account whose rows are served.
 *  Such an account is asked about on every sweep, so a write that is still
 *  unsettled after this long is one whose PDS gave no usable answer all that
 *  time: unreachable, no status the index acts on, or a proof request that
 *  fails every time. It is then dropped, as every such write once was. */
const UNPROVEN_WRITE_KEEP_MS = 7 * 24 * 60 * 60 * 1000;
/** A proof is the repo as it was when the PDS answered. If the row was
 *  written, removed or reported deleted again while the answer was on its
 *  way, the answer is asked for afresh, this many times at most per look. */
const FRESH_PROOF_TRIES = 3;
/** How an account is held while its PDS says it is active and the proof for
 *  a delete remembered for it cannot be asked for. Not a status a PDS gives:
 *  the follower writes it in place of the status the account was set aside
 *  under, which also ends a deleted account's count towards removal. */
const RETURNING = "returning";
/** The longest an account stays held that way, counted from when its PDS
 *  first said active. A little more than the retries of one look add up to.
 *  The time is in the store with the mark, so it also ends the wait of a
 *  look that keeps starting over: one cut short by a restart, or one a new
 *  hint sends back to its first attempt. */
const RETURN_HOLD_MS = 30 * 60 * 1000;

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
  /** Where record proofs come from, for the deletes that could not be
   *  proven when the index heard of them. Defaults to the intake's own:
   *  the DID document, then the account's PDS. */
  proofDeps?: IntakeDeps;
  /** Where a remembered write goes once its repo proves it: the Firehose
   *  the intake dispatches into, so the index and everything else that acts
   *  on a newly proven record act on this one. Without it remembered writes
   *  are left as they are. */
  out?: CocoreFirehose;
  retryDelaysMs?: readonly number[];
  batchRows?: number;
  /** Interval between re-checks of every set-aside account. 0 turns the
   *  re-check off. */
  recheckMs?: number;
  /** How long after `start()` to first look at whether a re-check is due. */
  recheckDelayMs?: number;
  /** How long an account's PDS must have said "deleted" before its rows
   *  are removed. With 0 the second look that says so removes them; the
   *  first never does. Default: seven days. */
  deleteGraceMs?: number;
  /** The service's own accounts (the exchange's, the treasury's). Their
   *  rows are never set aside or removed, whatever a PDS says about them:
   *  the answer is logged as an alarm instead. */
  exempt?: Iterable<string>;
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
  /** Checks that found the account inactive at its PDS, or deleted there
   *  with the grace period still running. */
  setAside: number;
  /** Checks that found the account still deleted after the grace period,
   *  and removed its rows. */
  purged: number;
  /** Checks that found one of the service's own accounts inactive or
   *  deleted at its PDS. Nothing was changed; each one is logged. */
  ownAccountAlarms: number;
  unclear: number;
  retried: number;
  /** Checks given up on because the PDS or PLC stayed unreachable: past the
   *  retry budget, or on a sweep's one attempt. The account's rows were
   *  left as they were. */
  dropped: number;
  /** Remembered deletes whose proof was served on a later look: the
   *  author's repo holds nothing at that path, and the row was removed. */
  deletesProven: number;
  /** Remembered deletes given up on: the account's PDS said it was active
   *  and still served no usable proof, look after look. The row stays. */
  deletesGivenUp: number;
  /** Remembered writes whose proof was served on a later look: the record
   *  the author's repo holds at that path was sent on to be indexed. */
  writesProven: number;
  /** Remembered writes given up on: the account's PDS said it was active
   *  and still served no usable proof, look after look, or gave no usable
   *  answer for as long as a write stays remembered. Nothing is indexed. */
  writesGivenUp: number;
  /** Checks queued, running or waiting on a retry. */
  pending: number;
  /** Deletes the index heard of and could not prove, remembered right now
   *  for all accounts. Each is asked about again when its account's PDS
   *  says the account is active. */
  unprovenDeletes: number;
  /** The same for writes: heard of, not proven, and so not indexed. */
  unprovenWrites: number;
  /** Accounts whose rows are set aside right now. */
  inactiveAccounts: number;
  /** Those of them whose PDS says they are deleted: their rows are removed
   *  once that has lasted the grace period. */
  deletedAccounts: number;
  /** When the set-aside accounts were last asked about again, in this
   *  process or an earlier one. Null if never. */
  lastRecheckAt: string | null;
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
   *  Such a check is tried once: the next sweep is its retry. */
  sweep: boolean;
  /** The remembered writes that have had an answer in this look. A look
   *  can take several passes (a retry after a request that failed, or a
   *  further pass when the time for writes ran out), and a write is asked
   *  about once per look. News about the account starts a new look. */
  turns?: Set<string>;
  /** The remembered deletes that were counted towards giving up in this
   *  look. A delete is asked about on every pass, because its row comes
   *  back with the account if it is not proven gone, and is counted once
   *  per look. */
  counted?: Set<string>;
  /** An `active` answer was applied by an earlier pass of this look, which
   *  then went on to another pass for the account's writes. That pass has
   *  no deletes to ask about, and applies the answer again without counting
   *  it again. */
  applied?: boolean;
}

/** News about the account: what earlier passes did no longer counts. */
function newLook(check: Check): void {
  check.applied = false;
  check.turns = undefined;
  check.counted = undefined;
}

function span(ms: number): string {
  const hours = Math.round(ms / 3_600_000);
  if (hours >= 48) return `${Math.round(hours / 24)} days`;
  return hours === 1 ? "1 hour" : `${hours} hours`;
}

export class AccountFollower {
  private store: Store;
  private deps: AccountStatusDeps;
  private proofDeps: IntakeDeps;
  private out: CocoreFirehose | undefined;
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
  private recheckDelayMs: number;
  private recheckTimers: Array<ReturnType<typeof setTimeout>> = [];
  private deleteGraceMs: number;
  private exempt: Set<string>;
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
    ownAccountAlarms: 0,
    unclear: 0,
    retried: 0,
    dropped: 0,
    deletesProven: 0,
    deletesGivenUp: 0,
    writesProven: 0,
    writesGivenUp: 0,
  };

  constructor(opts: AccountFollowerOpts) {
    this.store = opts.store;
    this.deps = opts.deps ?? defaultAccountStatusDeps();
    this.proofDeps = opts.proofDeps ?? defaultIntakeDeps();
    this.out = opts.out;
    this.retryDelays = opts.retryDelaysMs ?? DEFAULT_RETRY_DELAYS_MS;
    this.batchRows = Math.max(1, opts.batchRows ?? DEFAULT_BATCH_ROWS);
    this.recheckMs = Math.max(0, opts.recheckMs ?? DEFAULT_RECHECK_MS);
    this.recheckDelayMs = Math.max(0, opts.recheckDelayMs ?? DEFAULT_RECHECK_DELAY_MS);
    this.deleteGraceMs = Math.max(0, opts.deleteGraceMs ?? DEFAULT_DELETE_GRACE_MS);
    this.exempt = new Set(opts.exempt ?? []);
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
    // An account that became one of the service's own after its rows were
    // set aside: look now, which brings them back.
    for (const did of this.exempt) {
      if (this.store.inactiveStatus(did) !== null) this.hint(did);
    }
    if (this.recheckMs > 0 && this.recheckTimers.length === 0) {
      const look = () => this.recheckIfDue();
      this.recheckTimers = [
        setTimeout(look, this.recheckDelayMs),
        setInterval(look, Math.min(this.recheckMs, RECHECK_DUE_LOOK_MS)),
      ];
      for (const timer of this.recheckTimers) timer.unref();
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
    // clearTimeout ends an interval too.
    for (const timer of [...this.recheckTimers, ...this.sweepTimers]) clearTimeout(timer);
    this.recheckTimers = [];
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

  /** Ask again about every account whose rows are set aside. Also about an
   *  account with a write still to be proven and no served row, which no
   *  sweep reaches; one with served rows is asked about by the sweep. Writes
   *  that have been remembered too long are dropped first. */
  recheckInactive(): void {
    const dropped = this.store.dropStaleUnprovenWrites(this.now() - UNPROVEN_WRITE_KEEP_MS);
    if (dropped > 0) {
      this.counts.writesGivenUp += dropped;
      this.log(
        `accounts: stopped remembering ${dropped} unproven writes after ${span(UNPROVEN_WRITE_KEEP_MS)}: their accounts' PDSes gave no usable answer in that time, and the records are not indexed`,
      );
    }
    const dids = new Set([
      ...this.store.inactiveRepos(),
      ...this.store.unservedReposWithUnprovenWrites(),
    ]);
    for (const did of dids) this.hint(did);
  }

  /** Run `recheckInactive` unless one ran within the last `recheckMs`, in
   *  this process or an earlier one. */
  recheckIfDue(): void {
    if (this.stopped || this.recheckMs <= 0) return;
    const age = this.now() - this.lastRecheckMs();
    // A time in the future (a clock that was set back) counts as due.
    if (age >= 0 && age < this.recheckMs) return;
    // Stamped before the answers are in. Each ask is written to the store
    // as a check that is owed, so a restart resumes them and does not need
    // the stamp to be missing.
    this.store.setCursor(RECHECK_AT_KEY, String(this.now()));
    this.recheckInactive();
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
    const rechecked = this.lastRecheckMs();
    return {
      ...this.counts,
      pending: this.checks.size,
      unprovenDeletes: this.store.unprovenDeleteCount(),
      unprovenWrites: this.store.unprovenWriteCount(),
      inactiveAccounts: this.store.inactiveRepos().length,
      deletedAccounts: this.store.inactiveRepos("deleted").length,
      lastRecheckAt: rechecked > 0 ? new Date(rechecked).toISOString() : null,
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
    return this.storedMs(SWEEP_FINISHED_KEY);
  }

  private lastRecheckMs(): number {
    return this.storedMs(RECHECK_AT_KEY);
  }

  private storedMs(key: string): number {
    const stored = Number(this.store.getCursor(key));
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
      newLook(existing);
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
    // Whether the PDS itself has just said the account is active, which is
    // when it serves record proofs.
    let saidActive = false;
    try {
      standing = await this.look(did, check);
      saidActive = standing.kind === "active";
    } catch (err) {
      if (this.stopped) return;
      if (check.applied) {
        // A further pass of a look whose answer was had and acted on. Only
        // its writes were left, and they are what this failure keeps back.
        this.writesNotAsked(did, check, err);
        return;
      }
      if (!this.returnIsDue(did, check)) {
        if (check.sweep) this.leaveForNextSweep(did, err);
        else this.retryOrDrop(did, check, err);
        return;
      }
      // The last answer this index could act on said the account is active,
      // and its rows have waited for the rest as long as they are made to.
      const message = err instanceof Error ? err.message : String(err);
      this.log(
        `accounts: ${did} is active at its PDS by the last answer this index could use, and the proof for a delete it reported could not be had in time (${message}); its rows are served again without it, and the delete is asked about on a later look`,
      );
      standing = { kind: "active" };
    }
    // Stopped while the PDS was answering: start nothing now. The check is
    // still queued in the store for the next start.
    if (this.stopped) return;
    try {
      await this.apply(did, standing, check.applied === true);
    } catch (err) {
      // A store failure. The check stays queued in the store for the next
      // start; do not spin on it here.
      this.log(`accounts: could not apply ${standing.kind} to ${did}: ${(err as Error).message}`);
      this.checks.delete(did);
      return;
    }
    // Its PDS serves record proofs, so the writes it would not prove earlier
    // are asked about again. After `apply`, not before it: the account's
    // rows do not wait for a record that is only late. Not on an `active`
    // the PDS did not give just now: nothing says it serves proofs.
    let more = false;
    if (saidActive) {
      try {
        more = (await this.settleWrites(did, check)) === "out of time";
      } catch (err) {
        if (this.stopped) return;
        this.writesNotAsked(did, check, err);
        return;
      }
      // Stopped part of the way through: the check stays queued in the
      // store, and the next start asks about the rest.
      if (this.stopped) return;
    }
    this.end(did, check, more);
  }

  /** A pass has done what it could. Start the look over if news arrived
   *  meanwhile, go on to a further pass if this one ran out of time for the
   *  account's writes, and otherwise the look is over. */
  private end(did: string, check: Check, more: boolean): void {
    if (check.again && !this.stopped) {
      // News about the account comes before the rest of its writes.
      newLook(check);
      this.enqueue(did, check);
      return;
    }
    if (more) {
      // The checks queued behind this one go first, and the rest of the
      // account's writes are asked about after them.
      check.applied = true;
      this.enqueue(did, check);
      return;
    }
    this.checks.delete(did);
    // A sweep's check was never written to the store.
    if (!check.sweep) this.store.clearAccountCheck(did);
  }

  /** The account's status was had and acted on, and the proof for a write
   *  remembered for it could not be asked for. That is not a look that
   *  failed. News about the account is looked at now, not when a retry for
   *  a write comes round. Otherwise the look is tried again while it has
   *  attempts left, and then ends like any other, with the write asked
   *  about on a later one. */
  private writesNotAsked(did: string, check: Check, err: unknown): void {
    if (check.again) {
      this.end(did, check, false);
      return;
    }
    const message = err instanceof Error ? err.message : String(err);
    // A sweep's check is tried once.
    const delay = check.sweep ? undefined : this.retryDelays[check.attempt];
    if (delay === undefined) {
      this.log(
        `accounts: the proof for a write remembered for ${did} could not be asked for (${message}); it is asked about on a later look`,
      );
      this.end(did, check, false);
      return;
    }
    check.attempt += 1;
    check.applied = true;
    this.counts.retried += 1;
    check.timer = setTimeout(() => {
      check.timer = undefined;
      this.enqueue(did, check);
    }, delay);
  }

  /** Ask the account's PDS how the account stands and, if it is active, for
   *  the proof of every delete remembered for it: an active account's PDS
   *  serves its record proofs, and they are asked for before `apply` brings
   *  any set-aside row back. Throws when the DID document or the PDS cannot
   *  be asked right now. If it was a proof that could not be asked for, the
   *  answer about the account is kept first (see `holdAsReturning`). */
  private async look(did: string, check: Check): Promise<AccountStanding> {
    const standing = await fetchAccountStanding(this.deps, did);
    if (this.stopped) return standing;
    if (standing.kind === "unclear") {
      // The index does not act on such an answer. For an account that is
      // waiting to return it counts as no answer, so the wait ends when it
      // is due and not whenever the PDS next gives a usable status.
      if (this.store.inactiveStatus(did) !== RETURNING) return standing;
      throw new Error(`no usable status from its PDS (${standing.detail})`);
    }
    if (standing.kind !== "active") return standing;
    // A further pass of a look that has served the account's rows again:
    // its deletes were asked about before that.
    if (check.applied) return standing;
    try {
      await this.settleDeletes(did, check);
    } catch (err) {
      // One of the service's own accounts is never held back: `apply`
      // serves its rows whatever its PDS says.
      if (this.exempt.has(did) && this.store.inactiveStatus(did) !== null) return standing;
      this.holdAsReturning(did, err);
      throw err;
    }
    return standing;
  }

  /** The account's PDS has just said it is active, and the proof for a
   *  delete remembered for it could not be asked for. If its rows are set
   *  aside, keep the answer: hold the account as `returning` from now. The
   *  status it was set aside under no longer holds, and for a deleted
   *  account that is what starts the count towards removal again if its PDS
   *  ever says deleted once more. */
  private holdAsReturning(did: string, err: unknown): void {
    const held = this.store.inactiveStatus(did);
    if (held === null || held === RETURNING) return;
    this.store.markRepoInactive(did, RETURNING, this.now());
    const message = err instanceof Error ? err.message : String(err);
    this.log(
      `accounts: ${did} is active again at its PDS (was ${held}), and the proof for a delete it reported cannot be asked for yet (${message}); its rows wait for it, ${Math.round(RETURN_HOLD_MS / 60_000)} minutes at most`,
    );
  }

  /** Whether an account held as `returning` has waited long enough for the
   *  look in hand to serve its rows again without the answer it could not
   *  get: the look has no attempt left, or the account has been held for
   *  `RETURN_HOLD_MS`. False for any other account. */
  private returnIsDue(did: string, check: Check): boolean {
    const held = this.store.inactiveStanding(did);
    if (held?.status !== RETURNING) return false;
    // A sweep's check is tried once.
    if (check.sweep || this.retryDelays[check.attempt] === undefined) return true;
    // A stored time that cannot be read counts as no time gone by.
    return held.sinceMs > 0 && this.now() - held.sinceMs >= RETURN_HOLD_MS;
  }

  /** Act on what the account's PDS said. `again` is a further pass of a
   *  look that has already applied, and counted, an `active` answer. */
  private async apply(did: string, standing: AccountStanding, again = false): Promise<void> {
    if (this.exempt.has(did)) {
      await this.applyToOwnAccount(did, standing, again);
      return;
    }
    if (standing.kind === "active") {
      this.lastLookAt.delete(did);
      const was = this.store.inactiveStatus(did);
      if (was === null) {
        if (!again) this.tick("active");
        return;
      }
      const rows = await this.restore(did);
      this.tick("restored");
      this.log(`accounts: ${did} is active again at its PDS (was ${was}); ${rows} rows restored`);
      return;
    }
    if (standing.kind === "inactive") {
      await this.setAside(did, standing.status, "");
      return;
    }
    if (standing.kind === "deleted") {
      // A PDS that was restored from an old backup, or is answering for the
      // wrong instance, says `RepoNotFound` about an account that still
      // exists, and a purge cannot be undone. So no answer deletes anything
      // by itself. The first one sets the rows aside, which already stops
      // them being served. They are deleted when the account's PDS still
      // says so after the grace period, and any other answer in between
      // (active, or a status it can undo) starts the count again.
      const held = this.store.inactiveStanding(did);
      // A stored time that cannot be read counts as no time gone by.
      const deletedForMs =
        held?.status === "deleted" && held.sinceMs > 0 ? this.now() - held.sinceMs : -1;
      if (deletedForMs < 0 || deletedForMs < this.deleteGraceMs) {
        const wait =
          this.deleteGraceMs > 0
            ? ` until it has stayed deleted for ${span(this.deleteGraceMs)}`
            : " until a second look agrees";
        await this.setAside(did, "deleted", wait);
        return;
      }
      this.lastLookAt.delete(did);
      const rows = await this.drain(
        (limit) => this.store.purgeRepoRows(did, limit),
        // No tombstone is kept: if the account ever exists again at its PDS,
        // its records are indexed like anyone's.
        () => this.store.clearRepoInactive(did),
      );
      this.tick("purged");
      this.log(
        `accounts: ${did} has been deleted at its PDS for ${span(deletedForMs)}; ${rows} rows removed from the index`,
      );
      return;
    }
    this.tick("unclear");
    this.log(`accounts: no usable status for ${did} from its PDS (${standing.detail}); no change`);
  }

  /** One of the service's own accounts. Its rows are never hidden and never
   *  removed on a PDS's word: an answer that would do either is an alarm
   *  for a person to look at. */
  private async applyToOwnAccount(
    did: string,
    standing: AccountStanding,
    again: boolean,
  ): Promise<void> {
    const was = this.store.inactiveStatus(did);
    if (was !== null) {
      // Set aside before the account was exempt. Serve it again.
      const rows = await this.restore(did);
      this.log(
        `accounts: ${did} is one of this service's own accounts; ${rows} rows that were set aside (as ${was}) are served again`,
      );
    }
    if (standing.kind === "active") {
      if (!again) this.tick("active");
      return;
    }
    if (standing.kind === "unclear") {
      this.tick("unclear");
      this.log(
        `accounts: no usable status for ${did} from its PDS (${standing.detail}); no change`,
      );
      return;
    }
    const says = standing.kind === "deleted" ? "deleted" : standing.status;
    this.tick("ownAccountAlarms");
    this.log(
      `accounts: ALARM: ${did}, one of this service's own accounts, is ${says} at its PDS. Its rows are still served and nothing was removed. Look at the account at its PDS.`,
    );
  }

  /** Ask again about every delete remembered for this account. Called when
   *  its PDS has just said the account is active. Throws when the DID
   *  document or the PDS could not be asked for one of them; what was
   *  settled stays settled, and the caller decides what becomes of the
   *  look. */
  private async settleDeletes(did: string, check: Check): Promise<void> {
    await this.settleEach(
      (after) => this.store.unprovenDeletes(did, after),
      (note) => this.settleDelete(note, check),
    );
  }

  /** One pass over what is remembered for an account, a page at a time. A
   *  proof request that cannot be made is passed over and the pass goes on:
   *  otherwise one record whose proof keeps failing would keep every one
   *  after it from ever being asked about. The pass ends early once
   *  `UNANSWERED_PER_PASS` requests have failed, and throws at the end if
   *  any did. With `budgetMs`, it also ends once it has taken that long,
   *  with "out of time" if nothing failed. */
  private async settleEach<T extends { uri: string }>(
    page: (after: string) => T[],
    settle: (note: T) => Promise<void>,
    budgetMs = Number.POSITIVE_INFINITY,
  ): Promise<"done" | "out of time"> {
    const startedAt = this.now();
    const failed: unknown[] = [];
    let after = "";
    for (;;) {
      const notes = page(after);
      if (notes.length === 0) break;
      for (const note of notes) {
        if (this.stopped) return "done";
        if (this.now() - startedAt >= budgetMs) {
          if (failed.length > 0) throw unansweredProofs(failed);
          return "out of time";
        }
        try {
          await settle(note);
        } catch (err) {
          failed.push(err);
          if (failed.length >= UNANSWERED_PER_PASS) throw unansweredProofs(failed);
        }
        after = note.uri;
      }
    }
    if (failed.length > 0) throw unansweredProofs(failed);
    return "done";
  }

  /** One remembered delete. The row is removed on a signed proof that the
   *  path is empty and on nothing else. */
  private async settleDelete(note: RecordPath & { uri: string }, check: Check): Promise<void> {
    const path: RecordPath = { did: note.did, collection: note.collection, rkey: note.rkey };
    for (let attempt = 0; attempt < FRESH_PROOF_TRIES; attempt += 1) {
      // The intake and the write routes act on this row too, each on a
      // proof of its own. Whatever they did while this one was on its way
      // is at least as new, so this one is dropped and asked for afresh
      // (see Store.watchRow).
      const watch = this.store.watchRow(note.uri);
      let outcome: DeletionOutcome;
      try {
        outcome = await fetchVerifiedDeletion(this.proofDeps, path);
        if (this.stopped) return;
        if (watch.changed()) continue;
      } finally {
        watch.close();
      }
      if (outcome.kind === "deleted") {
        // Through the same door as any proven delete: the row goes from
        // whichever table it is in, and a job or payment authorization is
        // kept for the exchange.
        this.store.delete(note.uri, this.now());
        this.counts.deletesProven += 1;
        this.log(
          `accounts: ${note.uri} was reported deleted while its PDS served no proof; its repo proves it gone now, and the row is removed`,
        );
        return;
      }
      if (outcome.kind === "superseded") {
        // The repo holds a record at that path: the delete was undone, or
        // never happened. The row stays and there is nothing left to ask.
        this.store.forgetUnprovenDelete(note.uri);
        return;
      }
      // Active, and still no usable proof: none served, or one that does
      // not verify. The row stays. Ask on a later look, a few times. A look
      // that is retried asks on every pass and counts once.
      const counted = (check.counted ??= new Set());
      if (counted.has(note.uri)) return;
      counted.add(note.uri);
      const asked = this.store.unprovenDeleteAskedAgain(note.uri);
      if (asked >= UNPROVEN_ASKS) {
        this.store.forgetUnprovenDelete(note.uri);
        this.counts.deletesGivenUp += 1;
        const why = outcome.kind === "rejected" ? outcome.reason : "its PDS serves no proof";
        this.log(
          `accounts: giving up on proving ${note.uri} deleted after asking ${asked} more times while its account was active (${why}); the row stays`,
        );
      }
      return;
    }
    // The row kept changing under the answers. It stays remembered, and the
    // next look at the account asks again.
  }

  /** Ask what every path remembered for this account holds. Called when its
   *  PDS has just said the account is active and its rows are served. Throws
   *  when the DID document or the PDS could not be asked for one of them;
   *  what was settled stays settled, and the look is tried again. "out of
   *  time" when the pass used up its time with paths still to ask about. */
  private async settleWrites(did: string, check: Check): Promise<"done" | "out of time"> {
    const out = this.out;
    if (!out) return "done";
    return this.settleEach(
      (after) => this.store.unprovenWrites(did, after),
      (note) => this.settleWrite(note.uri, out, check),
      WRITES_PASS_MS,
    );
  }

  /** One remembered write. Whatever record the signed repo shows at its
   *  path is sent on to be indexed, and nothing else is. */
  private async settleWrite(uri: string, out: CocoreFirehose, check: Check): Promise<void> {
    const turns = (check.turns ??= new Set());
    // Asked about in an earlier pass of this look.
    if (turns.has(uri)) return;
    for (let attempt = 0; attempt < FRESH_PROOF_TRIES; attempt += 1) {
      // Read again each time round: another hint for the path may have been
      // heard, and a proof of the write in question removes the entry.
      const note = this.store.unprovenWrite(uri);
      if (note === null) return;
      // As for a delete: whatever the intake or the write routes did to
      // this row while the proof was on its way is at least as new.
      const watch = this.store.watchRow(uri);
      let outcome: PathOutcome;
      try {
        outcome = await fetchVerifiedRecordAt(this.proofDeps, note);
        if (this.stopped) return;
        if (watch.changed()) continue;
      } finally {
        watch.close();
      }
      turns.add(uri);
      if (outcome.kind === "verified") {
        // Settled before the record is sent on, and only if no hint for the
        // path was heard while the proof was on its way: the write such a
        // hint is about may be newer than the answer, and is asked about on
        // the next look.
        this.store.forgetUnprovenWrite(uri, note.heard);
        this.counts.writesProven += 1;
        this.log(
          `accounts: ${uri} was reported written while its PDS served no proof; its repo proves what it holds now, and that is sent on like any proven record`,
        );
        // Through the same door as a record the intake has just proven, so
        // whatever acts on a newly indexed record acts on this one.
        await out.dispatch(outcome.record);
        return;
      }
      if (outcome.kind === "absent") {
        // The repo holds nothing at that path: the record was deleted
        // since, or never written. There is nothing to index.
        this.store.forgetUnprovenWrite(uri, note.heard);
        return;
      }
      // Active, and still no usable proof: none served, or one that does
      // not verify. Nothing is indexed. Ask on a later look, a few times.
      const asked = this.store.unprovenWriteAskedAgain(uri);
      if (asked >= UNPROVEN_ASKS) {
        this.store.forgetUnprovenWrite(uri, note.heard);
        this.counts.writesGivenUp += 1;
        const why = outcome.kind === "rejected" ? outcome.reason : "its PDS serves no proof";
        this.log(
          `accounts: giving up on proving ${uri} written after asking ${asked} more times while its account was active (${why}); it is not indexed`,
        );
      }
      return;
    }
    // The row kept changing under the answers. The write stays remembered,
    // and the next look at the account asks again.
    turns.add(uri);
  }

  /** Bring an account's set-aside rows back and serve it again. */
  private restore(did: string): Promise<number> {
    return this.drain(
      (limit) => this.store.restoreRows(did, limit),
      () => {
        // The account is served again from here. Its receipts are listed
        // for the settlement pipeline in the same step: a restored row keeps
        // its indexed_at, so one that was never settled may sit outside the
        // window the reconcile loop reads.
        this.store.clearRepoInactive(did, true);
        // And its PDS can be asked about its remembered writes from here.
        this.store.unprovenWritesAskableFrom(did, this.now());
      },
    );
  }

  private async setAside(did: string, status: string, note: string): Promise<void> {
    const was = this.store.inactiveStatus(did);
    // Mark first: from here on anything indexed for the account is set
    // aside too, so the loop below ends with nothing of it served. The time
    // only counts when the status is new.
    this.store.markRepoInactive(did, status, this.now());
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
    outcome:
      | "active"
      | "restored"
      | "setAside"
      | "purged"
      | "ownAccountAlarms"
      | "unclear"
      | "dropped",
  ): void {
    this.counts[outcome] += 1;
    const label =
      outcome === "setAside"
        ? "set_aside"
        : outcome === "ownAccountAlarms"
          ? "own_account"
          : outcome;
    record(runtime, Metric.increment(metrics.intakeAccounts(label)));
  }
}
