// IntakeCompare: evidence for switching transports.
//
// In shadow mode the relay stays the transport that feeds the Indexer while
// the Jetstream intake runs beside it, verifying records but dispatching
// nothing. Both report every record they produce here. A record both
// transports delivered (same uri AND same cid) is a match; one that only a
// single transport delivered within the grace window is a mismatch, and is
// exactly the record that would go missing (or appear from nowhere) after
// the switch.
//
// One difference is expected and counted apart, as `superseded`: the relay
// delivers every version of a record, while the Jetstream intake fetches the
// record after the fact and so only ever sees the version the author's repo
// holds at that moment. A record updated or deleted within that moment is
// delivered by the relay alone. The index ends in the same state either way.
//
// Records whose event time predates this process are ignored when
// one-sided: the two transports resume from different cursors at boot, so
// their replays of the past do not line up and say nothing about parity.

import { makeRuntime, metrics, record, type O11yRuntime } from "@cocore/o11y";
import { Metric } from "effect";

const runtime: O11yRuntime = makeRuntime({ serviceName: "cocore-appview" });

type Source = "relay" | "jetstream";

interface Entry {
  uri: string;
  cid: string;
  eventTimeMs: number;
  firstSeenMs: number;
  relay: boolean;
  jetstream: boolean;
  /** Why the Jetstream intake saw this hint and indexed nothing. */
  skipped?: "superseded" | "rejected" | "dropped";
}

interface Mismatch {
  uri: string;
  cid: string;
  missingFrom: Source;
  eventTime: string;
  /** Set when the Jetstream intake saw the record and failed to index it. */
  reason?: "rejected" | "dropped";
}

export interface IntakeCompareSnapshot {
  since: string;
  matched: number;
  onlyRelay: number;
  onlyJetstream: number;
  /** Relay-only versions that were replaced or deleted before the Jetstream
   *  intake fetched them. Expected; not a mismatch. */
  superseded: number;
  /** Mismatches the missing transport delivered after the grace window. */
  lateMatched: number;
  pending: number;
  recentMismatches: Mismatch[];
}

export interface IntakeCompareOpts {
  /** How long to wait for the other transport before calling a mismatch. */
  graceMs?: number;
  now?: () => number;
}

const DEFAULT_GRACE_MS = 10 * 60 * 1000;
const MISMATCH_LOG_MAX = 50;

export class IntakeCompare {
  private graceMs: number;
  private now: () => number;
  private startedMs: number;
  private entries = new Map<string, Entry>();
  /** Reported mismatches by key, so a late arrival can clear its report. */
  private reported = new Map<string, Mismatch>();
  private matched = 0;
  private onlyRelay = 0;
  private onlyJetstream = 0;
  private superseded = 0;
  private lateMatched = 0;

  constructor(opts: IntakeCompareOpts = {}) {
    this.graceMs = opts.graceMs ?? DEFAULT_GRACE_MS;
    this.now = opts.now ?? Date.now;
    this.startedMs = this.now();
  }

  seen(source: Source, rec: { uri: string; cid: string }, eventTimeMs: number): void {
    const key = `${rec.uri}@${rec.cid}`;
    const late = this.reported.get(key);
    if (late) {
      if (late.missingFrom === source) {
        this.reported.delete(key);
        this.lateMatched += 1;
      }
      return;
    }
    const entry = this.entry(key, rec, eventTimeMs);
    entry[source] = true;
  }

  /** The Jetstream intake saw a hint for this record and indexed nothing. */
  skipped(
    rec: { uri: string; cid: string },
    reason: "superseded" | "rejected" | "dropped",
    eventTimeMs: number,
  ): void {
    const key = `${rec.uri}@${rec.cid}`;
    if (this.reported.has(key)) return;
    this.entry(key, rec, eventTimeMs).skipped = reason;
  }

  private entry(key: string, rec: { uri: string; cid: string }, eventTimeMs: number): Entry {
    let entry = this.entries.get(key);
    if (!entry) {
      entry = {
        uri: rec.uri,
        cid: rec.cid,
        eventTimeMs,
        firstSeenMs: this.now(),
        relay: false,
        jetstream: false,
      };
      this.entries.set(key, entry);
    }
    entry.eventTimeMs = Math.min(entry.eventTimeMs, eventTimeMs);
    return entry;
  }

  /** Classify every entry whose grace window has closed. Call periodically. */
  sweep(): void {
    const cutoff = this.now() - this.graceMs;
    for (const [key, entry] of this.entries) {
      if (entry.relay && entry.jetstream) {
        this.entries.delete(key);
        this.matched += 1;
        record(runtime, Metric.increment(metrics.intakeCompare("matched")));
        continue;
      }
      if (entry.firstSeenMs > cutoff) continue;
      this.entries.delete(key);
      if (entry.eventTimeMs < this.startedMs) continue;
      // Hinted, nothing indexed, and the relay did not deliver it either:
      // neither transport would have indexed it.
      if (!entry.relay && !entry.jetstream) continue;
      if (entry.relay && entry.skipped === "superseded") {
        this.superseded += 1;
        record(runtime, Metric.increment(metrics.intakeCompare("superseded")));
        continue;
      }
      const missingFrom: Source = entry.relay ? "jetstream" : "relay";
      if (missingFrom === "jetstream") this.onlyRelay += 1;
      else this.onlyJetstream += 1;
      record(
        runtime,
        Metric.increment(
          metrics.intakeCompare(missingFrom === "jetstream" ? "only_relay" : "only_jetstream"),
        ),
      );
      console.error(
        `intake-compare: ${entry.uri} (${entry.cid}) was delivered by ${entry.relay ? "relay" : "jetstream"} but not ${missingFrom}`,
      );
      this.reported.set(key, {
        uri: entry.uri,
        cid: entry.cid,
        missingFrom,
        eventTime: new Date(entry.eventTimeMs).toISOString(),
        ...(entry.skipped === "rejected" || entry.skipped === "dropped"
          ? { reason: entry.skipped }
          : {}),
      });
      if (this.reported.size > MISMATCH_LOG_MAX) {
        const oldest = this.reported.keys().next().value;
        if (oldest !== undefined) this.reported.delete(oldest);
      }
    }
  }

  snapshot(): IntakeCompareSnapshot {
    return {
      since: new Date(this.startedMs).toISOString(),
      matched: this.matched,
      onlyRelay: this.onlyRelay,
      onlyJetstream: this.onlyJetstream,
      superseded: this.superseded,
      lateMatched: this.lateMatched,
      pending: this.entries.size,
      recentMismatches: [...this.reported.values()],
    };
  }
}
