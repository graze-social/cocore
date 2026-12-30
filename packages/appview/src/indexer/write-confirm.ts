// WriteConfirmer: how this AppView's own write routes reach its index.
//
// A write route talks to a member's PDS and gets an answer: "created, at
// this URI, with this CID", or "deleted". That answer is the PDS's word. A
// PDS is whatever server the member's DID document names, so its word is
// not evidence of what the member's repo holds, and it is no evidence at
// all about anyone else's repo. The wire intake never takes a PDS's word:
// the relay path checks each op against a signed commit, and the Jetstream
// path fetches a signed proof for each hint.
//
// The write routes are held to the same rule here. After a write, the route
// names the path it touched (the caller's DID, the collection, the record
// key) and this module asks that repo for a proof of what the path holds,
// with the same two checks the Jetstream intake uses:
//
//   * a create or update is indexed only when the signed commit holds the
//     CID the PDS reported at that path, and what is indexed is the record
//     decoded from the proven block, not the body the caller sent;
//   * a delete drops the row only when the signed commit holds nothing at
//     that path.
//
// Anything else leaves the index as it was: no proof, a proof that does not
// verify, a PDS that still cannot be reached after a few tries. The wire
// intake brings the same change later, and is the backstop. A write or a
// delete that ends with no answer either way is also remembered in the index
// (`noteUnprovenWrite`, `noteUnprovenDelete`), as the intake's are, so its
// proof is asked for again later.
//
// The URI of the row is built here from the DID, collection and record key.
// No URI a PDS returns is ever used as a key into the index.

import { logWarn, makeRuntime, metrics, record } from "@cocore/o11y";
import type { RecordDeletion } from "@cocore/sdk";
import { Metric } from "effect";

import type { RowWatch } from "../store.ts";
import type { FirehoseEvent } from "./index.ts";
import {
  fetchVerifiedDeletion,
  fetchVerifiedRecord,
  type IntakeDeps,
  type RecordPath,
  type UnprovenWrite,
} from "./jetstream-intake.ts";

const runtime = makeRuntime({ serviceName: "cocore-appview" });

/** The index as the confirmer writes it. The `Indexer` is one. */
interface ConfirmedIndex {
  ingest(ev: FirehoseEvent): boolean;
  remove(del: RecordDeletion): boolean;
  noteUnprovenDelete(del: RecordDeletion): void;
  noteUnprovenWrite(write: UnprovenWrite): void;
}

/** The rows as the confirmer watches them. The `Store` is one. */
interface WatchedRows {
  watchRow(uri: string): RowWatch;
}

/** How long to wait before asking again when the PDS could not be asked
 *  (network, 429, 5xx). It accepted a write a moment ago, so this is rare
 *  and usually brief; two more tries cover it without holding a record's
 *  later confirmations up for long. */
const DEFAULT_RETRY_DELAYS_MS = [1_000, 5_000];

/** A proof that came back and settles the matter against the write: it does
 *  not verify, or the PDS will not serve one. Asking again would not help. */
interface Refused {
  refused: string;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    // A confirmation still waiting must not keep the process from exiting.
    timer.unref?.();
  });
}

/** What a confirmation did to the index. */
type Confirmation =
  /** The repo proved the write, and the row now matches it. */
  | "indexed"
  /** The repo proved the path empty, and the row (if any) is gone. */
  | "removed"
  /** The index was left as it was. */
  | "unchanged";

function uriOf(path: RecordPath): string {
  return `at://${path.did}/${path.collection}/${path.rkey}`;
}

export class WriteConfirmer {
  private index: ConfirmedIndex;
  private rows: WatchedRows;
  private deps: IntakeDeps;
  private retryDelays: number[];
  /** One confirmation at a time per URI, in the order the writes were made. */
  private tails = new Map<string, Promise<unknown>>();

  constructor(
    index: ConfirmedIndex,
    rows: WatchedRows,
    deps: IntakeDeps,
    opts: { retryDelaysMs?: number[] } = {},
  ) {
    this.index = index;
    this.rows = rows;
    this.deps = deps;
    this.retryDelays = opts.retryDelaysMs ?? DEFAULT_RETRY_DELAYS_MS;
  }

  /** The PDS says it now holds `cid` at `path`. Index the record if the
   *  repo proves it. Never rejects. */
  written(path: RecordPath, cid: string): Promise<Confirmation> {
    return this.inOrder(
      path,
      "publish",
      async (watch) => {
        const outcome = await fetchVerifiedRecord(this.deps, { ...path, cid });
        if (outcome.kind === "rejected") return { refused: outcome.reason };
        if (outcome.kind === "unproven") {
          return { refused: "the PDS served no proof of the record" };
        }
        // Superseded: the repo does not hold that CID at that path. Either a
        // later write replaced it (and confirms itself), or the PDS never
        // committed what it reported. There is nothing proven to index.
        if (outcome.kind !== "verified") return "unchanged";
        if (watch.changed()) return "unchanged";
        const rec = outcome.record;
        const indexed = this.index.ingest({
          uri: rec.uri,
          cid: rec.cid,
          collection: rec.collection,
          repo: rec.repo,
          rkey: rec.rkey,
          record: rec.body,
        });
        return indexed ? "indexed" : "unchanged";
      },
      // No answer either way. Nothing is indexed; the question is kept.
      () =>
        this.index.noteUnprovenWrite({
          uri: uriOf(path),
          cid,
          collection: path.collection,
          repo: path.did,
          rkey: path.rkey,
        }),
    );
  }

  /** The PDS says `path` holds nothing (it deleted the record, or reports
   *  there is none). Drop the row if the repo proves that. Never rejects. */
  deleted(path: RecordPath): Promise<Confirmation> {
    const deletion: RecordDeletion = {
      uri: uriOf(path),
      collection: path.collection,
      repo: path.did,
      rkey: path.rkey,
    };
    return this.inOrder(
      path,
      "unpublish",
      async (watch) => {
        const outcome = await fetchVerifiedDeletion(this.deps, path);
        if (outcome.kind === "rejected") return { refused: outcome.reason };
        if (outcome.kind === "unproven") {
          return { refused: "the PDS served no proof that the record is gone" };
        }
        // Superseded: the repo holds a record at that path. The row stays.
        if (outcome.kind !== "deleted") return "unchanged";
        if (watch.changed()) return "unchanged";
        this.index.remove(deletion);
        return "removed";
      },
      // No answer either way. The row stays; the question is kept.
      () => this.index.noteUnprovenDelete(deletion),
    );
  }

  /** Run one confirmation after any earlier one for the same URI, under a
   *  watch on its row.
   *
   *  A proof is the repo as it was when the PDS answered, and it arrives
   *  later. Two writes to one record confirm in the order they were made,
   *  so the second one's fetch starts after the first one's effect. And if
   *  anything else changed the row while the proof was on its way (the wire
   *  intake delivering this change, or a newer one), the proof is not
   *  applied: what is there may be newer than what was fetched, and the
   *  intake is the one that delivers every change in order.
   *
   *  `task` throws when the PDS could not be asked; that is tried again a
   *  couple of times, for as long as nothing else has touched the row.
   *
   *  `unanswered` runs when the confirmation ends with nothing proven either
   *  way (a refusal, or a PDS that stayed unreachable) and nothing else has
   *  touched the row meanwhile. */
  private inOrder(
    path: RecordPath,
    op: "publish" | "unpublish",
    task: (watch: RowWatch) => Promise<Confirmation | Refused>,
    unanswered?: () => void,
  ): Promise<Confirmation> {
    const uri = uriOf(path);
    const run = async (): Promise<Confirmation> => {
      const watch = this.rows.watchRow(uri);
      try {
        for (let attempt = 0; ; attempt += 1) {
          try {
            const result = await task(watch);
            if (typeof result === "string") return result;
            reportNotConfirmed(op, path, result.refused);
            if (!watch.changed()) unanswered?.();
            return "unchanged";
          } catch (e) {
            // The row moved on without us: nothing here to report or redo.
            if (watch.changed()) return "unchanged";
            const delay = this.retryDelays[attempt];
            if (delay === undefined) {
              reportNotConfirmed(op, path, e);
              unanswered?.();
              return "unchanged";
            }
            await sleep(delay);
            if (watch.changed()) return "unchanged";
          }
        }
      } catch (e) {
        // Nothing above is expected to throw. A confirmation never rejects.
        reportNotConfirmed(op, path, e);
        return "unchanged";
      } finally {
        watch.close();
      }
    };
    const result = (this.tails.get(uri) ?? Promise.resolve()).then(run, run);
    this.tails.set(uri, result);
    void result.then(() => {
      if (this.tails.get(uri) === result) this.tails.delete(uri);
    });
    return result;
  }
}

/** Count and log a write the index did not follow: no proof of it, or no
 *  usable description of it. The write itself reached the PDS and the caller
 *  is told so; the wire intake is what brings the index in line. The
 *  metric's name dates from when these writes went to the bridge over HTTP. */
export function reportNotConfirmed(
  op: "publish" | "unpublish",
  at: { collection: string; did: string },
  cause: unknown,
): void {
  record(runtime, Metric.increment(metrics.mirrorFailed));
  record(
    runtime,
    logWarn(`appview index ${op} not confirmed; relying on the wire intake`, {
      collection: at.collection,
      repo: at.did,
      error: cause instanceof Error ? cause.message : String(cause),
    }),
  );
}
