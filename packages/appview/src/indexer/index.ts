// AppView indexer.
//
// Subscribes to a Firehose (in-process today; com.atproto.sync via
// @atproto/sync in M5.5) and upserts every dev.cocore.compute.*
// record into the local SQLite store, and drops the row of every record
// its author deletes. The Firehose itself is the seam for the wire
// transport — see @cocore/sdk/firehose.
//
// Federation invariant (proved by indexer.federation.test.ts): any
// two AppView operators subscribed to the same Firehose end up with
// the same set of (uri, cid, body) rows. They may differ in
// retention windows, indexing latency, or the convenience APIs
// they layer on top — but never on whether a given canonical record
// was indexed.

import type { Firehose, IndexedRecord, RecordDeletion } from "@cocore/sdk";
import { Store } from "../store.ts";
import type { UnprovenWrite } from "./jetstream-intake.ts";
import { validateIngest } from "./validate-ingest.ts";

// Re-export the relay wire transport so consumers (e.g. the
// infra/services container) can wire it up via the same package
// subpath as the in-process Indexer — no separate import path,
// no separate package.json `exports` entry.
export { RelayFirehose, type RelayFirehoseOpts } from "./relay-firehose.ts";
export {
  JetstreamIntake,
  defaultIntakeDeps,
  type JetstreamIntakeOpts,
} from "./jetstream-intake.ts";
export { IntakeCompare } from "./intake-compare.ts";
export { AccountFollower } from "./account-status.ts";

/** Accept any cocore-namespaced record, not just compute.*. Account
 *  collections (profile, tokenGrant, friend, tokenPatronage) are
 *  what powers the discovery directory + profile pages + incoming-
 *  friends UI; without indexing them the AppView can't answer
 *  "who has signed up" or "who has friended me." Using a prefix
 *  check rather than enumerating each NSID means new lexicons in
 *  `dev.cocore.*` automatically flow through without touching this
 *  file — but anything outside `dev.cocore.*` is still filtered. */
const COCORE_NAMESPACE_PREFIX = "dev.cocore.";

function isCocoreCollection(collection: string): boolean {
  return collection.startsWith(COCORE_NAMESPACE_PREFIX);
}

export interface FirehoseEvent {
  uri: string;
  cid: string;
  collection: string;
  repo: string;
  rkey: string;
  record: unknown;
}

/** The longest record key the protocol allows, and far more than a CID as
 *  text ever is. */
const MAX_RKEY_CHARS = 512;
const MAX_CID_CHARS = 128;

export class Indexer {
  readonly store: Store;
  private unsubscribe: (() => void) | null = null;
  /** Accounts already reported as having as many unproven writes remembered
   *  as will be, so a run of them writes one line and not one each. Only an
   *  account the index holds rows for can be in it. */
  private fullOfUnprovenWrites = new Set<string>();

  constructor(store: Store) {
    this.store = store;
  }

  /** Process a single firehose event. Used by tests and by the wire layer.
   *  Returns true only when the record was actually indexed. Records that fail
   *  ingest validation (H4: lexicon-invalid, signer-mismatch, or oversized)
   *  are dropped and logged — the AppView is a cache and must never surface a
   *  forged or malformed record as canonical.
   *
   *  The row is keyed by `uri` and everything else in the index trusts that
   *  a row's `repo` is the repo its URI names. So the URI has to be the one
   *  the event's own repo, collection and rkey spell, as it is for `remove`:
   *  an event for one repo must not be able to write a row in another's. */
  ingest(ev: FirehoseEvent): boolean {
    if (!isCocoreCollection(ev.collection)) return false;
    if (ev.uri !== `at://${ev.repo}/${ev.collection}/${ev.rkey}`) {
      console.error(`indexer: dropped ${ev.uri}: uri does not match its repo and key`);
      return false;
    }
    const check = validateIngest(ev.collection, ev.repo, ev.record);
    if (!check.ok) {
      console.error(`indexer: dropped ${ev.collection} ${ev.uri} from ${ev.repo}: ${check.reason}`);
      return false;
    }
    this.store.upsert({
      uri: ev.uri,
      cid: ev.cid,
      collection: ev.collection,
      repo: ev.repo,
      rkey: ev.rkey,
      body: ev.record,
    });
    return true;
  }

  /** Drop the indexed copy of a record its author deleted. Returns true only
   *  when a row was removed. The index is a cache of what each repo holds, so
   *  a row that outlives its record contradicts the source of truth. A
   *  deletion carries nothing to validate, but its URI must be the one its
   *  own repo, collection and rkey spell: a mis-built event must not be able
   *  to evict a row from somebody else's repo. */
  remove(del: RecordDeletion): boolean {
    if (!isCocoreCollection(del.collection)) return false;
    if (del.uri !== `at://${del.repo}/${del.collection}/${del.rkey}`) {
      console.error(`indexer: ignored deletion of ${del.uri}: uri does not match its repo and key`);
      return false;
    }
    return this.store.delete(del.uri);
  }

  /** The index heard that a record was deleted and could not prove it: its
   *  author's PDS served no proof that the path is empty, or one that does
   *  not verify, or could not be reached. The row stays, as it must without
   *  proof. The path is remembered, so the proof is asked for again when the
   *  account's PDS next says the account is active (see account-status.ts):
   *  otherwise a record deleted just before its account went inactive would
   *  be served again when the account returns. Held to the same two checks
   *  as `remove`. */
  noteUnprovenDelete(del: RecordDeletion): void {
    if (!isCocoreCollection(del.collection)) return;
    if (del.uri !== `at://${del.repo}/${del.collection}/${del.rkey}`) {
      console.error(
        `indexer: ignored unproven deletion of ${del.uri}: uri does not match its repo and key`,
      );
      return;
    }
    this.store.noteUnprovenDelete({ did: del.repo, collection: del.collection, rkey: del.rkey });
  }

  /** The index heard that a record was created or updated and could not
   *  prove it: its author's PDS served no proof, or one that does not
   *  verify, or could not be reached. Nothing is indexed, as nothing may be
   *  without proof. The hint is remembered, so the proof is asked for again
   *  when the account's PDS next says the account is active (see
   *  account-status.ts): otherwise a record written just before its account
   *  went inactive would never be indexed. Held to the same two checks as
   *  `ingest` makes before it reads a record, and to the lengths a record
   *  key and a CID can have: a hint is unauthenticated, and this is the one
   *  place its words are stored without a proof. */
  noteUnprovenWrite(write: UnprovenWrite): void {
    if (!isCocoreCollection(write.collection)) return;
    if (write.rkey.length > MAX_RKEY_CHARS || write.cid.length > MAX_CID_CHARS) return;
    if (write.uri !== `at://${write.repo}/${write.collection}/${write.rkey}`) {
      console.error(
        `indexer: ignored unproven write of ${write.uri}: uri does not match its repo and key`,
      );
      return;
    }
    const kept = this.store.noteUnprovenWrite({
      did: write.repo,
      collection: write.collection,
      rkey: write.rkey,
      cid: write.cid,
    });
    if (kept === "noted") {
      this.fullOfUnprovenWrites.delete(write.repo);
    } else if (kept === "full" && !this.fullOfUnprovenWrites.has(write.repo)) {
      this.fullOfUnprovenWrites.add(write.repo);
      console.error(
        `indexer: not remembering the unproven write of ${write.uri}, or any more of ${write.repo}: as many are remembered for that account as will be`,
      );
    }
  }

  /** Subscribe to a Firehose. The handlers are registered for every
   *  cocore collection; non-cocore events on the same firehose are
   *  ignored. Returns the unsubscribe fn. */
  subscribe(firehose: Firehose): () => void {
    const unsubRecords = firehose.on(null, async (rec: IndexedRecord) => {
      this.ingest({
        uri: rec.uri,
        cid: rec.cid,
        collection: rec.collection,
        repo: rec.repo,
        rkey: rec.rkey,
        record: rec.body,
      });
    });
    const unsubDeletions = firehose.onDelete(null, async (del: RecordDeletion) => {
      this.remove(del);
    });
    const unsub = () => {
      unsubRecords();
      unsubDeletions();
    };
    this.unsubscribe = unsub;
    return unsub;
  }

  /** Wire-layer entry point. The real implementation (M5.5) opens a
   *  WebSocket to the relay, decodes CAR blocks, and dispatches via
   *  the Firehose. Today the test harness drives ingest() directly. */
  async runFirehose(_relayUrl: string, _cursor: string | null): Promise<void> {
    throw new Error("runFirehose: not yet wired; use subscribe(firehose) or ingest() directly");
  }
}

// Minimal CLI entry point so `aube run indexer` does something useful.
if (import.meta.url === `file://${process.argv[1]}`) {
  const dbPath = process.env["COCORE_DB"] ?? "./appview.db";
  const relay = process.env["COCORE_RELAY"] ?? "wss://bsky.network";
  const store = new Store(dbPath);
  const indexer = new Indexer(store);
  console.error(`indexer: db=${dbPath} relay=${relay}`);
  await indexer.runFirehose(relay, store.getCursor("relay"));
}
