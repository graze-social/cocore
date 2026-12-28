// The in-process Firehose carries two kinds of event: records (create or
// update) and deletions. These pin the deletion channel's contract, which is
// the record channel's: collection filters apply, one subscriber's failure
// does not reach the others, and the two channels do not cross.

import { describe, expect, it, vi } from "vitest";

import { Firehose, type RecordDeletion } from "./firehose.ts";

const RECEIPT = "dev.cocore.compute.receipt";
const JOB = "dev.cocore.compute.job";

function deletion(collection: string): RecordDeletion {
  return { uri: `at://did:plc:p/${collection}/1`, collection, repo: "did:plc:p", rkey: "1" };
}

describe("Firehose deletions", () => {
  it("delivers a deletion to subscribers of its collection only", async () => {
    const firehose = new Firehose();
    const all: string[] = [];
    const receipts: string[] = [];
    firehose.onDelete(null, async (del) => void all.push(del.uri));
    firehose.onDelete(RECEIPT, async (del) => void receipts.push(del.uri));

    await firehose.dispatchDelete(deletion(RECEIPT));
    await firehose.dispatchDelete(deletion(JOB));

    expect(all).toEqual([`at://did:plc:p/${RECEIPT}/1`, `at://did:plc:p/${JOB}/1`]);
    expect(receipts).toEqual([`at://did:plc:p/${RECEIPT}/1`]);
  });

  it("does not hand a deletion to record subscribers, or a record to deletion subscribers", async () => {
    const firehose = new Firehose();
    const records: string[] = [];
    const deletions: string[] = [];
    firehose.on(null, async (rec) => void records.push(rec.uri));
    firehose.onDelete(null, async (del) => void deletions.push(del.uri));

    await firehose.dispatchDelete(deletion(RECEIPT));
    expect(records).toEqual([]);

    await firehose.dispatch({ ...deletion(JOB), cid: "bafy", body: {} });
    expect(records).toEqual([`at://did:plc:p/${JOB}/1`]);
    expect(deletions).toEqual([`at://did:plc:p/${RECEIPT}/1`]);
  });

  it("keeps delivering when one subscriber throws", async () => {
    const firehose = new Firehose();
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const seen: string[] = [];
    firehose.onDelete(null, async () => {
      throw new Error("subscriber broke");
    });
    firehose.onDelete(null, async (del) => void seen.push(del.uri));

    await firehose.dispatchDelete(deletion(RECEIPT));

    expect(seen).toHaveLength(1);
    expect(logged).toHaveBeenCalledWith("firehose deletion subscriber error:", "subscriber broke");
    logged.mockRestore();
  });

  it("stops delivering after unsubscribe", async () => {
    const firehose = new Firehose();
    const seen: string[] = [];
    const unsubscribe = firehose.onDelete(null, async (del) => void seen.push(del.uri));
    unsubscribe();
    await firehose.dispatchDelete(deletion(RECEIPT));
    expect(seen).toEqual([]);
  });
});
