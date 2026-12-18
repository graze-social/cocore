// Tests for the shadow-mode comparison between the relay and the Jetstream
// intake. Its output is the evidence for switching transports, so the cases
// that matter are the ones where it must NOT cry wolf (boot-time replays,
// one transport simply being slower) and the ones where it must speak up.

import { describe, expect, it } from "vitest";

import { IntakeCompare } from "./intake-compare.ts";

const REC = { uri: "at://did:plc:a/dev.cocore.compute.receipt/r1", cid: "bafy1" };
const GRACE = 60_000;

function setup() {
  let now = 1_000_000;
  const compare = new IntakeCompare({ graceMs: GRACE, now: () => now });
  return {
    compare,
    advance: (ms: number) => {
      now += ms;
    },
    at: () => now,
  };
}

describe("IntakeCompare", () => {
  it("counts a record both transports delivered as matched, whichever came first", () => {
    const t = setup();
    t.advance(1_000);
    t.compare.seen("jetstream", REC, t.at());
    t.advance(2_000);
    t.compare.seen("relay", REC, t.at());
    t.compare.sweep();
    expect(t.compare.snapshot()).toMatchObject({
      matched: 1,
      onlyRelay: 0,
      onlyJetstream: 0,
      pending: 0,
    });
  });

  it("waits out the grace window before calling a mismatch", () => {
    const t = setup();
    t.advance(1_000);
    t.compare.seen("relay", REC, t.at());
    t.advance(GRACE - 1);
    t.compare.sweep();
    expect(t.compare.snapshot()).toMatchObject({ onlyRelay: 0, pending: 1 });

    t.advance(2);
    t.compare.sweep();
    const snap = t.compare.snapshot();
    expect(snap).toMatchObject({ onlyRelay: 1, pending: 0 });
    expect(snap.recentMismatches).toEqual([
      expect.objectContaining({ uri: REC.uri, cid: REC.cid, missingFrom: "jetstream" }),
    ]);
  });

  it("reports a record only Jetstream delivered", () => {
    const t = setup();
    t.advance(1_000);
    t.compare.seen("jetstream", REC, t.at());
    t.advance(GRACE + 1);
    t.compare.sweep();
    expect(t.compare.snapshot()).toMatchObject({ onlyJetstream: 1, onlyRelay: 0 });
  });

  it("treats the same uri with a different cid as a different record", () => {
    const t = setup();
    t.advance(1_000);
    t.compare.seen("relay", REC, t.at());
    t.compare.seen("jetstream", { ...REC, cid: "bafy2" }, t.at());
    t.advance(GRACE + 1);
    t.compare.sweep();
    expect(t.compare.snapshot()).toMatchObject({ matched: 0, onlyRelay: 1, onlyJetstream: 1 });
  });

  it("ignores one-sided records from before this process started (boot-time replays)", () => {
    const t = setup();
    const beforeBoot = t.at() - 30 * 60_000;
    t.advance(1_000);
    t.compare.seen("jetstream", REC, beforeBoot);
    t.advance(GRACE + 1);
    t.compare.sweep();
    expect(t.compare.snapshot()).toMatchObject({
      matched: 0,
      onlyJetstream: 0,
      pending: 0,
      recentMismatches: [],
    });
  });

  it("does not call it a mismatch when the record changed before Jetstream fetched it", () => {
    // The relay delivers every version. The Jetstream intake only ever sees
    // the version the repo holds when it fetches, so a quickly replaced
    // version is relay-only by design and the index ends up the same.
    const t = setup();
    t.advance(1_000);
    t.compare.seen("relay", REC, t.at());
    t.compare.skipped(REC, "superseded", t.at());
    t.advance(GRACE + 1);
    t.compare.sweep();
    expect(t.compare.snapshot()).toMatchObject({
      superseded: 1,
      onlyRelay: 0,
      recentMismatches: [],
    });
  });

  it("still reports a record Jetstream saw but could not verify or reach", () => {
    const t = setup();
    t.advance(1_000);
    t.compare.seen("relay", REC, t.at());
    t.compare.skipped(REC, "dropped", t.at());
    t.advance(GRACE + 1);
    t.compare.sweep();
    const snap = t.compare.snapshot();
    expect(snap).toMatchObject({ onlyRelay: 1, superseded: 0 });
    expect(snap.recentMismatches[0]).toMatchObject({ missingFrom: "jetstream", reason: "dropped" });
  });

  it("clears a reported mismatch when the missing transport delivers late", () => {
    const t = setup();
    t.advance(1_000);
    t.compare.seen("relay", REC, t.at());
    t.advance(GRACE + 1);
    t.compare.sweep();
    expect(t.compare.snapshot().recentMismatches).toHaveLength(1);

    t.compare.seen("jetstream", REC, t.at());
    const snap = t.compare.snapshot();
    expect(snap.lateMatched).toBe(1);
    expect(snap.recentMismatches).toHaveLength(0);
  });
});
