// Tests for the Jetstream intake.
//
// The security-critical half is `fetchVerifiedRecord`: a Jetstream event is
// only a hint, and a record is indexed only when a proof from its author's
// PDS verifies against the author's signing key. Those tests build REAL
// signed repos (a secp256k1 keypair, a commit, an MST) and real
// `sync.getRecord` proof CARs, so they exercise the same cryptography as
// production rather than a mock of it.
//
// The other half is delivery: the persisted cursor must never move past a
// hint that is still unverified, so a crash or a flaky PDS replays instead
// of dropping. Those tests drive the intake through a fake socket.

import { Secp256k1Keypair } from "@atproto/crypto";
import { MemoryBlockstore, Repo, WriteOpAction, getRecords } from "@atproto/repo";
import { Firehose, type IndexedRecord } from "@cocore/sdk";
import { describe, expect, it } from "vitest";

import {
  CursorTracker,
  JetstreamIntake,
  buildSubscribeUrl,
  fetchVerifiedRecord,
  isPublicHttpsOrigin,
  parseJetstreamEvent,
  type IntakeDeps,
  type RecordHint,
  type SocketFactory,
  type SocketHandlers,
} from "./jetstream-intake.ts";

const DID = "did:plc:testprovider0000000000000";
const RECEIPT = "dev.cocore.compute.receipt";
const PDS = "https://pds.example.com";

async function collect(chunks: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of chunks) {
    parts.push(chunk);
    size += chunk.byteLength;
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/** A real signed repo holding one receipt, plus helpers to mint proofs. */
async function makeRepo(did = DID) {
  const keypair = await Secp256k1Keypair.create();
  const storage = new MemoryBlockstore();
  const body = {
    $type: RECEIPT,
    provider: did,
    model: "stub",
    tokens: { in: 3, out: 5 },
    sig: new Uint8Array([1, 2, 3, 4]),
  };
  let repo = await Repo.create(storage, did, keypair, [
    { action: WriteOpAction.Create, collection: RECEIPT, rkey: "r1", record: body },
  ]);
  const cidOf = async (rkey: string) => {
    const cid = await repo.data.get(`${RECEIPT}/${rkey}`);
    if (!cid) throw new Error(`no record at ${rkey}`);
    return cid.toString();
  };
  const proof = (rkey: string) =>
    collect(getRecords(storage, repo.cid, [{ collection: RECEIPT, rkey }]));
  const update = async (rkey: string, record: Record<string, unknown>) => {
    repo = await repo.applyWrites(
      { action: WriteOpAction.Update, collection: RECEIPT, rkey, record },
      keypair,
    );
  };
  return { keypair, body, cidOf, proof, update, signingKey: keypair.did() };
}

function depsFor(
  signingKey: string,
  proof: () => Promise<Uint8Array | null>,
): IntakeDeps & { resolves: boolean[]; fetches: number } {
  const deps = {
    resolves: [] as boolean[],
    fetches: 0,
    resolveIdentity: async (_did: string, forceRefresh?: boolean) => {
      deps.resolves.push(forceRefresh === true);
      return { pds: PDS, signingKey };
    },
    fetchRecordProof: async () => {
      deps.fetches += 1;
      return proof();
    },
  };
  return deps;
}

describe("fetchVerifiedRecord", () => {
  it("accepts a record whose proof verifies, decoded exactly as the relay path decodes it", async () => {
    const repo = await makeRepo();
    const cid = await repo.cidOf("r1");
    const deps = depsFor(repo.signingKey, () => repo.proof("r1"));

    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid,
    });

    expect(outcome.kind).toBe("verified");
    if (outcome.kind !== "verified") return;
    expect(outcome.record).toMatchObject({
      uri: `at://${DID}/${RECEIPT}/r1`,
      cid,
      collection: RECEIPT,
      repo: DID,
      rkey: "r1",
    });
    const body = outcome.record.body as typeof repo.body;
    expect(body.tokens).toEqual({ in: 3, out: 5 });
    // `bytes` fields come back as bytes (the relay path's shape), not as the
    // `{ $bytes }` JSON form Jetstream itself would have handed us.
    expect(body.sig).toBeInstanceOf(Uint8Array);
    expect([...body.sig]).toEqual([1, 2, 3, 4]);
    expect(deps.resolves).toEqual([false]);
  });

  it("rejects a proof signed by a key that is not in the author's DID document", async () => {
    const repo = await makeRepo();
    const stranger = await Secp256k1Keypair.create();
    const deps = depsFor(stranger.did(), () => repo.proof("r1"));

    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid: await repo.cidOf("r1"),
    });

    expect(outcome.kind).toBe("rejected");
    // It re-resolved the DID document once before giving up.
    expect(deps.resolves).toEqual([false, true]);
  });

  it("recovers when the first key is stale and a forced re-resolve returns the rotated key", async () => {
    const repo = await makeRepo();
    const stale = await Secp256k1Keypair.create();
    const deps = depsFor(repo.signingKey, () => repo.proof("r1"));
    deps.resolveIdentity = async (_did, forceRefresh) => {
      deps.resolves.push(forceRefresh === true);
      return { pds: PDS, signingKey: forceRefresh ? repo.signingKey : stale.did() };
    };

    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid: await repo.cidOf("r1"),
    });

    expect(outcome.kind).toBe("verified");
    expect(deps.resolves).toEqual([false, true]);
  });

  it("rejects a validly signed proof from someone else's repo", async () => {
    // The attacker's PDS serves a real, correctly signed repo — just not the
    // one the hint names. The commit's DID must match the hinted DID.
    const attacker = await makeRepo("did:plc:attacker000000000000000000");
    const deps = depsFor(attacker.signingKey, () => attacker.proof("r1"));

    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid: await attacker.cidOf("r1"),
    });

    expect(outcome.kind).toBe("rejected");
  });

  it("treats a hint as superseded when the repo now holds a different CID at that path", async () => {
    const repo = await makeRepo();
    const oldCid = await repo.cidOf("r1");
    await repo.update("r1", { ...repo.body, model: "changed" });
    const deps = depsFor(repo.signingKey, () => repo.proof("r1"));

    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid: oldCid,
    });

    expect(outcome.kind).toBe("superseded");
  });

  it("does not let a hint claim a CID for a path that holds a different record", async () => {
    // A forged hint: a real CID from this repo, but named at the wrong rkey.
    const repo = await makeRepo();
    const deps = depsFor(repo.signingKey, () => repo.proof("r1"));

    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "does-not-exist",
      cid: await repo.cidOf("r1"),
    });

    expect(outcome.kind).toBe("superseded");
  });

  it("treats a PDS that has no such record as superseded", async () => {
    const repo = await makeRepo();
    const deps = depsFor(repo.signingKey, async () => null);
    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid: await repo.cidOf("r1"),
    });
    expect(outcome.kind).toBe("superseded");
  });

  it("rejects bytes that are not a CAR at all", async () => {
    const repo = await makeRepo();
    const deps = depsFor(repo.signingKey, async () => new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7]));
    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid: await repo.cidOf("r1"),
    });
    expect(outcome.kind).toBe("rejected");
  });

  it("throws on a transient failure so the caller can retry", async () => {
    const repo = await makeRepo();
    const deps = depsFor(repo.signingKey, async () => {
      throw new Error("getRecord 503 from pds.example.com");
    });
    await expect(
      fetchVerifiedRecord(deps, { did: DID, collection: RECEIPT, rkey: "r1", cid: "bafy" }),
    ).rejects.toThrow("503");
  });
});

describe("parseJetstreamEvent", () => {
  it("parses a commit event", () => {
    const evt = parseJetstreamEvent(
      JSON.stringify({
        did: DID,
        time_us: 1_700_000_000_000_000,
        kind: "commit",
        commit: { rev: "3k", operation: "create", collection: RECEIPT, rkey: "r1", cid: "bafyx" },
      }),
    );
    expect(evt).toEqual({
      kind: "commit",
      timeUs: 1_700_000_000_000_000,
      did: DID,
      operation: "create",
      collection: RECEIPT,
      rkey: "r1",
      cid: "bafyx",
    });
  });

  it("keeps the timestamp of identity and account events so the cursor still advances", () => {
    expect(parseJetstreamEvent(JSON.stringify({ did: DID, time_us: 5, kind: "identity" }))).toEqual(
      { kind: "other", timeUs: 5 },
    );
  });

  it("returns null for garbage and for commits missing required fields", () => {
    expect(parseJetstreamEvent("not json")).toBeNull();
    expect(parseJetstreamEvent(JSON.stringify({ kind: "commit" }))).toBeNull();
    expect(
      parseJetstreamEvent(JSON.stringify({ did: DID, time_us: 5, kind: "commit", commit: {} })),
    ).toBeNull();
  });
});

describe("buildSubscribeUrl", () => {
  it("asks the instance to filter to each collection and to start at the cursor", () => {
    const url = new URL(
      buildSubscribeUrl(
        "wss://jetstream.example/subscribe",
        [RECEIPT, "dev.cocore.compute.job"],
        42,
      ),
    );
    expect(url.searchParams.getAll("wantedCollections")).toEqual([
      RECEIPT,
      "dev.cocore.compute.job",
    ]);
    expect(url.searchParams.get("cursor")).toBe("42");
  });

  it("omits the cursor for a live tail", () => {
    const url = new URL(buildSubscribeUrl("wss://jetstream.example/subscribe", [RECEIPT]));
    expect(url.searchParams.has("cursor")).toBe(false);
  });
});

describe("CursorTracker", () => {
  it("never reports a cursor at or past an event that is still in flight", () => {
    const tracker = new CursorTracker(10);
    tracker.observe(20);
    tracker.begin(30);
    tracker.observe(40);
    tracker.begin(50);
    expect(tracker.safe()).toBe(29);
    tracker.end(50);
    expect(tracker.safe()).toBe(29);
    tracker.end(30);
    expect(tracker.safe()).toBe(50);
    expect(tracker.pending()).toBe(0);
  });
});

describe("isPublicHttpsOrigin", () => {
  it("allows public https PDS hosts only", () => {
    expect(isPublicHttpsOrigin("https://porcini.us-east.host.bsky.network")).toBe(true);
    for (const bad of [
      "http://pds.example.com",
      "https://localhost",
      "https://169.254.169.254",
      "https://10.20.0.5:8443",
      "https://[::1]",
      "https://cocore-services",
      "https://kubernetes.default.svc",
      "https://postgres.railway.internal",
      "not a url",
    ]) {
      expect(isPublicHttpsOrigin(bad), bad).toBe(false);
    }
  });
});

// ---------------------------------------------------------------- intake ---

function fakeSockets() {
  const conns: { url: string; handlers: SocketHandlers; closed: boolean }[] = [];
  const connect: SocketFactory = (url, handlers) => {
    const conn = { url, handlers, closed: false };
    conns.push(conn);
    return {
      close: () => {
        conn.closed = true;
      },
    };
  };
  return { conns, connect };
}

async function waitFor(cond: () => boolean, ms = 3_000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error("waitFor timed out");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function commitFrame(hint: RecordHint, timeUs: number, operation = "create"): string {
  return JSON.stringify({
    did: hint.did,
    time_us: timeUs,
    kind: "commit",
    commit: {
      rev: "3k",
      operation,
      collection: hint.collection,
      rkey: hint.rkey,
      cid: hint.cid,
      record: {},
    },
  });
}

const T0 = 1_800_000_000_000_000;

async function harness(opts: { shadow?: boolean; retryDelaysMs?: number[] } = {}) {
  const repo = await makeRepo();
  const hint: RecordHint = {
    did: DID,
    collection: RECEIPT,
    rkey: "r1",
    cid: await repo.cidOf("r1"),
  };
  const deps = depsFor(repo.signingKey, () => repo.proof("r1"));
  const sockets = fakeSockets();
  const out = new Firehose();
  const dispatched: IndexedRecord[] = [];
  out.on(null, async (rec) => {
    dispatched.push(rec);
  });
  const reported: IndexedRecord[] = [];
  const skipped: string[] = [];
  const cursors: number[] = [];
  const intake = new JetstreamIntake({
    services: ["wss://a.example/subscribe", "wss://b.example/subscribe"],
    ...(opts.shadow ? {} : { out }),
    onRecord: (rec) => reported.push(rec),
    onSkipped: (rec, reason) => skipped.push(`${reason} ${rec.uri}`),
    initialCursor: T0,
    setCursor: async (cursor) => {
      cursors.push(cursor);
    },
    deps,
    connect: sockets.connect,
    retryDelaysMs: opts.retryDelaysMs ?? [10],
  });
  intake.start();
  await waitFor(() => sockets.conns.length === 1);
  const push = (frame: string) => sockets.conns.at(-1)!.handlers.onMessage(frame);
  return { repo, hint, deps, sockets, dispatched, reported, skipped, cursors, intake, push };
}

describe("JetstreamIntake", () => {
  it("subscribes from just before the stored cursor, filtered to the cocore collections", async () => {
    const h = await harness();
    const url = new URL(h.sockets.conns[0]!.url);
    expect(url.host).toBe("a.example");
    expect(url.searchParams.get("cursor")).toBe(String(T0 - 5_000_000));
    expect(url.searchParams.getAll("wantedCollections")).toContain(RECEIPT);
    await h.intake.stop();
  });

  it("verifies a hinted record against its PDS and dispatches it", async () => {
    const h = await harness();
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();

    expect(h.deps.fetches).toBe(1);
    expect(h.dispatched.map((r) => r.uri)).toEqual([`at://${DID}/${RECEIPT}/r1`]);
    expect(h.dispatched[0]!.cid).toBe(h.hint.cid);
    expect(h.reported).toHaveLength(1);

    await h.intake.stop();
    expect(h.cursors.at(-1)).toBe(T0 + 100);
    expect(h.intake.getStats()).toMatchObject({ hints: 1, verified: 1, pending: 0 });
  });

  it("in shadow mode verifies and reports but dispatches nothing", async () => {
    const h = await harness({ shadow: true });
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();

    expect(h.reported).toHaveLength(1);
    expect(h.dispatched).toHaveLength(0);
    await h.intake.stop();
  });

  it("does not fetch for deletes, other collections, or identity noise, but still advances the cursor", async () => {
    const h = await harness();
    h.push(commitFrame(h.hint, T0 + 10, "delete"));
    h.push(commitFrame({ ...h.hint, collection: "app.bsky.feed.post" }, T0 + 20));
    h.push(JSON.stringify({ did: DID, time_us: T0 + 30, kind: "identity" }));
    await h.intake.idle();

    expect(h.deps.fetches).toBe(0);
    expect(h.dispatched).toHaveLength(0);
    await h.intake.stop();
    expect(h.cursors.at(-1)).toBe(T0 + 30);
  });

  it("holds the cursor behind a hint whose PDS is failing, then indexes it on retry", async () => {
    const h = await harness({ retryDelaysMs: [40] });
    let failing = true;
    const real = h.deps.fetchRecordProof;
    h.deps.fetchRecordProof = async (pds, hint) => {
      if (failing) throw new Error("getRecord 503");
      return real(pds, hint);
    };

    h.push(commitFrame(h.hint, T0 + 100));
    h.push(JSON.stringify({ did: DID, time_us: T0 + 900, kind: "account" }));
    await h.intake.idle();

    // Later events arrived, but the cursor must stay before the unverified hint
    // so a crash here would replay it.
    expect(h.dispatched).toHaveLength(0);
    expect(h.intake.getStats()).toMatchObject({ pending: 1, retried: 1, cursorUs: T0 + 99 });

    failing = false;
    await waitFor(() => h.dispatched.length === 1);
    expect(h.intake.getStats()).toMatchObject({ pending: 0, verified: 1, cursorUs: T0 + 900 });
    await h.intake.stop();
  });

  it("gives up after the retry budget, logs it as dropped, and releases the cursor", async () => {
    const h = await harness({ retryDelaysMs: [5, 5] });
    h.deps.fetchRecordProof = async () => {
      throw new Error("getRecord 503");
    };
    h.push(commitFrame(h.hint, T0 + 100));
    await waitFor(() => h.intake.getStats().dropped === 1);

    expect(h.dispatched).toHaveLength(0);
    expect(h.intake.getStats()).toMatchObject({ retried: 2, dropped: 1, pending: 0 });
    expect(h.skipped).toEqual([`dropped at://${DID}/${RECEIPT}/r1`]);
    await h.intake.stop();
  });

  it("indexes nothing for a version the repo has already replaced, and says so", async () => {
    const h = await harness();
    const oldCid = h.hint.cid;
    await h.repo.update("r1", { ...h.repo.body, model: "changed" });
    h.push(commitFrame({ ...h.hint, cid: oldCid }, T0 + 100));
    await h.intake.idle();

    expect(h.dispatched).toHaveLength(0);
    expect(h.skipped).toEqual([`superseded at://${DID}/${RECEIPT}/r1`]);
    expect(h.intake.getStats()).toMatchObject({ superseded: 1, pending: 0 });
    await h.intake.stop();
  });

  it("fetches a hint once even when a reconnect replays it", async () => {
    const h = await harness();
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();

    expect(h.deps.fetches).toBe(1);
    expect(h.dispatched).toHaveLength(1);
    await h.intake.stop();
  });

  it("reconnects to the next instance, resuming from the safe cursor", async () => {
    const h = await harness();
    h.push(JSON.stringify({ did: DID, time_us: T0 + 7_000_000, kind: "identity" }));
    h.sockets.conns[0]!.handlers.onClose("closed code=1006");

    await waitFor(() => h.sockets.conns.length === 2, 5_000);
    const url = new URL(h.sockets.conns[1]!.url);
    expect(url.host).toBe("b.example");
    expect(url.searchParams.get("cursor")).toBe(String(T0 + 7_000_000 - 5_000_000));
    expect(h.sockets.conns[0]!.closed).toBe(true);
    await h.intake.stop();
  });
});
