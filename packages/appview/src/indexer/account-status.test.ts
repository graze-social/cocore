// Tests for account standing.
//
// An `#account` event is an unsigned hint on both transports. The rule under
// test: nothing in the index changes on an event's word; the account's own
// PDS is asked, and its answer alone decides. The end-to-end tests at the
// bottom drive each intake with a real event (a WebSocket frame through
// @atproto/sync for the relay, a Jetstream text frame for Jetstream) into a
// real store.

import { createHash } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { createServer, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Duplex } from "node:stream";

import { Secp256k1Keypair } from "@atproto/crypto";
import { BlockMap, MemoryBlockstore, Repo, WriteOpAction, getRecords } from "@atproto/repo";
import { Firehose } from "@cocore/sdk";
import { describe, expect, it, vi } from "vitest";

import { Store } from "../store.ts";
import {
  AccountFollower,
  fetchAccountStanding,
  repoStatusFetcher,
  standingFromRepoStatus,
  type AccountStatusDeps,
  type RepoStatusAnswer,
} from "./account-status.ts";
import { Indexer } from "./index.ts";
import {
  JetstreamIntake,
  parseJetstreamEvent,
  type IntakeDeps,
  type SocketFactory,
  type SocketHandlers,
} from "./jetstream-intake.ts";
import { RelayFirehose } from "./relay-firehose.ts";

const ALICE = "did:plc:alice000000000000000000";
const BOB = "did:plc:bob00000000000000000000";
const RECEIPT = "dev.cocore.compute.receipt";
const PROFILE = "dev.cocore.account.profile";
const PDS = "https://pds.example.com";

function newStore(): Store {
  return new Store(join(mkdtempSync(join(tmpdir(), "cocore-accounts-")), "appview.db"));
}

function put(store: Store, repo: string, collection: string, rkey: string, body: object = {}) {
  const uri = `at://${repo}/${collection}/${rkey}`;
  store.upsert({ uri, cid: `cid-${rkey}`, collection, repo, rkey, body });
  return uri;
}

function setAsideCount(store: Store, repo: string): number {
  const row = store.db
    .prepare(`SELECT COUNT(*) AS n FROM records_set_aside WHERE repo = ?`)
    .get(repo) as { n: number };
  return row.n;
}

const ok = (did: string, active: boolean, status?: string): RepoStatusAnswer => ({
  httpStatus: 200,
  body: { did, active, ...(status ? { status } : {}) },
});
const xrpcError = (error: string, httpStatus = 400): RepoStatusAnswer => ({
  httpStatus,
  body: { error, message: `${error}: test` },
});

/** A PDS whose answer per account the test sets. An account with no entry
 *  is active. A function entry is called each time, so it can throw. */
function fakePds(initial: Record<string, RepoStatusAnswer | (() => RepoStatusAnswer)> = {}) {
  const answers = new Map(Object.entries(initial));
  const asked: string[] = [];
  const deps: AccountStatusDeps = {
    resolvePds: async () => PDS,
    fetchRepoStatus: async (_pds, did) => {
      asked.push(did);
      const answer = answers.get(did) ?? ok(did, true);
      return typeof answer === "function" ? answer() : answer;
    },
  };
  return { deps, asked, answers };
}

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
/** The follower's default: how long a PDS must have said "deleted". */
const GRACE = 7 * DAY;

/** A clock the test moves. */
function testClock(start = Date.UTC(2026, 11, 1)) {
  let t = start;
  return {
    now: () => t,
    advance: (ms: number) => {
      t += ms;
    },
  };
}

interface FollowerTestOpts {
  retryDelaysMs?: number[];
  now?: () => number;
  deleteGraceMs?: number;
  exempt?: string[];
}

function follower(store: Store, deps: AccountStatusDeps, opts: FollowerTestOpts = {}) {
  const lines: string[] = [];
  const f = new AccountFollower({
    store,
    deps,
    retryDelaysMs: opts.retryDelaysMs ?? [],
    recheckMs: 0,
    ...(opts.now ? { now: opts.now } : {}),
    ...(opts.deleteGraceMs !== undefined ? { deleteGraceMs: opts.deleteGraceMs } : {}),
    ...(opts.exempt ? { exempt: opts.exempt } : {}),
    log: (line) => lines.push(line),
  });
  return { follower: f, lines };
}

// ------------------------------------------------------------- standing ----

describe("standingFromRepoStatus", () => {
  it("reads an active account", () => {
    expect(standingFromRepoStatus(ALICE, ok(ALICE, true))).toEqual({ kind: "active" });
  });

  it("reads the three statuses a PDS can undo as inactive", () => {
    for (const status of ["takendown", "suspended", "deactivated"]) {
      expect(standingFromRepoStatus(ALICE, ok(ALICE, false, status)), status).toEqual({
        kind: "inactive",
        status,
      });
    }
  });

  it("reads `deleted` and `RepoNotFound` as deleted", () => {
    expect(standingFromRepoStatus(ALICE, ok(ALICE, false, "deleted"))).toEqual({
      kind: "deleted",
    });
    // What a reference PDS answers once the account row is gone.
    expect(standingFromRepoStatus(ALICE, xrpcError("RepoNotFound"))).toEqual({ kind: "deleted" });
  });

  it("reads the error names some PDSes use in place of a status body", () => {
    expect(standingFromRepoStatus(ALICE, xrpcError("RepoTakendown"))).toEqual({
      kind: "inactive",
      status: "takendown",
    });
    expect(standingFromRepoStatus(ALICE, xrpcError("RepoDeactivated"))).toEqual({
      kind: "inactive",
      status: "deactivated",
    });
    expect(standingFromRepoStatus(ALICE, xrpcError("RepoSuspended"))).toEqual({
      kind: "inactive",
      status: "suspended",
    });
  });

  it("changes nothing on an answer that does not say whether to serve the account", () => {
    const unclear: Array<[string, RepoStatusAnswer]> = [
      // Sync conditions at a host, not a verdict on the account.
      ["desynchronized", ok(ALICE, false, "desynchronized")],
      ["throttled", ok(ALICE, false, "throttled")],
      ["a status this code does not know", ok(ALICE, false, "quarantined")],
      ["inactive with no status", ok(ALICE, false)],
      ["no active field", { httpStatus: 200, body: { did: ALICE } }],
      ["active is not a boolean", { httpStatus: 200, body: { did: ALICE, active: "false" } }],
      ["about another account", ok(BOB, false, "deleted")],
      ["endpoint not implemented", { httpStatus: 404, body: null }],
      ["an unrelated error", xrpcError("InvalidRequest")],
      ["auth required", xrpcError("AuthRequired", 401)],
      ["a redirect", { httpStatus: 302, body: null }],
      ["a body that is not an object", { httpStatus: 200, body: "deleted" }],
    ];
    for (const [name, answer] of unclear) {
      expect(standingFromRepoStatus(ALICE, answer).kind, name).toBe("unclear");
    }
  });
});

describe("repoStatusFetcher", () => {
  function fetchReturning(res: Response | (() => Response)) {
    const calls: Array<{ url: string; init: RequestInit | undefined }> = [];
    const impl = (async (input: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(input), init });
      return typeof res === "function" ? res() : res;
    }) as typeof fetch;
    return { impl, calls };
  }

  it("asks the account's PDS for getRepoStatus and never follows a redirect", async () => {
    const { impl, calls } = fetchReturning(Response.json({ did: ALICE, active: true }));
    const answer = await repoStatusFetcher(impl)(PDS, ALICE);

    expect(answer).toEqual({ httpStatus: 200, body: { did: ALICE, active: true } });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      `${PDS}/xrpc/com.atproto.sync.getRepoStatus?did=${encodeURIComponent(ALICE)}`,
    );
    expect(calls[0]?.init?.redirect).toBe("manual");
  });

  it("passes a 400 RepoNotFound through as an answer", async () => {
    const { impl } = fetchReturning(
      Response.json({ error: "RepoNotFound", message: "Could not find repo" }, { status: 400 }),
    );
    const answer = await repoStatusFetcher(impl)(PDS, ALICE);
    expect(standingFromRepoStatus(ALICE, answer)).toEqual({ kind: "deleted" });
  });

  it("throws on 429 and 5xx, which may succeed later", async () => {
    for (const status of [429, 500, 502, 503]) {
      const { impl } = fetchReturning(() => new Response("busy", { status }));
      await expect(repoStatusFetcher(impl)(PDS, ALICE), String(status)).rejects.toThrow(
        `getRepoStatus ${status}`,
      );
    }
  });

  it("does not fetch from a PDS endpoint that is not a public https origin", async () => {
    const { impl, calls } = fetchReturning(Response.json({ did: ALICE, active: false }));
    for (const pds of ["http://pds.example.com", "https://localhost", "https://10.0.0.5"]) {
      const answer = await repoStatusFetcher(impl)(pds, ALICE);
      expect(standingFromRepoStatus(ALICE, answer).kind, pds).toBe("unclear");
    }
    expect(calls).toHaveLength(0);
  });

  it("reads an oversized or non-JSON answer as no answer", async () => {
    const huge = fetchReturning(new Response("x".repeat(200_000)));
    expect(standingFromRepoStatus(ALICE, await repoStatusFetcher(huge.impl)(PDS, ALICE)).kind).toBe(
      "unclear",
    );
    const html = fetchReturning(new Response("<html>not found</html>", { status: 404 }));
    expect(await repoStatusFetcher(html.impl)(PDS, ALICE)).toEqual({ httpStatus: 404, body: null });
  });
});

describe("fetchAccountStanding", () => {
  it("asks the PDS the DID document names", async () => {
    const seen: string[] = [];
    const deps: AccountStatusDeps = {
      resolvePds: async (did) => `https://pds-of-${did.slice(-3)}.example.com`,
      fetchRepoStatus: async (pds, did) => {
        seen.push(pds);
        return ok(did, false, "takendown");
      },
    };
    expect(await fetchAccountStanding(deps, ALICE)).toEqual({
      kind: "inactive",
      status: "takendown",
    });
    expect(seen).toEqual(["https://pds-of-000.example.com"]);
  });

  it("lets a failed DID resolution through as a transient failure", async () => {
    const deps: AccountStatusDeps = {
      resolvePds: async () => {
        throw new Error("plc.directory timed out");
      },
      fetchRepoStatus: async () => ok(ALICE, true),
    };
    await expect(fetchAccountStanding(deps, ALICE)).rejects.toThrow("plc.directory timed out");
  });
});

// ------------------------------------------------------------- follower ----

describe("AccountFollower", () => {
  it("stops serving a deleted account's rows at once, and removes them, and nobody else's, after the grace period", async () => {
    const store = newStore();
    const aliceRows = [put(store, ALICE, PROFILE, "self"), put(store, ALICE, RECEIPT, "r1")];
    const bobProfile = put(store, BOB, PROFILE, "self");
    // In Bob's repo, naming Alice: still exists at Bob's PDS.
    const bobReceipt = put(store, BOB, RECEIPT, "r9", { requester: ALICE });
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const clock = testClock();
    const { follower: f, lines } = follower(store, pds.deps, { now: clock.now });

    f.hint(ALICE);
    await f.idle();

    // Not served from the first answer on. Nothing deleted on that answer.
    for (const uri of aliceRows) expect(store.get(uri), uri).toBeNull();
    expect(setAsideCount(store, ALICE)).toBe(2);
    expect(store.inactiveStatus(ALICE)).toBe("deleted");
    expect(f.getStats()).toMatchObject({
      hints: 1,
      setAside: 1,
      purged: 0,
      inactiveAccounts: 1,
      deletedAccounts: 1,
    });
    expect(lines.join("\n")).toContain(
      `${ALICE} is deleted at its PDS; 2 rows set aside until it has stayed deleted for 7 days`,
    );

    // A day short of the grace period the PDS says so again: still kept.
    clock.advance(GRACE - DAY);
    f.recheckInactive();
    await f.idle();
    expect(setAsideCount(store, ALICE)).toBe(2);
    expect(f.getStats().purged).toBe(0);

    clock.advance(DAY);
    f.recheckInactive();
    await f.idle();

    expect(store.tracksRepo(ALICE)).toBe(false);
    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(store.get(bobProfile)).not.toBeNull();
    expect(store.get(bobReceipt)).not.toBeNull();
    expect(store.pendingAccountChecks()).toEqual([]);
    expect(f.getStats()).toMatchObject({
      purged: 1,
      pending: 0,
      inactiveAccounts: 0,
      deletedAccounts: 0,
    });
    expect(lines.join("\n")).toContain(
      `${ALICE} has been deleted at its PDS for 7 days; 2 rows removed from the index`,
    );
    store.db.close();
  });

  it("does the same when the PDS answers with a `deleted` status body", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const clock = testClock();
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "deleted") });
    const { follower: f } = follower(store, pds.deps, { now: clock.now });

    f.hint(ALICE);
    await f.idle();
    expect(store.get(uri)).toBeNull();
    expect(store.inactiveStatus(ALICE)).toBe("deleted");

    clock.advance(GRACE);
    f.hint(ALICE);
    await f.idle();
    expect(store.tracksRepo(ALICE)).toBe(false);
    store.db.close();
  });

  it("one wrong `RepoNotFound` costs nothing once the PDS answers properly again, however late", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1", { n: 1 });
    const before = store.get(uri);
    // A PDS restored from a backup taken before the account existed.
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const clock = testClock();
    const { follower: f } = follower(store, pds.deps, { now: clock.now });
    f.hint(ALICE);
    await f.idle();
    expect(store.get(uri)).toBeNull();

    // Its operator fixes it three weeks later, long past the grace period.
    // Nothing asked in between, so nothing was removed.
    clock.advance(3 * GRACE);
    pds.answers.set(ALICE, ok(ALICE, true));
    f.recheckInactive();
    await f.idle();

    expect(store.get(uri)).toEqual(before);
    expect(store.inactiveStatus(ALICE)).toBeNull();
    expect(f.getStats()).toMatchObject({ purged: 0, restored: 1 });
    store.db.close();
  });

  it("any other answer in between starts the grace period again", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const clock = testClock();
    const { follower: f } = follower(store, pds.deps, { now: clock.now });
    const look = async (answer: RepoStatusAnswer) => {
      pds.answers.set(ALICE, answer);
      f.recheckInactive();
      await f.idle();
    };
    f.hint(ALICE);
    await f.idle();

    clock.advance(GRACE - DAY);
    await look(ok(ALICE, false, "deactivated"));
    expect(store.inactiveStatus(ALICE)).toBe("deactivated");

    // Deleted again two days later. Eight days after the first answer, but
    // the account has only now started being deleted.
    clock.advance(2 * DAY);
    await look(xrpcError("RepoNotFound"));
    expect(setAsideCount(store, ALICE)).toBe(1);

    clock.advance(GRACE - 1);
    await look(xrpcError("RepoNotFound"));
    expect(setAsideCount(store, ALICE)).toBe(1);

    clock.advance(1);
    await look(xrpcError("RepoNotFound"));
    expect(store.tracksRepo(ALICE)).toBe(false);
    expect(f.getStats().purged).toBe(1);
    store.db.close();
  });

  it("an answer the PDS gives no status in does not count against the account or for it", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const clock = testClock();
    const { follower: f } = follower(store, pds.deps, { now: clock.now });
    f.hint(ALICE);
    await f.idle();

    clock.advance(GRACE);
    pds.answers.set(ALICE, xrpcError("InternalServerError", 400));
    f.recheckInactive();
    await f.idle();
    // Past the grace period, but this answer did not say "deleted".
    expect(setAsideCount(store, ALICE)).toBe(1);
    expect(store.inactiveStatus(ALICE)).toBe("deleted");
    store.db.close();
  });

  it("with a grace period of 0 the second look removes the rows, and the first still does not", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const { follower: f, lines } = follower(store, pds.deps, { deleteGraceMs: 0 });

    f.hint(ALICE);
    await f.idle();
    expect(setAsideCount(store, ALICE)).toBe(1);
    expect(lines.join("\n")).toContain("until a second look agrees");

    f.hint(ALICE);
    await f.idle();
    expect(store.tracksRepo(ALICE)).toBe(false);
    store.db.close();
  });

  it("changes nothing when the PDS says the account is active, whatever the event said", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds();
    const { follower: f, lines } = follower(store, pds.deps);

    f.hint(ALICE);
    await f.idle();

    expect(pds.asked).toEqual([ALICE]);
    expect(store.get(uri)).not.toBeNull();
    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(f.getStats()).toMatchObject({ hints: 1, active: 1, purged: 0, setAside: 0 });
    expect(lines).toEqual([]);
    store.db.close();
  });

  it("does not ask any PDS about an account the index holds nothing for", async () => {
    const store = newStore();
    // Bob appears only inside Alice's record.
    put(store, ALICE, RECEIPT, "r1", { requester: BOB });
    const pds = fakePds({ [BOB]: xrpcError("RepoNotFound") });
    const { follower: f } = follower(store, pds.deps);

    f.hint(BOB);
    f.hint("did:plc:stranger0000000000000000");
    await f.idle();

    expect(pds.asked).toEqual([]);
    expect(store.pendingAccountChecks()).toEqual([]);
    expect(f.getStats().hints).toBe(0);
    store.db.close();
  });

  it("sets an inactive account's rows aside and restores them when it is active again", async () => {
    for (const status of ["deactivated", "suspended", "takendown"]) {
      const store = newStore();
      const profile = put(store, ALICE, PROFILE, "self", { handle: "alice.test" });
      const receipt = put(store, ALICE, RECEIPT, "r1");
      const bob = put(store, BOB, RECEIPT, "r1");
      const pds = fakePds({ [ALICE]: ok(ALICE, false, status) });
      const { follower: f, lines } = follower(store, pds.deps);

      f.hint(ALICE);
      await f.idle();

      expect(store.get(profile), status).toBeNull();
      expect(store.get(receipt), status).toBeNull();
      expect(store.getProfile(ALICE), status).toBeNull();
      expect(store.listByCollection(RECEIPT).map((r) => r.uri)).toEqual([bob]);
      expect(setAsideCount(store, ALICE)).toBe(2);
      expect(store.inactiveStatus(ALICE)).toBe(status);
      expect(f.getStats()).toMatchObject({ setAside: 1, inactiveAccounts: 1 });
      expect(lines.join("\n")).toContain(`${ALICE} is ${status} at its PDS; 2 rows set aside`);

      pds.answers.set(ALICE, ok(ALICE, true));
      f.hint(ALICE);
      await f.idle();

      expect(store.get(profile), status).not.toBeNull();
      expect(store.get(receipt), status).not.toBeNull();
      expect(store.inactiveStatus(ALICE)).toBeNull();
      expect(setAsideCount(store, ALICE)).toBe(0);
      expect(f.getStats()).toMatchObject({ restored: 1, inactiveAccounts: 0 });

      // Its new records are indexed like anyone's again.
      const next = put(store, ALICE, RECEIPT, "r2");
      expect(store.get(next), status).not.toBeNull();
      store.db.close();
    }
  });

  it("an account that was set aside and is later deleted is removed after the grace period, counted from the deleted answer", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "deactivated") });
    const clock = testClock();
    const { follower: f } = follower(store, pds.deps, { now: clock.now });
    f.hint(ALICE);
    await f.idle();
    expect(setAsideCount(store, ALICE)).toBe(1);

    // Deactivated for a month, then deleted: the month does not count.
    clock.advance(30 * DAY);
    pds.answers.set(ALICE, xrpcError("RepoNotFound"));
    f.hint(ALICE);
    await f.idle();
    expect(store.inactiveStatus(ALICE)).toBe("deleted");
    expect(setAsideCount(store, ALICE)).toBe(1);

    clock.advance(GRACE);
    f.hint(ALICE);
    await f.idle();

    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(store.inactiveStatus(ALICE)).toBeNull();
    expect(store.tracksRepo(ALICE)).toBe(false);
    store.db.close();
  });

  it("lists an account whose rows came back for the settlement pipeline, and no other", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    put(store, BOB, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "deactivated") });
    const { follower: f } = follower(store, pds.deps);
    f.hint(ALICE);
    // Bob is active and was never set aside.
    f.hint(BOB);
    await f.idle();
    expect(store.restoredRepos()).toEqual([]);

    pds.answers.set(ALICE, ok(ALICE, true));
    f.hint(ALICE);
    await f.idle();
    expect(store.restoredRepos()).toEqual([ALICE]);
    store.db.close();
  });

  it("does not remove anything when the time the account was first seen deleted cannot be read", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const clock = testClock();
    const { follower: f } = follower(store, pds.deps, { now: clock.now });
    f.hint(ALICE);
    await f.idle();
    store.db.prepare(`UPDATE inactive_repos SET since = 'garbled' WHERE did = ?`).run(ALICE);

    clock.advance(10 * GRACE);
    f.hint(ALICE);
    await f.idle();
    expect(setAsideCount(store, ALICE)).toBe(1);
    store.db.close();
  });

  it("leaves the index alone on an answer that gives no usable status", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "desynchronized") });
    const { follower: f, lines } = follower(store, pds.deps);

    f.hint(ALICE);
    await f.idle();

    expect(store.get(uri)).not.toBeNull();
    expect(store.inactiveStatus(ALICE)).toBeNull();
    expect(f.getStats().unclear).toBe(1);
    expect(store.pendingAccountChecks()).toEqual([]);
    expect(lines.join("\n")).toContain("no usable status");
    store.db.close();
  });

  it("works through a large account in batches", async () => {
    const store = newStore();
    for (let i = 0; i < 25; i++) put(store, ALICE, RECEIPT, `r${i}`);
    put(store, BOB, RECEIPT, "r0");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "takendown") });
    const f = new AccountFollower({
      store,
      deps: pds.deps,
      batchRows: 4,
      recheckMs: 0,
      log: () => {},
    });

    f.hint(ALICE);
    await f.idle();
    expect(setAsideCount(store, ALICE)).toBe(25);

    pds.answers.set(ALICE, ok(ALICE, true));
    f.hint(ALICE);
    await f.idle();
    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(store.listByCollection(RECEIPT, 100)).toHaveLength(26);

    pds.answers.set(ALICE, xrpcError("RepoNotFound"));
    f.hint(ALICE);
    await f.idle();
    expect(store.listByCollection(RECEIPT, 100).map((r) => r.repo)).toEqual([BOB]);
    store.db.close();
  });

  it("retries an unreachable PDS and acts once it answers", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    let failures = 2;
    const pds = fakePds({
      [ALICE]: () => {
        if (failures-- > 0) throw new Error("getRepoStatus 503 from pds.example.com");
        return xrpcError("RepoNotFound");
      },
    });
    const { follower: f } = follower(store, pds.deps, { retryDelaysMs: [1, 1, 1] });

    f.hint(ALICE);
    await f.idle();
    // Still owed while it waits on the retry.
    expect(store.pendingAccountChecks()).toEqual([ALICE]);
    expect(store.inactiveStatus(ALICE)).toBeNull();

    await vi.waitFor(() => expect(store.inactiveStatus(ALICE)).toBe("deleted"));
    expect(pds.asked).toHaveLength(3);
    expect(f.getStats()).toMatchObject({ retried: 2, setAside: 1, dropped: 0 });
    await vi.waitFor(() => expect(store.pendingAccountChecks()).toEqual([]));
    store.db.close();
  });

  it("gives up after the retry budget and leaves the rows as they are", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({
      [ALICE]: () => {
        throw new Error("connect ECONNREFUSED");
      },
    });
    const { follower: f, lines } = follower(store, pds.deps, { retryDelaysMs: [1, 1] });

    f.hint(ALICE);
    await vi.waitFor(() => expect(f.getStats().dropped).toBe(1));

    expect(pds.asked).toHaveLength(3);
    expect(store.get(uri)).not.toBeNull();
    expect(store.pendingAccountChecks()).toEqual([]);
    expect(lines.join("\n")).toContain(`giving up on the status of ${ALICE} after 3 attempts`);
    store.db.close();
  });

  it("a second event during a check leads to one more look, so the latest answer wins", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    let release: (answer: RepoStatusAnswer) => void = () => {};
    const first = new Promise<RepoStatusAnswer>((resolve) => {
      release = resolve;
    });
    let calls = 0;
    const deps: AccountStatusDeps = {
      resolvePds: async () => PDS,
      fetchRepoStatus: async (_pds, did) => {
        calls += 1;
        // The first answer was already on its way when the account came back.
        return calls === 1 ? first : ok(did, true);
      },
    };
    const { follower: f } = follower(store, deps);

    f.hint(ALICE);
    await vi.waitFor(() => expect(calls).toBe(1));
    f.hint(ALICE);
    release(ok(ALICE, false, "deactivated"));
    await f.idle();

    expect(calls).toBe(2);
    expect(store.get(uri)).not.toBeNull();
    expect(store.inactiveStatus(ALICE)).toBeNull();
    expect(store.pendingAccountChecks()).toEqual([]);
    store.db.close();
  });

  it("picks up a check that a previous run left unfinished", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "cocore-accounts-")), "appview.db");
    const before = new Store(path);
    const uri = put(before, ALICE, RECEIPT, "r1");
    const unreachable = fakePds({
      [ALICE]: () => {
        throw new Error("timeout");
      },
    });
    const first = follower(before, unreachable.deps, { retryDelaysMs: [60_000] }).follower;
    first.hint(ALICE);
    await first.idle();
    // The process stops while the check waits on its retry.
    await first.stop();
    expect(before.pendingAccountChecks()).toEqual([ALICE]);
    before.db.close();

    const after = new Store(path);
    const second = follower(after, fakePds({ [ALICE]: xrpcError("RepoNotFound") }).deps).follower;
    second.start();
    await second.idle();

    expect(after.get(uri)).toBeNull();
    expect(after.inactiveStatus(ALICE)).toBe("deleted");
    expect(after.pendingAccountChecks()).toEqual([]);
    await second.stop();
    after.db.close();
  });

  it("a check still waiting on its PDS at stop changes nothing and stays queued", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    let answer: (a: RepoStatusAnswer) => void = () => {};
    const deps: AccountStatusDeps = {
      resolvePds: async () => PDS,
      fetchRepoStatus: () => new Promise((resolve) => (answer = resolve)),
    };
    const { follower: f } = follower(store, deps);
    f.hint(ALICE);
    await new Promise((resolve) => setImmediate(resolve));

    const stopped = f.stop();
    answer(xrpcError("RepoNotFound"));
    await stopped;

    expect(store.get(uri)).not.toBeNull();
    expect(store.pendingAccountChecks()).toEqual([ALICE]);
    store.db.close();
  });

  it("a failure while finishing one check does not stop the checks after it", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const bob = put(store, BOB, RECEIPT, "r1");
    const pds = fakePds({ [BOB]: xrpcError("RepoNotFound") });
    const { follower: f, lines } = follower(store, pds.deps);
    const clear = store.clearAccountCheck.bind(store);
    let failed = false;
    store.clearAccountCheck = (did) => {
      if (!failed) {
        failed = true;
        throw new Error("database is locked");
      }
      clear(did);
    };

    f.hint(ALICE);
    f.hint(BOB);
    await f.idle();

    expect(pds.asked).toEqual([ALICE, BOB]);
    expect(store.get(bob)).toBeNull();
    expect(lines.join("\n")).toContain("database is locked");
    // Alice's check was not marked finished, so the next start repeats it.
    expect(store.pendingAccountChecks()).toEqual([ALICE]);
    store.db.close();
  });

  it("ignores hints once stopped", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const { follower: f } = follower(store, pds.deps);
    await f.stop();

    f.hint(ALICE);
    await f.idle();

    expect(pds.asked).toEqual([]);
    expect(store.tracksRepo(ALICE)).toBe(true);
    store.db.close();
  });

  it("a record from a set-aside account prompts a new look, which can bring it back", async () => {
    const store = newStore();
    const firehose = new Firehose();
    new Indexer(store).subscribe(firehose);
    const old = put(store, ALICE, PROFILE, "self", { handle: "alice.test" });
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "deactivated") });
    let clock = 1_000_000;
    const f = new AccountFollower({
      store,
      deps: pds.deps,
      recheckMs: 0,
      log: () => {},
      now: () => clock,
    });
    f.subscribe(firehose);
    f.hint(ALICE);
    await f.idle();
    expect(pds.asked).toHaveLength(1);

    const incoming = (rkey: string) => ({
      uri: `at://${ALICE}/${PROFILE}/${rkey}`,
      cid: `cid-${rkey}`,
      collection: PROFILE as never,
      repo: ALICE,
      rkey,
      body: { handle: "alice.test", displayName: rkey },
    });

    // A burst right after the check (a replay): set aside, no new request.
    await firehose.dispatch(incoming("a"));
    await firehose.dispatch(incoming("b"));
    await f.idle();
    expect(pds.asked).toHaveLength(1);
    expect(store.get(`at://${ALICE}/${PROFILE}/a`)).toBeNull();
    expect(setAsideCount(store, ALICE)).toBe(3);

    // Later, still inactive: one more request, still set aside.
    clock += 61_000;
    await firehose.dispatch(incoming("c"));
    await f.idle();
    expect(pds.asked).toHaveLength(2);
    expect(store.get(`at://${ALICE}/${PROFILE}/c`)).toBeNull();

    // The account came back and the event saying so never arrived. Its next
    // record is what gets it looked at again.
    pds.answers.set(ALICE, ok(ALICE, true));
    clock += 61_000;
    await firehose.dispatch(incoming("d"));
    await f.idle();

    expect(pds.asked).toHaveLength(3);
    expect(store.inactiveStatus(ALICE)).toBeNull();
    for (const uri of [old, ...["a", "b", "c", "d"].map((k) => `at://${ALICE}/${PROFILE}/${k}`)]) {
      expect(store.get(uri), uri).not.toBeNull();
    }
    store.db.close();
  });

  it("a replay for a set-aside account whose PDS is not answering costs one request, not one per record", async () => {
    const store = newStore();
    const firehose = new Firehose();
    new Indexer(store).subscribe(firehose);
    put(store, ALICE, PROFILE, "self");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "deactivated") });
    let clock = 1_000_000;
    const f = new AccountFollower({
      store,
      deps: pds.deps,
      retryDelaysMs: [60_000],
      recheckMs: 0,
      log: () => {},
      now: () => clock,
    });
    f.subscribe(firehose);
    f.hint(ALICE);
    await f.idle();

    pds.answers.set(ALICE, () => {
      throw new Error("connect ECONNREFUSED");
    });
    clock += 61_000;
    for (const rkey of ["a", "b", "c", "d"]) {
      await firehose.dispatch({
        uri: `at://${ALICE}/${PROFILE}/${rkey}`,
        cid: `cid-${rkey}`,
        collection: PROFILE as never,
        repo: ALICE,
        rkey,
        body: {},
      });
      await f.idle();
    }

    expect(pds.asked).toHaveLength(2);
    expect(setAsideCount(store, ALICE)).toBe(5);
    await f.stop();
    store.db.close();
  });

  it.each([
    ["comes back", "restoreRows", ok(ALICE, false, "deactivated"), ok(ALICE, true)],
    ["is removed", "purgeRepoRows", xrpcError("RepoNotFound"), xrpcError("RepoNotFound")],
  ] as const)(
    "a record that lands just as a set-aside account %s is served, not stranded",
    async (_what, lastStep, first, answer) => {
      const store = newStore();
      put(store, ALICE, RECEIPT, "r1");
      const pds = fakePds({ [ALICE]: first });
      const clock = testClock();
      const { follower: f } = follower(store, pds.deps, { now: clock.now });
      f.hint(ALICE);
      await f.idle();
      clock.advance(GRACE);

      // A record indexed in the first microtask after the batch that found
      // nothing left: the earliest another writer can run.
      const step = store[lastStep].bind(store);
      let late = "";
      store[lastStep] = (did, limit) => {
        const n = step(did, limit);
        if (n === 0) queueMicrotask(() => (late = put(store, ALICE, RECEIPT, "late")));
        return n;
      };
      pds.answers.set(ALICE, answer);
      f.hint(ALICE);
      await f.idle();

      expect(store.inactiveStatus(ALICE)).toBeNull();
      expect(store.get(late)).not.toBeNull();
      expect(setAsideCount(store, ALICE)).toBe(0);
      store.db.close();
    },
  );

  it("the periodic re-check restores an account whose return was never announced", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    put(store, BOB, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "suspended") });
    const { follower: f } = follower(store, pds.deps);
    f.hint(ALICE);
    await f.idle();

    pds.answers.set(ALICE, ok(ALICE, true));
    f.recheckInactive();
    await f.idle();

    // Only the set-aside account was asked about again.
    expect(pds.asked).toEqual([ALICE, ALICE]);
    expect(store.get(uri)).not.toBeNull();
    store.db.close();
  });
});

// ---------------------------------------------------------------- sweep ----

/** A follower for sweep tests: no pause between accounts, no timers. */
function sweeper(
  store: Store,
  deps: AccountStatusDeps,
  opts: FollowerTestOpts & { sweepEveryMs?: number } = {},
) {
  const lines: string[] = [];
  const f = new AccountFollower({
    store,
    deps,
    retryDelaysMs: opts.retryDelaysMs ?? [],
    recheckMs: 0,
    sweepGapMs: 0,
    ...(opts.sweepEveryMs !== undefined ? { sweepEveryMs: opts.sweepEveryMs } : {}),
    ...(opts.now ? { now: opts.now } : {}),
    ...(opts.exempt ? { exempt: opts.exempt } : {}),
    log: (line) => lines.push(line),
  });
  return { follower: f, lines };
}

/** A PDS that holds its answer about one account until `release()`. A
 *  function entry is called each time, so it can throw. */
function gatedPds(
  held: string,
  answers: Record<string, RepoStatusAnswer | (() => RepoStatusAnswer)> = {},
) {
  const asked: string[] = [];
  let release: () => void = () => {};
  const gate = new Promise<void>((resolve) => (release = resolve));
  const deps: AccountStatusDeps = {
    resolvePds: async () => PDS,
    fetchRepoStatus: async (_pds, did) => {
      asked.push(did);
      if (did === held) await gate;
      const answer = answers[did] ?? ok(did, true);
      return typeof answer === "function" ? answer() : answer;
    },
  };
  return { deps, asked, release };
}

const tick = () => new Promise((resolve) => setImmediate(resolve));

describe("AccountFollower sweep", () => {
  it("stops serving an account that was deleted with no event ever sent, and removes it after the grace period", async () => {
    const store = newStore();
    const aliceRows = [put(store, ALICE, PROFILE, "self"), put(store, ALICE, RECEIPT, "r1")];
    const bobRow = put(store, BOB, RECEIPT, "r1", { requester: ALICE });
    const bobBefore = store.get(bobRow);
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const clock = testClock();
    const { follower: f, lines } = sweeper(store, pds.deps, { now: clock.now });

    expect(await f.sweep()).toBe(2);

    // Not served from the first answer on. Not deleted on that answer alone.
    for (const uri of aliceRows) expect(store.get(uri), uri).toBeNull();
    expect(store.inactiveStatus(ALICE)).toBe("deleted");
    expect(setAsideCount(store, ALICE)).toBe(2);
    expect(lines.join("\n")).toContain("until it has stayed deleted for 7 days");
    expect(store.get(bobRow)).toEqual(bobBefore);

    // The re-check of set-aside accounts keeps asking. A second answer that
    // agrees is not enough before the grace period is over.
    f.recheckInactive();
    await f.idle();
    expect(setAsideCount(store, ALICE)).toBe(2);

    clock.advance(GRACE);
    f.recheckInactive();
    await f.idle();

    expect(store.tracksRepo(ALICE)).toBe(false);
    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(store.get(bobRow)).toEqual(bobBefore);
    expect(pds.asked).toEqual([ALICE, BOB, ALICE, ALICE]);
    store.db.close();
  });

  it("a wrong `RepoNotFound` on a sweep costs nothing once the PDS answers properly again", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const { follower: f } = sweeper(store, pds.deps);
    await f.sweep();
    expect(store.get(uri)).toBeNull();

    pds.answers.set(ALICE, ok(ALICE, true));
    f.recheckInactive();
    await f.idle();

    expect(store.get(uri)).not.toBeNull();
    expect(store.inactiveStatus(ALICE)).toBeNull();
    store.db.close();
  });

  it("sets aside an account it finds deactivated, suspended or taken down", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const bob = put(store, BOB, RECEIPT, "r1");
    const { follower: f } = sweeper(
      store,
      fakePds({ [ALICE]: ok(ALICE, false, "takendown") }).deps,
    );

    await f.sweep();

    expect(store.get(uri)).toBeNull();
    expect(store.inactiveStatus(ALICE)).toBe("takendown");
    expect(store.get(bob)).not.toBeNull();
    store.db.close();
  });

  it("asks about every served account once, however many rows each has", async () => {
    const store = newStore();
    const dids = Array.from({ length: 450 }, (_, i) => `did:plc:acct${String(i).padStart(4, "0")}`);
    for (const did of dids) put(store, did, PROFILE, "self");
    for (let i = 0; i < 30; i++) put(store, dids[7] as string, RECEIPT, `r${i}`);
    // An account whose rows are already set aside is not part of a sweep.
    store.markRepoInactive(dids[3] as string, "deactivated");
    store.setAsideRows(dids[3] as string, 10);
    const pds = fakePds();
    const { follower: f, lines } = sweeper(store, pds.deps);

    expect(await f.sweep()).toBe(449);

    expect(pds.asked).toEqual(dids.filter((_, i) => i !== 3));
    expect(f.getStats().sweep).toMatchObject({ running: false, completed: 1, asked: 449 });
    expect(f.getStats().sweep.lastFinishedAt).not.toBeNull();
    expect(lines.at(-1)).toContain("sweep asked about 449 accounts");
    store.db.close();
  });

  it("tries an unreachable PDS once, leaves that account's rows, and goes on to the others", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    put(store, BOB, RECEIPT, "r1");
    const pds = fakePds({
      [ALICE]: () => {
        throw new Error("connect ETIMEDOUT");
      },
      [BOB]: ok(BOB, false, "deactivated"),
    });
    // A retry budget is configured, and a sweep does not use it.
    const { follower: f, lines } = sweeper(store, pds.deps, { retryDelaysMs: [1, 1, 1] });

    expect(await f.sweep()).toBe(2);
    await new Promise((resolve) => setTimeout(resolve, 20));
    await f.idle();

    expect(pds.asked).toEqual([ALICE, BOB]);
    expect(store.get(uri)).not.toBeNull();
    expect(store.inactiveStatus(ALICE)).toBeNull();
    expect(store.inactiveStatus(BOB)).toBe("deactivated");
    expect(f.getStats()).toMatchObject({ dropped: 1, retried: 0, pending: 0 });
    expect(lines.join("\n")).toContain(`sweep could not ask about ${ALICE}`);
    expect(store.pendingAccountChecks()).toEqual([]);
    store.db.close();
  });

  it("an account event that arrives during a sweep waits behind one request", async () => {
    const store = newStore();
    const [a, b, c] = ["did:plc:aaa", "did:plc:bbb", "did:plc:ccc"];
    for (const did of [a, b, c]) put(store, did, RECEIPT, "r1");
    const pds = gatedPds(a, { [c]: xrpcError("RepoNotFound") });
    const { follower: f } = sweeper(store, pds.deps);

    const sweeping = f.sweep();
    await tick();
    expect(pds.asked).toEqual([a]);
    f.hint(c);
    pds.release();

    // The sweep asked about two accounts. The third was no longer served by
    // its turn: the event's check had set its rows aside.
    expect(await sweeping).toBe(2);
    expect(pds.asked).toEqual([a, c, b]);
    expect(store.inactiveStatus(c)).toBe("deleted");
    store.db.close();
  });

  it("an event about the account a sweep is asking about makes that check an announced one, with an event's retries", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    let failures = 1;
    const pds = gatedPds(ALICE, {
      [ALICE]: () => {
        if (failures-- > 0) throw new Error("getRepoStatus 503 from pds.example.com");
        return ok(ALICE, false, "deactivated");
      },
    });
    const { follower: f } = sweeper(store, pds.deps, { retryDelaysMs: [1] });

    const sweeping = f.sweep();
    await tick();
    f.hint(ALICE);
    // Owed in the store from the event on, which a sweep's own check is not.
    expect(store.pendingAccountChecks()).toEqual([ALICE]);
    pds.release();
    await sweeping;

    // A sweep's check would have been left for the next sweep at the 503.
    await vi.waitFor(() => expect(store.inactiveStatus(ALICE)).toBe("deactivated"));
    expect(f.getStats()).toMatchObject({ retried: 1, dropped: 0, setAside: 1 });
    await vi.waitFor(() => expect(store.pendingAccountChecks()).toEqual([]));
    store.db.close();
  });

  it("stop ends a sweep before its next account and leaves it to be run again", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const bob = put(store, BOB, RECEIPT, "r1");
    const pds = gatedPds(ALICE, {
      [ALICE]: xrpcError("RepoNotFound"),
      [BOB]: xrpcError("RepoNotFound"),
    });
    const { follower: f } = sweeper(store, pds.deps);

    const sweeping = f.sweep();
    await tick();
    const stopping = f.stop();
    pds.release();
    await stopping;

    expect(await sweeping).toBe(1);
    expect(pds.asked).toEqual([ALICE]);
    expect(store.tracksRepo(ALICE)).toBe(true);
    expect(store.get(bob)).not.toBeNull();
    expect(f.getStats().sweep).toMatchObject({ completed: 0, lastFinishedAt: null });
    store.db.close();
  });

  it("is due once per interval, and a restart does not start another", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "cocore-accounts-")), "appview.db");
    let clock = 1_800_000_000_000;
    const now = () => clock;
    const pds = fakePds();
    const before = new Store(path);
    put(before, ALICE, RECEIPT, "r1");
    const first = sweeper(before, pds.deps, { sweepEveryMs: 24 * HOUR, now }).follower;

    // Never swept: due.
    first.sweepIfDue();
    expect(first.getStats().sweep.running).toBe(true);
    await first.sweep();
    expect(pds.asked).toEqual([ALICE]);

    // Swept an hour ago: not due.
    clock += HOUR;
    first.sweepIfDue();
    expect(first.getStats().sweep.running).toBe(false);
    await first.stop();
    before.db.close();

    // A new process, 23 hours after the sweep: still not due.
    clock += 22 * HOUR;
    const after = new Store(path);
    const second = sweeper(after, pds.deps, { sweepEveryMs: 24 * HOUR, now }).follower;
    second.sweepIfDue();
    expect(second.getStats().sweep.running).toBe(false);
    expect(second.getStats().sweep.lastFinishedAt).toBe(new Date(1_800_000_000_000).toISOString());

    // A day after: due again.
    clock += HOUR;
    second.sweepIfDue();
    expect(second.getStats().sweep.running).toBe(true);
    await second.sweep();
    expect(pds.asked).toEqual([ALICE, ALICE]);
    after.db.close();
  });

  it("never sweeps on a schedule unless an interval is set", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds();
    const { follower: f } = sweeper(store, pds.deps);

    f.start();
    f.sweepIfDue();
    await tick();

    expect(f.getStats().sweep.running).toBe(false);
    expect(pds.asked).toEqual([]);
    await f.stop();
    store.db.close();
  });

  it("start() runs a due sweep after the delay", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds();
    const f = new AccountFollower({
      store,
      deps: pds.deps,
      recheckMs: 0,
      sweepEveryMs: 60 * 60 * 1000,
      sweepDelayMs: 5,
      sweepGapMs: 0,
      log: () => {},
    });

    f.start();
    expect(pds.asked).toEqual([]);
    await new Promise((resolve) => setTimeout(resolve, 60));

    expect(pds.asked).toEqual([ALICE]);
    expect(f.getStats().sweep.completed).toBe(1);
    await f.stop();
    store.db.close();
  });
});

// ------------------------------------------------- re-check schedule -------

describe("AccountFollower re-check of set-aside accounts", () => {
  const SIX_HOURS = 6 * HOUR;

  it("is due once per interval whichever process is running, so restarts neither skip it nor repeat it", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "cocore-accounts-")), "appview.db");
    const clock = testClock();
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "deactivated") });
    const open = (store: Store) =>
      new AccountFollower({
        store,
        deps: pds.deps,
        retryDelaysMs: [],
        recheckMs: SIX_HOURS,
        now: clock.now,
        log: () => {},
      });
    let store = new Store(path);
    put(store, ALICE, RECEIPT, "r1");
    put(store, BOB, RECEIPT, "r1");
    let f = open(store);
    f.hint(ALICE);
    await f.idle();
    expect(pds.asked).toEqual([ALICE]);
    expect(f.getStats().lastRecheckAt).toBeNull();

    // Never re-checked: due. Asked again right away: not due.
    f.recheckIfDue();
    f.recheckIfDue();
    await f.idle();
    expect(pds.asked).toEqual([ALICE, ALICE]);
    expect(f.getStats().lastRecheckAt).toBe(new Date(clock.now()).toISOString());

    // Sixty hours of deploys five hours apart: no process ever lives for
    // the whole interval. Due at every second start.
    for (let i = 0; i < 12; i++) {
      await f.stop();
      store.db.close();
      clock.advance(5 * HOUR);
      store = new Store(path);
      f = open(store);
      f.recheckIfDue();
      await f.idle();
    }
    // Only the set-aside account, six more times.
    expect(pds.asked).toEqual(Array.from({ length: 8 }, () => ALICE));
    await f.stop();
    store.db.close();
  });

  it("start() looks soon after starting, without waiting out the interval", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "deactivated") });
    const setUp = follower(store, pds.deps).follower;
    setUp.hint(ALICE);
    await setUp.idle();
    await setUp.stop();

    // The account came back and nothing announced it.
    pds.answers.set(ALICE, ok(ALICE, true));
    const f = new AccountFollower({
      store,
      deps: pds.deps,
      recheckMs: SIX_HOURS,
      recheckDelayMs: 5,
      log: () => {},
    });
    f.start();
    expect(store.get(uri)).toBeNull();
    await vi.waitFor(() => expect(store.get(uri)).not.toBeNull());
    await f.stop();
    store.db.close();
  });

  it("removes a deleted account's rows after the grace period with no event and no sweep", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "cocore-accounts-")), "appview.db");
    const clock = testClock();
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const open = (store: Store) =>
      new AccountFollower({
        store,
        deps: pds.deps,
        retryDelaysMs: [],
        recheckMs: SIX_HOURS,
        now: clock.now,
        log: () => {},
      });
    let store = new Store(path);
    put(store, ALICE, RECEIPT, "r1");
    let f = open(store);
    f.hint(ALICE);
    await f.idle();

    // A deploy every five hours for eight days. A re-check is due at every
    // second start: at 5 hours, 15, 25, and so on.
    for (let hours = 5; hours <= 8 * 24; hours += 5) {
      await f.stop();
      store.db.close();
      clock.advance(5 * HOUR);
      store = new Store(path);
      f = open(store);
      f.recheckIfDue();
      await f.idle();
      // Kept for the whole grace period (168 hours), and removed at the
      // first re-check after it, which is the one at 175.
      expect(!store.tracksRepo(ALICE), `after ${hours} hours`).toBe(hours >= 175);
    }
    await f.stop();
    store.db.close();
  });

  it("does nothing when the interval is 0", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "deactivated") });
    const { follower: f } = follower(store, pds.deps);
    f.hint(ALICE);
    await f.idle();

    f.start();
    f.recheckIfDue();
    await f.idle();
    expect(pds.asked).toEqual([ALICE]);
    await f.stop();
    store.db.close();
  });
});

// ------------------------------------------- the service's own accounts ----

describe("the service's own accounts", () => {
  const EXCHANGE = "did:plc:exchange00000000000000";
  const SETTLEMENT = "dev.cocore.compute.settlement";

  it.each([
    ["has no such repo", xrpcError("RepoNotFound"), "deleted"],
    ["is deleted", ok(EXCHANGE, false, "deleted"), "deleted"],
    ["is taken down", ok(EXCHANGE, false, "takendown"), "takendown"],
    ["is deactivated", ok(EXCHANGE, false, "deactivated"), "deactivated"],
  ] as const)(
    "stay served when their PDS says the account %s, and the answer is logged as an alarm",
    async (_what, answer, says) => {
      const store = newStore();
      const rows = [put(store, EXCHANGE, SETTLEMENT, "s1"), put(store, EXCHANGE, SETTLEMENT, "s2")];
      const pds = fakePds({ [EXCHANGE]: answer });
      const clock = testClock();
      const { follower: f, lines } = follower(store, pds.deps, {
        now: clock.now,
        exempt: [EXCHANGE],
      });

      f.hint(EXCHANGE);
      await f.idle();
      // And however long the PDS keeps saying so.
      clock.advance(2 * GRACE);
      f.hint(EXCHANGE);
      await f.idle();

      for (const uri of rows) expect(store.get(uri), uri).not.toBeNull();
      expect(store.inactiveStatus(EXCHANGE)).toBeNull();
      expect(setAsideCount(store, EXCHANGE)).toBe(0);
      expect(f.getStats()).toMatchObject({ ownAccountAlarms: 2, setAside: 0, purged: 0 });
      expect(lines.join("\n")).toContain(
        `ALARM: ${EXCHANGE}, one of this service's own accounts, is ${says} at its PDS`,
      );
      expect(store.pendingAccountChecks()).toEqual([]);
      store.db.close();
    },
  );

  it("are left alone by a sweep too, which still acts on everyone else", async () => {
    const store = newStore();
    const settlement = put(store, EXCHANGE, SETTLEMENT, "s1");
    const alice = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({
      [EXCHANGE]: xrpcError("RepoNotFound"),
      [ALICE]: xrpcError("RepoNotFound"),
    });
    const { follower: f } = sweeper(store, pds.deps, { exempt: [EXCHANGE] });

    await f.sweep();

    expect(store.get(settlement)).not.toBeNull();
    expect(store.get(alice)).toBeNull();
    expect(f.getStats()).toMatchObject({ ownAccountAlarms: 1, setAside: 1 });
    store.db.close();
  });

  it("an own account whose PDS answers normally is just an active account", async () => {
    const store = newStore();
    put(store, EXCHANGE, SETTLEMENT, "s1");
    const { follower: f, lines } = follower(store, fakePds().deps, { exempt: [EXCHANGE] });
    f.hint(EXCHANGE);
    await f.idle();
    expect(f.getStats()).toMatchObject({ active: 1, ownAccountAlarms: 0 });
    expect(lines).toEqual([]);
    store.db.close();
  });

  it("rows set aside before the account was named as the service's own are served again at start", async () => {
    const store = newStore();
    const uri = put(store, EXCHANGE, SETTLEMENT, "s1");
    const pds = fakePds({ [EXCHANGE]: ok(EXCHANGE, false, "suspended") });
    const earlier = follower(store, pds.deps).follower;
    earlier.hint(EXCHANGE);
    await earlier.idle();
    await earlier.stop();
    expect(store.get(uri)).toBeNull();

    // The same answer from the PDS, and now the account is exempt.
    const { follower: f, lines } = follower(store, pds.deps, { exempt: [EXCHANGE] });
    f.start();
    await f.idle();

    expect(store.get(uri)).not.toBeNull();
    expect(store.inactiveStatus(EXCHANGE)).toBeNull();
    expect(lines.join("\n")).toContain(
      "1 rows that were set aside (as suspended) are served again",
    );
    expect(lines.join("\n")).toContain("ALARM");
    await f.stop();
    store.db.close();
  });
});

// ---------------------------------------------- through the relay intake ---

/** A WebSocket server, just enough of one to hand @atproto/sync the frames
 *  of a `subscribeRepos` stream. Each frame is two DAG-CBOR values: a header
 *  and a body. */
async function cbor(value: Record<string, unknown>): Promise<Uint8Array> {
  const blocks = new BlockMap();
  const cid = await blocks.add(value as never);
  const bytes = blocks.get(cid);
  if (!bytes) throw new Error("no bytes");
  return bytes;
}

async function accountFrame(body: {
  seq: number;
  did: string;
  active: boolean;
  status?: string;
}): Promise<Buffer> {
  const header = await cbor({ op: 1, t: "#account" });
  const payload = await cbor({ time: "2026-12-28T22:11:00.173Z", ...body });
  return Buffer.concat([header, payload]);
}

async function fakeRelay() {
  const sockets = new Set<Duplex>();
  const server = createServer();
  server.on("upgrade", (req: IncomingMessage, socket: Duplex) => {
    const accept = createHash("sha1")
      .update(`${req.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    socket.on("error", () => {});
    socket.on("close", () => sockets.delete(socket));
    sockets.add(socket);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `ws://127.0.0.1:${port}`,
    connected: () => sockets.size,
    /** One unmasked binary frame to every client. */
    send: (payload: Buffer) => {
      if (payload.length >= 126) throw new Error("test frame too long");
      const frame = Buffer.concat([Buffer.from([0x82, payload.length]), payload]);
      for (const socket of sockets) socket.write(frame);
    },
    close: async () => {
      for (const socket of sockets) socket.destroy();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

async function relayHarness(store: Store, deps: AccountStatusDeps, opts: FollowerTestOpts = {}) {
  const server = await fakeRelay();
  const { follower: f } = follower(store, deps, opts);
  const seen: string[] = [];
  const relay = new RelayFirehose({
    service: server.url,
    out: new Firehose(),
    unauthenticatedCommits: true,
    onAccount: (did) => {
      seen.push(did);
      f.hint(did);
    },
  });
  relay.start();
  await vi.waitFor(() => expect(server.connected()).toBe(1));
  return {
    server,
    follower: f,
    seen,
    stop: async () => {
      await relay.stop();
      await server.close();
    },
  };
}

describe("an account event from the relay", () => {
  it("stops serving a deleted account's rows, then removes them and nobody else's", async () => {
    const store = newStore();
    const aliceRows = [put(store, ALICE, PROFILE, "self"), put(store, ALICE, RECEIPT, "r1")];
    const bob = put(store, BOB, RECEIPT, "r1", { requester: ALICE });
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const clock = testClock();
    const h = await relayHarness(store, pds.deps, { now: clock.now });
    try {
      h.server.send(await accountFrame({ seq: 1, did: ALICE, active: false, status: "deleted" }));
      await vi.waitFor(() => expect(h.seen).toEqual([ALICE]));
      await h.follower.idle();

      // Gone from every read at once; kept for the grace period.
      for (const uri of aliceRows) expect(store.get(uri), uri).toBeNull();
      expect(setAsideCount(store, ALICE)).toBe(2);
      expect(store.get(bob)).not.toBeNull();
      expect(pds.asked).toEqual([ALICE]);

      clock.advance(GRACE);
      h.follower.recheckInactive();
      await h.follower.idle();

      expect(store.tracksRepo(ALICE)).toBe(false);
      expect(setAsideCount(store, ALICE)).toBe(0);
      expect(store.get(bob)).not.toBeNull();
    } finally {
      await h.stop();
      store.db.close();
    }
  });

  it("removes nothing when the account's own PDS still serves it", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    // The relay says taken down; that is the relay's own copy. The PDS
    // (the default answer here) says active.
    const pds = fakePds();
    const h = await relayHarness(store, pds.deps);
    try {
      h.server.send(await accountFrame({ seq: 1, did: ALICE, active: false, status: "takendown" }));
      h.server.send(await accountFrame({ seq: 2, did: ALICE, active: false, status: "deleted" }));
      await vi.waitFor(() => expect(h.seen).toHaveLength(2));
      await h.follower.idle();

      expect(store.get(uri)).not.toBeNull();
      expect(store.inactiveStatus(ALICE)).toBeNull();
    } finally {
      await h.stop();
      store.db.close();
    }
  });

  it("an account that comes back is served again and its new records are indexed", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "deactivated") });
    const h = await relayHarness(store, pds.deps);
    try {
      h.server.send(
        await accountFrame({ seq: 1, did: ALICE, active: false, status: "deactivated" }),
      );
      await vi.waitFor(() => expect(store.get(uri)).toBeNull());
      await h.follower.idle();

      pds.answers.set(ALICE, ok(ALICE, true));
      h.server.send(await accountFrame({ seq: 2, did: ALICE, active: true }));
      await vi.waitFor(() => expect(store.get(uri)).not.toBeNull());
      await h.follower.idle();

      expect(store.get(put(store, ALICE, RECEIPT, "r2"))).not.toBeNull();
    } finally {
      await h.stop();
      store.db.close();
    }
  });
});

// ------------------------------------------ through the Jetstream intake ---

const T0 = 1_800_000_000_000_000;

/** An account frame with the fields the public instances send (captured
 *  2026-12-28). */
function jetstreamAccountFrame(did: string, active: boolean, status?: string, timeUs = T0): string {
  return JSON.stringify({
    did,
    time_us: timeUs,
    cursor: 30504482754,
    kind: "account",
    account: {
      active,
      did,
      seq: 36951953448,
      ...(status ? { status } : {}),
      time: "2026-12-28T22:11:00.173Z",
    },
  });
}

function fakeSockets() {
  const conns: { url: string; handlers: SocketHandlers }[] = [];
  const connect: SocketFactory = (url, handlers) => {
    conns.push({ url, handlers });
    return { close: () => {} };
  };
  return { conns, connect };
}

const noRecords: IntakeDeps = {
  resolveIdentity: async () => {
    throw new Error("no record hints expected");
  },
  fetchRecordProof: async () => null,
};

async function jetstreamHarness(
  store: Store,
  deps: AccountStatusDeps,
  opts: { shadow?: boolean; intakeDeps?: IntakeDeps; now?: () => number } = {},
) {
  const sockets = fakeSockets();
  const firehose = new Firehose();
  new Indexer(store).subscribe(firehose);
  const { follower: f } = follower(store, deps, opts.now ? { now: opts.now } : {});
  f.subscribe(firehose);
  const intake = new JetstreamIntake({
    services: ["wss://jetstream.test/subscribe"],
    connect: sockets.connect,
    deps: opts.intakeDeps ?? noRecords,
    initialCursor: T0,
    ...(opts.shadow ? {} : { out: firehose, onAccount: (did: string) => f.hint(did) }),
  });
  intake.start();
  await vi.waitFor(() => expect(sockets.conns).toHaveLength(1));
  const send = (frame: string) => sockets.conns[0]?.handlers.onMessage(frame);
  return { intake, follower: f, send };
}

describe("parseJetstreamEvent: account events", () => {
  it("keeps the DID and nothing the event claims about the account", () => {
    expect(parseJetstreamEvent(jetstreamAccountFrame(ALICE, false, "deleted", 77))).toEqual({
      kind: "account",
      timeUs: 77,
      did: ALICE,
    });
    expect(parseJetstreamEvent(jetstreamAccountFrame(ALICE, true, undefined, 78))).toEqual({
      kind: "account",
      timeUs: 78,
      did: ALICE,
    });
  });

  it("treats an account event with no DID as any other event", () => {
    expect(parseJetstreamEvent(JSON.stringify({ kind: "account", time_us: 5 }))).toEqual({
      kind: "other",
      timeUs: 5,
    });
  });
});

describe("an account event from Jetstream", () => {
  it("stops serving a deleted account's rows, then removes them and nobody else's", async () => {
    const store = newStore();
    const aliceRows = [put(store, ALICE, PROFILE, "self"), put(store, ALICE, RECEIPT, "r1")];
    const bob = put(store, BOB, RECEIPT, "r1", { requester: ALICE });
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const clock = testClock();
    const h = await jetstreamHarness(store, pds.deps, { now: clock.now });

    h.send(jetstreamAccountFrame(ALICE, false, "deleted"));
    await h.follower.idle();

    // Gone from every read at once; kept for the grace period.
    for (const uri of aliceRows) expect(store.get(uri), uri).toBeNull();
    expect(setAsideCount(store, ALICE)).toBe(2);
    expect(store.get(bob)).not.toBeNull();
    // The cursor moved past the event: the check is kept in the store.
    expect(h.intake.getStats().cursorUs).toBe(T0);

    clock.advance(GRACE);
    h.follower.recheckInactive();
    await h.follower.idle();

    expect(store.tracksRepo(ALICE)).toBe(false);
    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(store.get(bob)).not.toBeNull();
    await h.intake.stop();
    store.db.close();
  });

  it("a forged account event removes nothing", async () => {
    const store = newStore();
    const profile = put(store, ALICE, PROFILE, "self");
    const receipt = put(store, ALICE, RECEIPT, "r1");
    // The account is alive and well at its PDS (the default answer).
    const pds = fakePds();
    const h = await jetstreamHarness(store, pds.deps);

    h.send(jetstreamAccountFrame(ALICE, false, "deleted", T0 + 1));
    h.send(jetstreamAccountFrame(ALICE, false, "takendown", T0 + 2));
    h.send(jetstreamAccountFrame(ALICE, false, "deactivated", T0 + 3));
    await h.follower.idle();

    expect(store.get(profile)).not.toBeNull();
    expect(store.get(receipt)).not.toBeNull();
    expect(store.inactiveStatus(ALICE)).toBeNull();
    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(pds.asked.length).toBeGreaterThanOrEqual(1);
    expect(h.follower.getStats()).toMatchObject({ purged: 0, setAside: 0 });
    await h.intake.stop();
    store.db.close();
  });

  it("the account events of the rest of the network cost no request", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds();
    const h = await jetstreamHarness(store, pds.deps);

    for (let i = 0; i < 50; i++) {
      h.send(
        jetstreamAccountFrame(
          `did:plc:stranger${String(i).padStart(16, "0")}`,
          false,
          "deleted",
          T0 + i,
        ),
      );
    }
    await h.follower.idle();

    expect(pds.asked).toEqual([]);
    expect(h.follower.getStats().hints).toBe(0);
    await h.intake.stop();
    store.db.close();
  });

  it("does nothing in shadow mode", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const h = await jetstreamHarness(store, pds.deps, { shadow: true });

    h.send(jetstreamAccountFrame(ALICE, false, "deleted"));
    await h.follower.idle();

    expect(pds.asked).toEqual([]);
    expect(store.get(uri)).not.toBeNull();
    await h.intake.stop();
    store.db.close();
  });

  it("a reactivated account's records are indexed again, through a real proof", async () => {
    // A real signed repo, so the record hint after reactivation goes through
    // the same proof check as in production.
    const keypair = await Secp256k1Keypair.create();
    const storage = new MemoryBlockstore();
    const body = (n: number) => ({
      $type: RECEIPT,
      job: { uri: `at://${BOB}/dev.cocore.compute.job/${n}`, cid: "jcid" },
      requester: BOB,
      model: "m",
      inputCommitment: "a".repeat(64),
      outputCommitment: "b".repeat(64),
      tokens: { in: n, out: n },
      startedAt: "2026-05-07T12:00:00Z",
      completedAt: "2026-05-07T12:00:03Z",
      price: { amount: 50, currency: "USD" },
      attestation: { uri: `at://${ALICE}/dev.cocore.compute.attestation/1`, cid: "acid" },
      enclaveSignature: "sig",
    });
    let repo = await Repo.create(storage, ALICE, keypair, [
      { action: WriteOpAction.Create, collection: RECEIPT, rkey: "r1", record: body(1) },
    ]);
    const cidOf = async (rkey: string) => (await repo.data.get(`${RECEIPT}/${rkey}`))?.toString();
    const proofOf = async (rkey: string) => {
      const parts: Uint8Array[] = [];
      for await (const chunk of getRecords(storage, repo.cid, [{ collection: RECEIPT, rkey }])) {
        parts.push(chunk);
      }
      return Buffer.concat(parts);
    };
    let accountActive = true;
    const intakeDeps: IntakeDeps = {
      resolveIdentity: async () => ({ pds: PDS, signingKey: keypair.did() }),
      // A PDS serves no record of an inactive account.
      fetchRecordProof: async (_pds, hint) => (accountActive ? proofOf(hint.rkey) : null),
    };
    const recordFrame = async (rkey: string, timeUs: number) =>
      JSON.stringify({
        did: ALICE,
        time_us: timeUs,
        kind: "commit",
        commit: {
          rev: "3k",
          operation: "create",
          collection: RECEIPT,
          rkey,
          cid: await cidOf(rkey),
        },
      });

    const store = newStore();
    const pds = fakePds();
    const h = await jetstreamHarness(store, pds.deps, { intakeDeps });
    const r1 = `at://${ALICE}/${RECEIPT}/r1`;
    const r2 = `at://${ALICE}/${RECEIPT}/r2`;

    h.send(await recordFrame("r1", T0 + 1));
    await h.intake.idle();
    expect(store.get(r1)).not.toBeNull();

    // Deactivated at its PDS: nothing of it is served.
    accountActive = false;
    pds.answers.set(ALICE, ok(ALICE, false, "deactivated"));
    h.send(jetstreamAccountFrame(ALICE, false, "deactivated", T0 + 2));
    await h.follower.idle();
    expect(store.get(r1)).toBeNull();
    expect(store.listByCollection(RECEIPT)).toEqual([]);

    // Active again: the old record is back, and a new one is indexed.
    accountActive = true;
    pds.answers.set(ALICE, ok(ALICE, true));
    h.send(jetstreamAccountFrame(ALICE, true, undefined, T0 + 3));
    await h.follower.idle();
    expect(store.get(r1)).not.toBeNull();

    repo = await repo.applyWrites(
      { action: WriteOpAction.Create, collection: RECEIPT, rkey: "r2", record: body(2) },
      keypair,
    );
    h.send(await recordFrame("r2", T0 + 4));
    await h.intake.idle();

    expect(store.get(r2)?.cid).toBe(await cidOf("r2"));
    expect(
      store
        .listByCollection(RECEIPT)
        .map((r) => r.uri)
        .sort(),
    ).toEqual([r1, r2]);
    await h.intake.stop();
    store.db.close();
  });

  it("an account event that arrives while a record hint is in hand is passed on at once and leaves that hint alone", async () => {
    // The intake works record hints through one queue, and remembers which
    // hint is the newest for a URI. An account event is not a hint: it must
    // not wait in that queue, and must not count as something newer.
    const keypair = await Secp256k1Keypair.create();
    const storage = new MemoryBlockstore();
    const repo = await Repo.create(storage, ALICE, keypair, [
      {
        action: WriteOpAction.Create,
        collection: PROFILE,
        rkey: "self",
        record: { $type: PROFILE, displayName: "Alice" },
      },
    ]);
    const cid = (await repo.data.get(`${PROFILE}/self`))?.toString();
    let fetches = 0;
    let release = () => {};
    const released = new Promise<void>((resolve) => {
      release = resolve;
    });
    const intakeDeps: IntakeDeps = {
      resolveIdentity: async () => ({ pds: PDS, signingKey: keypair.did() }),
      fetchRecordProof: async (_pds, hint) => {
        fetches += 1;
        const parts: Uint8Array[] = [];
        const paths = [{ collection: hint.collection, rkey: hint.rkey }];
        for await (const chunk of getRecords(storage, repo.cid, paths)) parts.push(chunk);
        await released;
        return Buffer.concat(parts);
      },
    };
    const recordFrame = (timeUs: number) =>
      JSON.stringify({
        did: ALICE,
        time_us: timeUs,
        kind: "commit",
        commit: { rev: "3k", operation: "create", collection: PROFILE, rkey: "self", cid },
      });
    const store = newStore();
    // Something of ALICE's is indexed already, so her account is followed.
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds();
    const h = await jetstreamHarness(store, pds.deps, { intakeDeps });
    const self = `at://${ALICE}/${PROFILE}/self`;

    h.send(recordFrame(T0 + 1));
    await vi.waitFor(() => expect(fetches).toBe(1));
    // The hint's proof is still on its way when the account event arrives.
    h.send(jetstreamAccountFrame(ALICE, true, undefined, T0 + 2));
    await h.follower.idle();
    expect(pds.asked).toEqual([ALICE]);
    expect(store.get(self)).toBeNull();

    release();
    await h.intake.idle();
    expect(store.get(self)?.cid).toBe(cid);
    // The hint settled as the newest for its URI: a replay of it is known,
    // and is not fetched again.
    h.send(recordFrame(T0 + 1));
    await h.intake.idle();
    expect(fetches).toBe(1);
    expect(h.intake.getStats()).toMatchObject({ hints: 1, verified: 1 });
    await h.intake.stop();
    store.db.close();
  });
});
