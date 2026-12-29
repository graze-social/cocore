import { describe, expect, it, vi } from "vitest";
import { HttpRouter } from "@effect/platform";
import { metrics } from "@cocore/o11y";
import { Effect, Metric } from "effect";

import { AccountStore } from "../operational/account-store.ts";
import type { AppviewOAuthClient } from "../auth/oauth-client.ts";
import { withAppviewServer } from "../api/http-app.ts";
import { Indexer } from "../indexer/index.ts";
import { Store } from "../store.ts";
import {
  buildInternalPdsRouter,
  buildPdsRouter,
  buildProxyAliasRouter,
  type WriteIndex,
} from "./write.ts";

const ALICE = "did:plc:alice";
const INTERNAL_SECRET = "test-internal-secret";

/** A fake OAuth client whose restored session echoes the repo call it
 *  received, so tests can assert what would have hit the PDS. `restore`
 *  returns null for `nullFor` DIDs (simulates an expired session). */
function fakeOauth(
  opts: {
    reply?: (path: string, payload: unknown) => { status: number; body: unknown };
    nullFor?: Set<string>;
  } = {},
): AppviewOAuthClient {
  const reply =
    opts.reply ??
    ((path, payload) => {
      const p = payload as { collection?: string; rkey?: string };
      if (path.endsWith("createRecord")) {
        return {
          status: 200,
          body: {
            uri: `at://${ALICE}/${p.collection}/rk`,
            cid: "bafycid",
            commit: { cid: "c", rev: "r" },
          },
        };
      }
      if (path.endsWith("putRecord")) {
        return {
          status: 200,
          body: { uri: `at://${ALICE}/${p.collection}/${p.rkey}`, cid: "bafycid" },
        };
      }
      return { status: 200, body: {} };
    });
  return {
    restore: async (did: string) => {
      if (opts.nullFor?.has(did)) throw new Error("no session");
      return {
        handle: async (path: string, init: { body?: string }) => {
          const payload = init.body ? JSON.parse(init.body) : {};
          const { status, body } = reply(path, payload);
          return new Response(JSON.stringify(body), {
            status,
            headers: { "content-type": "application/json" },
          });
        },
      };
    },
  } as unknown as AppviewOAuthClient;
}

/** Build an in-memory AccountStore + router and hand the running server's
 *  base URL (and the minted bearer secret) to `fn`. The server is torn
 *  down when `fn` resolves. */
async function withServer(
  oauth: AppviewOAuthClient | undefined,
  fn: (base: string, secret: string) => Promise<void>,
  index?: WriteIndex,
): Promise<void> {
  const accounts = new AccountStore(":memory:");
  const { secret } = accounts.createKey({ did: ALICE, name: "agent" });
  const ctx = { accounts, oauth: oauth ?? fakeOauth(), ...(index ? { index } : {}) };
  const proxyAlias = buildProxyAliasRouter(ctx);
  const router = HttpRouter.empty.pipe(
    HttpRouter.concat(buildPdsRouter(ctx)),
    HttpRouter.concat(buildInternalPdsRouter(ctx, INTERNAL_SECRET)),
    // Mirror server.ts: the deprecated proxy alias is served bare and under /api.
    HttpRouter.concat(proxyAlias),
    HttpRouter.concat(proxyAlias.pipe(HttpRouter.prefixAll("/api"))),
  );
  await withAppviewServer(router, (base) => fn(base, secret));
}

function post(base: string, path: string, secret: string | null, body: unknown): Promise<Response> {
  return fetch(`${base}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(secret ? { authorization: `Bearer ${secret}` } : {}),
    },
    body: JSON.stringify(body),
  });
}

describe("/pds/* write endpoints", () => {
  it("createRecord writes via the session and returns uri/cid/commit", async () => {
    await withServer(undefined, async (base, secret) => {
      const r = await post(base, "/pds/createRecord", secret, {
        collection: "dev.cocore.compute.receipt",
        record: { foo: 1 },
      });
      expect(r.status).toBe(200);
      expect((await r.json()) as unknown).toMatchObject({ cid: "bafycid", commit: { rev: "r" } });
    });
  });

  it("putRecord requires an rkey and echoes it back", async () => {
    await withServer(undefined, async (base, secret) => {
      const ok = await post(base, "/pds/putRecord", secret, {
        collection: "dev.cocore.compute.provider",
        rkey: "self",
        record: { a: 1 },
      });
      expect(((await ok.json()) as { uri: string }).uri).toContain("/self");

      const noRkey = await post(base, "/pds/putRecord", secret, {
        collection: "dev.cocore.compute.provider",
        record: {},
      });
      expect(noRkey.status).toBe(400);
    });
  });

  it("deleteRecord returns the uri", async () => {
    await withServer(undefined, async (base, secret) => {
      const r = await post(base, "/pds/deleteRecord", secret, {
        collection: "dev.cocore.account.profile",
        rkey: "self",
      });
      expect(r.status).toBe(200);
      expect(((await r.json()) as { uri: string }).uri).toBe(
        `at://${ALICE}/dev.cocore.account.profile/self`,
      );
    });
  });

  it("401s without a valid bearer key", async () => {
    await withServer(undefined, async (base) => {
      expect((await post(base, "/pds/createRecord", null, {})).status).toBe(401);
      expect((await post(base, "/pds/createRecord", "cocore-bogus", {})).status).toBe(401);
    });
  });

  it("401s when the OAuth session can't be restored", async () => {
    await withServer(fakeOauth({ nullFor: new Set([ALICE]) }), async (base, secret) => {
      const r = await post(base, "/pds/createRecord", secret, {
        collection: "dev.cocore.compute.job",
        record: {},
      });
      expect(r.status).toBe(401);
    });
  });

  it("400s a collection outside dev.cocore.*", async () => {
    await withServer(undefined, async (base, secret) => {
      const r = await post(base, "/pds/createRecord", secret, {
        collection: "app.bsky.feed.post",
        record: {},
      });
      expect(r.status).toBe(400);
    });
  });

  it("405s on the wrong method", async () => {
    await withServer(undefined, async (base) => {
      expect((await fetch(`${base}/pds/createRecord`)).status).toBe(405);
    });
  });
});

describe("deprecated dev.cocore.proxy.* aliases", () => {
  // These are the exact paths older agents (apiBase → AppView) still POST to;
  // they were 404ing before the alias was mounted. Same auth + cores as /pds/*.
  it("putRecord works at /api/xrpc/dev.cocore.proxy.putRecord (the live 404 path)", async () => {
    await withServer(undefined, async (base, secret) => {
      const r = await post(base, "/api/xrpc/dev.cocore.proxy.putRecord", secret, {
        collection: "dev.cocore.compute.provider",
        rkey: "self",
        record: { a: 1 },
      });
      expect(r.status).toBe(200);
      expect(((await r.json()) as { uri: string }).uri).toContain("/self");
    });
  });

  it("createRecord + deleteRecord are served under the proxy alias", async () => {
    await withServer(undefined, async (base, secret) => {
      const created = await post(base, "/api/xrpc/dev.cocore.proxy.createRecord", secret, {
        collection: "dev.cocore.compute.receipt",
        record: { foo: 1 },
      });
      expect(created.status).toBe(200);

      const deleted = await post(base, "/api/xrpc/dev.cocore.proxy.deleteRecord", secret, {
        collection: "dev.cocore.account.profile",
        rkey: "self",
      });
      expect(deleted.status).toBe(200);
    });
  });

  it("still enforces bearer auth on the alias", async () => {
    await withServer(undefined, async (base) => {
      const r = await post(base, "/api/xrpc/dev.cocore.proxy.putRecord", null, {
        collection: "dev.cocore.compute.provider",
        rkey: "self",
        record: {},
      });
      expect(r.status).toBe(401);
    });
  });
});

describe("/internal/pds/* (trusted-DID write)", () => {
  function ipost(base: string, path: string, secret: string | null, b: unknown): Promise<Response> {
    return fetch(`${base}${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(secret ? { "x-cocore-internal-secret": secret } : {}),
      },
      body: JSON.stringify(b),
    });
  }

  it("writes with the secret + an asserted did", async () => {
    await withServer(undefined, async (base) => {
      const r = await ipost(base, "/internal/pds/createRecord", INTERNAL_SECRET, {
        did: ALICE,
        collection: "dev.cocore.compute.receipt",
        record: { x: 1 },
      });
      expect(r.status).toBe(200);
      expect((await r.json()) as unknown).toMatchObject({ cid: "bafycid" });
    });
  });

  it("403 without the internal secret", async () => {
    await withServer(undefined, async (base) => {
      const r = await ipost(base, "/internal/pds/createRecord", null, {
        did: ALICE,
        collection: "dev.cocore.compute.job",
        record: {},
      });
      expect(r.status).toBe(403);
    });
  });

  it("400 without an asserted did", async () => {
    await withServer(undefined, async (base) => {
      const r = await ipost(base, "/internal/pds/createRecord", INTERNAL_SECRET, {
        collection: "dev.cocore.compute.job",
        record: {},
      });
      expect(r.status).toBe(400);
    });
  });

  it("401 when the session can't restore", async () => {
    await withServer(fakeOauth({ nullFor: new Set([ALICE]) }), async (base) => {
      const r = await ipost(base, "/internal/pds/createRecord", INTERNAL_SECRET, {
        did: ALICE,
        collection: "dev.cocore.compute.job",
        record: {},
      });
      expect(r.status).toBe(401);
    });
  });
});

// graze-social/cocore#257: callers (the provider agent, the console's
// dispatch forward, the exchange) send records without `$type`. The
// reference PDS fills it in; a strictly-validating PDS rejects the write.
// The proxy must stamp `$type` = collection on every write it relays.
describe("$type framing (strict PDS)", () => {
  /** A PDS that, like a strictly-validating one, refuses a record whose
   *  `$type` is missing or doesn't name the collection. */
  function strictPds(seen: { path: string; record: Record<string, unknown> }[]) {
    return fakeOauth({
      reply: (path, payload) => {
        const p = payload as { collection: string; rkey?: string; record: Record<string, unknown> };
        seen.push({ path, record: p.record });
        if (p.record["$type"] !== p.collection) {
          return {
            status: 400,
            body: {
              error: "InvalidRecord",
              message: "Record missing required $type field",
            },
          };
        }
        return {
          status: 200,
          body: { uri: `at://${ALICE}/${p.collection}/${p.rkey ?? "rk"}`, cid: "bafycid" },
        };
      },
    });
  }

  it("stamps $type on createRecord / putRecord across every route", async () => {
    const seen: { path: string; record: Record<string, unknown> }[] = [];
    await withServer(strictPds(seen), async (base, secret) => {
      const writes: [string, Record<string, string>, unknown][] = [
        [
          "/pds/createRecord",
          { authorization: `Bearer ${secret}` },
          {
            collection: "dev.cocore.compute.paymentAuthorization",
            record: { scope: "singleJob" },
          },
        ],
        [
          "/pds/putRecord",
          { authorization: `Bearer ${secret}` },
          {
            collection: "dev.cocore.compute.provider",
            rkey: "self",
            record: { a: 1 },
          },
        ],
        [
          "/xrpc/dev.cocore.proxy.createRecord",
          { authorization: `Bearer ${secret}` },
          {
            collection: "dev.cocore.compute.receipt",
            record: { x: 1 },
          },
        ],
        [
          "/internal/pds/createRecord",
          { "x-cocore-internal-secret": INTERNAL_SECRET },
          {
            did: ALICE,
            collection: "dev.cocore.compute.job",
            record: { model: "m" },
          },
        ],
      ];
      for (const [path, headers, body] of writes) {
        const r = await fetch(`${base}${path}`, {
          method: "POST",
          headers: { "content-type": "application/json", ...headers },
          body: JSON.stringify(body),
        });
        expect(r.status, `${path}: ${await r.clone().text()}`).toBe(200);
      }
    });
    expect(seen.map((s) => s.record["$type"])).toEqual([
      "dev.cocore.compute.paymentAuthorization",
      "dev.cocore.compute.provider",
      "dev.cocore.compute.receipt",
      "dev.cocore.compute.job",
    ]);
  });

  it("leaves a caller-supplied $type untouched", async () => {
    const seen: { path: string; record: Record<string, unknown> }[] = [];
    await withServer(strictPds(seen), async (base, secret) => {
      const r = await post(base, "/pds/createRecord", secret, {
        collection: "dev.cocore.compute.termsAcceptance",
        record: { $type: "dev.cocore.compute.termsAcceptance", sig: "s" },
      });
      expect(r.status).toBe(200);
    });
    expect(seen[0]!.record).toEqual({ $type: "dev.cocore.compute.termsAcceptance", sig: "s" });
  });
});

// A write the PDS accepts has to show in the AppView's own index by the time
// the write answers. The write routes used to ask the bridge to do that over
// HTTP with no credentials; the bridge has refused such calls since it began
// requiring the internal API key, and nothing else removed a deleted record's
// row, so it stayed in the index for good (seen on production 2026-12-28: a
// record deleted through `/api/pds/deleteRecord` was gone from its PDS and
// still served by `verifySettlement`).
describe("the index follows the write path", () => {
  const PROFILE = "dev.cocore.account.profile";
  const PROFILE_URI = `at://${ALICE}/${PROFILE}/self`;

  /** A real Store behind the real Indexer, holding one record of Alice's. */
  function indexWithProfile(): { store: Store; index: Indexer } {
    const store = new Store(":memory:");
    const index = new Indexer(store);
    index.ingest({
      uri: PROFILE_URI,
      cid: "bafyold",
      collection: PROFILE,
      repo: ALICE,
      rkey: "self",
      record: { displayName: "Alice" },
    });
    expect(store.get(PROFILE_URI)).not.toBeNull();
    return { store, index };
  }

  /** How each delete route is called: the bearer route, the deprecated alias
   *  of it, and the internal route the console forwards to. */
  const deleteRoutes: [string, (secret: string) => Record<string, string>, object][] = [
    ["/pds/deleteRecord", (secret) => ({ authorization: `Bearer ${secret}` }), {}],
    [
      "/api/xrpc/dev.cocore.proxy.deleteRecord",
      (secret) => ({ authorization: `Bearer ${secret}` }),
      {},
    ],
    [
      "/internal/pds/deleteRecord",
      () => ({ "x-cocore-internal-secret": INTERNAL_SECRET }),
      { did: ALICE },
    ],
  ];

  function deleteProfile(
    base: string,
    path: string,
    headers: Record<string, string>,
    extra: object = {},
  ): Promise<Response> {
    return fetch(`${base}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify({ collection: PROFILE, rkey: "self", ...extra }),
    });
  }

  it.each(deleteRoutes)(
    "a record deleted through %s is gone from the index when the delete answers",
    async (path, headers, extra) => {
      const { store, index } = indexWithProfile();
      await withServer(
        undefined,
        async (base, secret) => {
          const r = await deleteProfile(base, path, headers(secret), extra);
          expect(r.status).toBe(200);
          // No waiting: the row is gone before the response is.
          expect(store.get(PROFILE_URI)).toBeNull();
        },
        index,
      );
    },
  );

  it("drops the row when the PDS says the record is already gone", async () => {
    const { store, index } = indexWithProfile();
    const pds = fakeOauth({
      reply: () => ({
        status: 400,
        body: { error: "InvalidRequest", message: "Could not locate record" },
      }),
    });
    await withServer(
      pds,
      async (base, secret) => {
        const r = await deleteProfile(base, "/pds/deleteRecord", {
          authorization: `Bearer ${secret}`,
        });
        expect((await r.json()) as unknown).toMatchObject({ alreadyGone: true });
        expect(store.get(PROFILE_URI)).toBeNull();
      },
      index,
    );
  });

  it("keeps the row when a swap fails: the repo holds another version of the record", async () => {
    const { store, index } = indexWithProfile();
    const pds = fakeOauth({
      reply: () => ({
        status: 400,
        body: { error: "InvalidSwap", message: "Record was at bafynewer" },
      }),
    });
    await withServer(
      pds,
      async (base, secret) => {
        const r = await deleteProfile(
          base,
          "/pds/deleteRecord",
          { authorization: `Bearer ${secret}` },
          { swapRecord: "bafyold" },
        );
        // The caller is still told the version it named is gone.
        expect((await r.json()) as unknown).toMatchObject({ alreadyGone: true });
        expect(store.get(PROFILE_URI)).not.toBeNull();
      },
      index,
    );
  });

  it("keeps the row when the PDS refuses the delete", async () => {
    const { store, index } = indexWithProfile();
    const pds = fakeOauth({
      reply: () => ({ status: 500, body: { error: "InternalServerError" } }),
    });
    await withServer(
      pds,
      async (base, secret) => {
        const r = await deleteProfile(base, "/pds/deleteRecord", {
          authorization: `Bearer ${secret}`,
        });
        expect(r.status).toBe(502);
        expect(store.get(PROFILE_URI)).not.toBeNull();
      },
      index,
    );
  });

  it("indexes a created or replaced record when the write answers", async () => {
    const store = new Store(":memory:");
    await withServer(
      undefined,
      async (base, secret) => {
        const created = await post(base, "/pds/createRecord", secret, {
          collection: PROFILE,
          record: { displayName: "Alice" },
        });
        expect(created.status).toBe(200);
        expect(store.get(`at://${ALICE}/${PROFILE}/rk`)).toMatchObject({
          cid: "bafycid",
          repo: ALICE,
          rkey: "rk",
          body: { $type: PROFILE, displayName: "Alice" },
        });

        const replaced = await post(base, "/pds/putRecord", secret, {
          collection: PROFILE,
          rkey: "rk",
          record: { displayName: "Alice B." },
        });
        expect(replaced.status).toBe(200);
        expect(store.get(`at://${ALICE}/${PROFILE}/rk`)?.body).toMatchObject({
          displayName: "Alice B.",
        });
      },
      new Indexer(store),
    );
  });

  it("holds a written record to the same validation as the wire intake", async () => {
    const store = new Store(":memory:");
    const dropped = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      await withServer(
        undefined,
        async (base, secret) => {
          // The PDS takes it (it does not know the lexicon); the index does not.
          const r = await post(base, "/pds/createRecord", secret, {
            collection: "dev.cocore.compute.receipt",
            record: { foo: 1 },
          });
          expect(r.status).toBe(200);
          expect(store.get(`at://${ALICE}/dev.cocore.compute.receipt/rk`)).toBeNull();
        },
        new Indexer(store),
      );
      expect(dropped.mock.calls.flat().join(" ")).toContain("structural-invalid");
    } finally {
      dropped.mockRestore();
    }
  });

  it("counts and logs a write the index could not take, and still reports the PDS write", async () => {
    const broken: WriteIndex = {
      ingest: () => {
        throw new Error("database is locked");
      },
      remove: () => {
        throw new Error("database is locked");
      },
    };
    const failures = async () =>
      (await Effect.runPromise(Metric.value(metrics.mirrorFailed))).count as number;
    const before = await failures();
    // The warning goes out through Effect's logger, which writes to console.log.
    const logged = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      await withServer(
        undefined,
        async (base, secret) => {
          const deleted = await deleteProfile(base, "/pds/deleteRecord", {
            authorization: `Bearer ${secret}`,
          });
          // The record IS gone from the PDS; the caller must hear that.
          expect(deleted.status).toBe(200);

          const created = await post(base, "/pds/createRecord", secret, {
            collection: PROFILE,
            record: { displayName: "Alice" },
          });
          expect(created.status).toBe(200);
        },
        broken,
      );
      await vi.waitFor(async () => expect(await failures()).toBe(before + 2));
      await vi.waitFor(() => {
        const lines = logged.mock.calls.flat().join("\n");
        expect(lines).toContain("appview index unpublish failed");
        expect(lines).toContain("appview index publish failed");
        expect(lines).toContain("database is locked");
      });
    } finally {
      logged.mockRestore();
    }
  });
});
