// Tests for the relay supervisor's reconnect contract.
//
// The 2026-06 indexer stall: the supervised reconnect only retried on
// FAILURE, but @atproto/sync's start() RESOLVES on a clean upstream end
// (server close / idle cutoff). A clean end therefore silently completed the
// supervisor fiber and the relay never reconnected, starving the store.
// `superviseRelay` fixes that by turning a clean completion into a retryable
// failure. These tests pin both reconnect paths deterministically (no socket,
// no real backoff) via Schedule.recurs.

import { createServer, type AddressInfo, type Socket } from "node:net";

import { Firehose } from "@cocore/sdk";
import { describe, expect, it, vi } from "vitest";
import { Effect, Schedule } from "effect";

import {
  RelayFirehose,
  RelayStreamEnded,
  describeRelayError,
  superviseRelay,
} from "./relay-firehose.ts";

describe("superviseRelay", () => {
  it("reconnects after a CLEAN stream end (the bug: success used to stop the fiber)", async () => {
    let attempts = 0;
    // connect resolves cleanly every time — simulates a graceful upstream EOF.
    const connect = () =>
      Effect.sync(() => {
        attempts += 1;
      });
    // recurs(3) = initial attempt + 3 retries, then give up.
    await Effect.runPromise(Effect.either(superviseRelay(connect, Schedule.recurs(3))));
    expect(attempts).toBe(4);
  });

  it("reconnects after a drop (error) too", async () => {
    let attempts = 0;
    const connect = () =>
      Effect.failSync(() => {
        attempts += 1;
        return new Error("subscription dropped");
      });
    await Effect.runPromise(Effect.either(superviseRelay(connect, Schedule.recurs(2))));
    expect(attempts).toBe(3);
  });

  it("invokes onAttemptEnd for each terminated attempt, flagging clean ends", async () => {
    const ends: string[] = [];
    let attempts = 0;
    const connect = () =>
      Effect.sync(() => {
        attempts += 1;
      });
    await Effect.runPromise(
      Effect.either(
        superviseRelay(connect, Schedule.recurs(2), (err) => {
          ends.push(err instanceof RelayStreamEnded ? "ended" : "error");
        }),
      ),
    );
    // initial + 2 retries = 3 terminated attempts, all clean ends.
    expect(ends).toEqual(["ended", "ended", "ended"]);
  });
});

describe("describeRelayError", () => {
  it("surfaces the wrapped cause, which @atproto/sync hides behind a generic message", () => {
    const cause = new TypeError("fetch failed");
    const err = new Error("error in parsing and authenticating firehose event", { cause });
    expect(describeRelayError(err)).toBe(
      "error in parsing and authenticating firehose event cause=TypeError: fetch failed",
    );
  });

  it("attributes a parse error to the event's repo and seq", () => {
    const err = Object.assign(new Error("parse failed", { cause: new Error("bad signature") }), {
      event: { repo: "did:plc:abc", seq: 42 },
    });
    expect(describeRelayError(err)).toBe(
      "parse failed cause=bad signature repo=did:plc:abc seq=42",
    );
  });

  it("falls back to the bare message when there is no cause or event", () => {
    expect(describeRelayError(new Error("boom"))).toBe("boom");
    expect(describeRelayError(new Error("boom", { cause: "a string" }))).toBe(
      "boom cause=a string",
    );
  });
});

describe("RelayFirehose.stop", () => {
  // A clean process stop calls stop() whatever the relay is doing. While the
  // socket is still connecting, the abort surfaces from the WebSocket library
  // as "WebSocket was closed before the connection was established", not as
  // an AbortError, and @atproto/sync's destroy() then never resolves. stop()
  // used to wait on it forever.
  it("returns when it lands while the socket is still connecting", async () => {
    // Accepts the TCP connection and never answers the WebSocket handshake,
    // so the client stays in CONNECTING for as long as the test needs.
    const sockets = new Set<Socket>();
    const server = createServer((socket) => {
      sockets.add(socket);
      socket.on("error", () => {});
      socket.on("close", () => sockets.delete(socket));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const { port } = server.address() as AddressInfo;
    try {
      const relay = new RelayFirehose({
        service: `ws://127.0.0.1:${port}`,
        out: new Firehose(),
        unauthenticatedCommits: true,
      });
      relay.start();
      await vi.waitFor(() => expect(sockets.size).toBe(1));

      const stopped = await Promise.race([
        relay.stop().then(() => true),
        new Promise<boolean>((r) => setTimeout(() => r(false), 2_000)),
      ]);

      expect(stopped).toBe(true);
    } finally {
      for (const socket of sockets) socket.destroy();
      await new Promise((r) => server.close(r));
    }
  });
});
