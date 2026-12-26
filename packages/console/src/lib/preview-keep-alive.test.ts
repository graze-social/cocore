// The console is served by Vite's preview server in production. These tests
// start a real one (over an empty build directory) with the plugin installed
// and ask it what it does with an idle connection: the configured hold when
// COCORE_HTTP_KEEP_ALIVE_TIMEOUT_MS is set, Node's default when it is not,
// and no start at all on a value it cannot read. The setting itself is
// covered where it is shared (infra/services/src/http-keep-alive.test.ts).

import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { Agent, get } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { preview, type PreviewServer } from "vite";
import { afterEach, describe, expect, it } from "vitest";

import viteConfig from "../../vite.config.ts";
import { httpKeepAlive } from "./preview-keep-alive.ts";

const SETTING = "COCORE_HTTP_KEEP_ALIVE_TIMEOUT_MS";

const servers: PreviewServer[] = [];
const roots: string[] = [];

afterEach(async () => {
  for (const server of servers.splice(0)) await server.close();
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

/** A preview server on a port the OS picks, with nothing but the plugin. No
 *  config file: the repo's own config would pull in the whole app build. */
async function startPreview(env: Record<string, string | undefined>): Promise<number> {
  const root = mkdtempSync(join(tmpdir(), "cocore-preview-keep-alive-"));
  roots.push(root);
  mkdirSync(join(root, "dist"));
  const server = await preview({
    configFile: false,
    root,
    logLevel: "silent",
    plugins: [httpKeepAlive(env)],
    preview: { host: "127.0.0.1", port: 0 },
  });
  servers.push(server);
  return (server.httpServer.address() as AddressInfo).port;
}

/** What the server tells a keep-alive client: the `Keep-Alive` response
 *  header, e.g. "timeout=5". Any path will do; a 404 carries it too. */
function keepAliveHeader(port: number): Promise<string | undefined> {
  const agent = new Agent({ keepAlive: true });
  return new Promise<string | undefined>((resolve, reject) => {
    get({ host: "127.0.0.1", port, path: "/nothing-here", agent }, (res) => {
      res.resume();
      res.on("end", () => resolve([res.headers["keep-alive"]].flat().join(", ") || undefined));
      res.on("error", reject);
    }).on("error", reject);
  }).finally(() => agent.destroy());
}

describe("console preview server: idle keep-alive", () => {
  it("is installed by the config the console is served with", () => {
    // The tests below hand the plugin to a bare preview server. This one is
    // what ties it to production: `vite preview` loads vite.config.ts.
    const names = [viteConfig.plugins]
      .flat(Infinity)
      .map((plugin) =>
        plugin && typeof plugin === "object" && "name" in plugin ? plugin.name : "",
      );
    expect(names).toContain("cocore:preview-http-keep-alive");
  });

  it("holds idle connections for the configured time", async () => {
    const port = await startPreview({ [SETTING]: "360000" });
    expect(await keepAliveHeader(port)).toBe("timeout=360");
  });

  it("keeps Node's default when the setting is unset", async () => {
    const port = await startPreview({});
    expect(await keepAliveHeader(port)).toBe("timeout=5");
  });

  it("does not start on a value it cannot read", async () => {
    await expect(startPreview({ [SETTING]: "6 minutes" })).rejects.toThrow(
      `${SETTING} must be a whole number of milliseconds`,
    );
  });

  it("does not start when the setting cannot reach the server it is given", () => {
    // What Vite hands the hook when `preview.https` is set: a TLS/HTTP2 server,
    // which has no keep-alive timer. Stood in for here by a server without one.
    const hook = httpKeepAlive({ [SETTING]: "360000" }).configurePreviewServer as (
      server: Pick<PreviewServer, "httpServer">,
    ) => void;
    expect(() => hook({ httpServer: {} as PreviewServer["httpServer"] })).toThrow(
      "the preview server is not a plain HTTP server",
    );
    // Unset, the same server is left alone.
    const idle = httpKeepAlive({}).configurePreviewServer as typeof hook;
    expect(() => idle({ httpServer: {} as PreviewServer["httpServer"] })).not.toThrow();
  });
});
