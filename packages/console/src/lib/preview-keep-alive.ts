// Vite plugin: how long the console's server holds an idle keep-alive
// connection.
//
// Production is served by `vite preview` (see the `start` script), whose Node
// server ends an idle keep-alive connection after Node's default 5 seconds.
// Behind a proxy that reuses its connections for longer, that loses the odd
// request (see `@cocore/o11y/keep-alive`). `COCORE_HTTP_KEEP_ALIVE_TIMEOUT_MS`
// sets the hold here exactly as it does for the other services. Unset, the
// plugin does nothing.
//
// Build-time code: nothing in the app imports this file, only vite.config.ts.

import type { Plugin } from "vite";

// `@cocore/o11y/keep-alive`, reached by path on purpose. Vite inlines a
// relative import into the config it bundles, but leaves a package import for
// Node to load, and this is a TypeScript file: Node only loads those by itself
// from 22.18 on, so the package form would tie every `vite` and `vitest` run
// in this package to that.
import { applyKeepAliveTimeout, keepAliveTimeoutFromEnv } from "../../../o11y/src/keep-alive.ts";

export function httpKeepAlive(
  env: Readonly<Record<string, string | undefined>> = process.env,
): Plugin {
  return {
    name: "cocore:preview-http-keep-alive",
    // Runs before the preview server listens, so a malformed value stops the
    // start instead of serving with the default.
    configurePreviewServer(server) {
      const ms = keepAliveTimeoutFromEnv(env);
      if (ms === undefined) return;
      const { httpServer } = server;
      // The TLS/HTTP2 server Vite builds when `preview.https` is set has no
      // such timer. This repo's config never sets it; refuse rather than
      // start a server the setting silently does not reach.
      if (!("keepAliveTimeout" in httpServer)) {
        throw new Error(
          "COCORE_HTTP_KEEP_ALIVE_TIMEOUT_MS is set, but the preview server is not a plain HTTP server",
        );
      }
      applyKeepAliveTimeout(httpServer, ms);
      console.error(`console: idle connections held for ${ms}ms`);
    },
  };
}
