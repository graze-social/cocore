// Orderly stop for the services process.
//
// A container runtime stops a container with SIGTERM and follows up with
// SIGKILL once a grace period has passed. This module turns the SIGTERM into
// an ordered teardown that fits inside that period:
//
//   1. stop steps   async, run together. Stop taking input (HTTP listeners,
//                   relay and Jetstream intakes) and let the work in hand
//                   finish. Bounded by `timeoutMs`: a step that fails or
//                   overruns is logged and does not hold up the rest.
//   2. close steps  sync, newest first. Release what the stopped work was
//                   writing to (the SQLite handles).
//   3. exit         0 when every close step succeeded, 1 otherwise.
//
// Steps are registered as resources come up, so a signal that arrives during
// boot still closes whatever is already open.

import type { Server } from "node:http";

export interface ShutdownOptions {
  /** Upper bound for the stop steps, in ms. The close steps run after it
   *  whether or not every stop step has finished. */
  timeoutMs: number;
  log?: (line: string) => void;
  exit?: (code: number) => void;
}

export interface Shutdown {
  /** Register async work that stops new input and drains what is in hand. */
  onStop(name: string, fn: () => void | Promise<void>): void;
  /** Register the sync release of a resource. Runs after the stop steps. */
  onClose(name: string, fn: () => void): void;
  /** Run the teardown once. Later calls return the first run's promise, so
   *  a repeated signal does not start a second teardown. */
  run(reason: string): Promise<void>;
}

interface Step<T> {
  name: string;
  fn: () => T;
}

export function createShutdown(opts: ShutdownOptions): Shutdown {
  const log = opts.log ?? ((line: string) => console.error(line));
  const exit = opts.exit ?? ((code: number) => process.exit(code));
  const stops: Step<void | Promise<void>>[] = [];
  const closes: Step<void>[] = [];
  let running: Promise<void> | undefined;

  const teardown = async (reason: string): Promise<void> => {
    const startedAt = Date.now();
    log(`services: ${reason} received, stopping`);

    const pending = new Set(stops.map((s) => s.name));
    const settled = Promise.all(
      stops.map(async (step) => {
        try {
          await step.fn();
        } catch (e) {
          log(`services: stop step "${step.name}" failed: ${(e as Error).message}`);
        } finally {
          pending.delete(step.name);
        }
      }),
    );
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timedOut = await Promise.race([
      settled.then(() => false),
      new Promise<boolean>((resolve) => {
        timer = setTimeout(() => resolve(true), opts.timeoutMs);
      }),
    ]);
    if (timer) clearTimeout(timer);
    if (timedOut) {
      log(
        `services: stop steps still running after ${opts.timeoutMs}ms: ${[...pending].join(", ")}`,
      );
    }

    let code = 0;
    // Read `closes` only now: boot may have opened more while we waited.
    for (const step of closes.toReversed()) {
      try {
        step.fn();
      } catch (e) {
        code = 1;
        log(`services: close step "${step.name}" failed: ${(e as Error).message}`);
      }
    }
    log(`services: stopped in ${Date.now() - startedAt}ms`);
    exit(code);
  };

  return {
    onStop(name, fn) {
      stops.push({ name, fn });
    },
    onClose(name, fn) {
      closes.push({ name, fn });
    },
    run(reason) {
      running ??= teardown(reason);
      return running;
    },
  };
}

/** Stop an HTTP server: refuse new connections, let requests in flight finish
 *  for up to `drainMs`, then drop whatever is still open. Without the cut-off
 *  one long-lived response (an inference stream) would hold the stop until
 *  the kill. Resolves once the server has closed. */
export function closeServer(server: Server, drainMs: number): Promise<void> {
  return new Promise<void>((resolve) => {
    // `close()` drops the connections that are idle now. A keep-alive
    // connection that was busy goes idle later, so keep sweeping.
    const sweep = setInterval(() => server.closeIdleConnections(), 100);
    const force = setTimeout(() => server.closeAllConnections(), drainMs);
    server.close(() => {
      clearInterval(sweep);
      clearTimeout(force);
      resolve();
    });
  });
}
