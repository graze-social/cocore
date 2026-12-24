// Graceful stop: hand the provider fleet over instead of waiting to be killed.
//
// The registry of connected providers lives in this process's memory, and a
// deploy starts the replacement instance BEFORE this one is told to stop. The
// replacement answers requests within seconds — with an empty registry —
// while every provider is still attached here, and stays attached until this
// process dies. For that whole stretch requesters are told no machines are
// available. So on a stop signal (SIGTERM / SIGINT) the advisor lets go of the
// fleet deliberately:
//
//   1. At once: refuse new provider connections and registrations with a
//      retryable close, so a machine can't land back on an instance that is
//      going away.
//   2. After `drainDelayMs`: close every IDLE provider connection with the
//      same clean close the periodic recycle uses, so the provider rejoins
//      within a couple of seconds. A machine that is mid-job keeps its socket
//      until the job ends, then gets the same close (see `handleConnection`).
//   3. Exit as soon as no provider connection remains, or `timeoutMs` after
//      the signal, whichever comes first.
//
// The delay in (2) is there because requests can still be routed to this
// instance for a few seconds after it has been told to stop: closing at once
// would bounce providers straight back here (to be refused) rather than on to
// the replacement.
//
// Nothing in this module does anything until `begin` is called.

/** Close reason on every socket the advisor closes, or refuses, because it is
 *  stopping. The provider treats any close frame as "rejoin shortly", so this
 *  is a log breadcrumb, not protocol. */
export const SHUTDOWN_CLOSE_REASON = "shutdown";

/** Close code for a connection or registration refused while stopping: 1013
 *  ("try again later"), the same code the capacity refusals use. */
export const SHUTDOWN_REFUSE_CODE = 1013;

/** What a connection needs to know about a stop in progress. */
export interface ShutdownGate {
  /** True from the moment a stop signal arrived. */
  readonly stopping: boolean;
  /** Register a callback to run when the advisor starts closing idle provider
   *  connections; the connection closes itself then if it has nothing in
   *  flight, or as soon as it goes idle. Runs immediately if that has already
   *  started. Returns an unsubscribe function for the socket's close hook. */
  onDrain(listener: () => void): () => void;
}

interface GracefulShutdownOptions {
  /** How long after the signal to start closing idle provider connections. */
  drainDelayMs: number;
  /** Hard bound on the whole stop, measured from the signal. */
  timeoutMs: number;
  /** Ends the process. Injected so tests can observe the exit path without
   *  taking the test runner down with it. */
  exit: (code: number) => void;
  /** Optional state flush (the latency cache). Run once when the signal
   *  arrives, so the freshest samples are safe even if the process is killed
   *  early, and once more right before exit. */
  flush?: () => Promise<unknown>;
  /** Cap on the final flush, so a stalled disk can't hold the exit open. */
  flushTimeoutMs?: number;
  log?: (line: string) => void;
}

export class GracefulShutdown implements ShutdownGate {
  private readonly drainDelayMs: number;
  private readonly timeoutMs: number;
  private readonly flushTimeoutMs: number;
  private readonly exit: (code: number) => void;
  private readonly flush: (() => Promise<unknown>) | undefined;
  private readonly log: (line: string) => void;

  /** Live provider sockets; the stop is complete when this empties. */
  private readonly sockets = new Set<object>();
  private readonly drainListeners = new Set<() => void>();
  private isStopping = false;
  private isDraining = false;
  private isFinished = false;
  private drainTimer: NodeJS.Timeout | null = null;
  private boundTimer: NodeJS.Timeout | null = null;
  private earlyFlush: Promise<void> = Promise.resolve();

  constructor(opts: GracefulShutdownOptions) {
    this.drainDelayMs = Math.max(0, opts.drainDelayMs);
    this.timeoutMs = Math.max(0, opts.timeoutMs);
    this.flushTimeoutMs = Math.max(0, opts.flushTimeoutMs ?? 2_000);
    this.exit = opts.exit;
    this.flush = opts.flush;
    this.log = opts.log ?? ((line) => console.error(line));
  }

  get stopping(): boolean {
    return this.isStopping;
  }

  /** Count an accepted provider socket toward the exit condition. */
  track(socket: { once(event: "close", listener: () => void): unknown }): void {
    this.sockets.add(socket);
    socket.once("close", () => {
      this.sockets.delete(socket);
      if (this.isStopping && this.sockets.size === 0) {
        // One turn later, so the socket's other close handlers (registry
        // cleanup, its close log line) run before the process goes.
        setImmediate(() => this.finish("no provider connections remain"));
      }
    });
  }

  /** While stopping, close a just-accepted socket with a retryable code and
   *  return true (the caller must not set the connection up). No-op, returning
   *  false, before a signal has arrived. */
  refuse(socket: { close(code?: number, reason?: string): void }): boolean {
    if (!this.isStopping) return false;
    try {
      socket.close(SHUTDOWN_REFUSE_CODE, SHUTDOWN_CLOSE_REASON);
    } catch {
      // socket already gone
    }
    return true;
  }

  onDrain(listener: () => void): () => void {
    if (this.isDraining) {
      listener();
      return () => {};
    }
    this.drainListeners.add(listener);
    return () => {
      this.drainListeners.delete(listener);
    };
  }

  /** Start the stop. Idempotent: a repeated or second signal changes nothing. */
  begin(signal: string): void {
    if (this.isStopping) return;
    this.isStopping = true;
    if (this.sockets.size === 0) {
      this.log(`[shutdown] ${signal} received with no provider connections open`);
      this.finish("nothing to hand over");
      return;
    }
    this.log(
      `[shutdown] ${signal} received — refusing new provider connections; ${this.sockets.size} open, closing idle ones in ${this.drainDelayMs}ms, exiting within ${this.timeoutMs}ms`,
    );
    this.earlyFlush = this.runFlush();
    this.boundTimer = setTimeout(
      () =>
        this.finish(
          `time bound reached with ${this.sockets.size} provider connection(s) still open`,
        ),
      this.timeoutMs,
    );
    this.drainTimer = setTimeout(() => this.drain(), this.drainDelayMs);
  }

  private drain(): void {
    this.drainTimer = null;
    if (this.isFinished) return;
    this.isDraining = true;
    this.log(
      `[shutdown] closing idle provider connections (${this.sockets.size} open); a machine with a job in flight keeps its connection until the job ends`,
    );
    const listeners = [...this.drainListeners];
    this.drainListeners.clear();
    for (const listener of listeners) {
      try {
        listener();
      } catch (e) {
        this.log(`[shutdown] closing a connection failed: ${(e as Error).message}`);
      }
    }
  }

  private finish(why: string): void {
    if (this.isFinished) return;
    this.isFinished = true;
    if (this.drainTimer) clearTimeout(this.drainTimer);
    if (this.boundTimer) clearTimeout(this.boundTimer);
    this.drainTimer = null;
    this.boundTimer = null;
    this.drainListeners.clear();
    this.log(`[shutdown] exiting — ${why}`);
    if (!this.flush) {
      this.exit(0);
      return;
    }
    // Final flush, after the one started at the signal has settled (they write
    // the same files), raced against a cap so the exit stays bounded.
    let cap: NodeJS.Timeout | null = null;
    const capped = new Promise<void>((resolve) => {
      cap = setTimeout(resolve, this.flushTimeoutMs);
    });
    void Promise.race([this.earlyFlush.then(() => this.runFlush()), capped]).then(() => {
      if (cap) clearTimeout(cap);
      this.exit(0);
    });
  }

  /** Never rejects: a failed flush is logged and the stop carries on. */
  private async runFlush(): Promise<void> {
    if (!this.flush) return;
    try {
      await this.flush();
    } catch (e) {
      this.log(`[shutdown] flush failed: ${(e as Error).message}`);
    }
  }
}
