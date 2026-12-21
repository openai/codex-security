import { setTimeout as sleep } from "node:timers/promises";
import type { Client } from "../client.ts";
import {
  KanbanError,
  newId,
  type Claim,
  type OperationResults,
  type RequestBody,
  type Request,
  type RunProgress,
} from "../types.ts";
import type { Isolation } from "./isolation.ts";
import type { WorkerOptions } from "./options.ts";
import type { ProcessClock } from "./progress.ts";
import type { Supervisor } from "./supervisor.ts";

export type Runtime = {
  client: Client;
  opts: WorkerOptions;
  supervisor: Supervisor;
  isolation?: Isolation;
};

type ClaimRuntime = {
  client: {
    call<K extends keyof OperationResults>(
      op: K,
      request: RequestBody,
      signal?: AbortSignal,
    ): Promise<OperationResults[K]>;
  };
  opts: { poll: number };
};

// Keep the request ID stable on ambiguous failures. Transfer errors originating
// from the filesystem or digest verifier are permanent.
export async function retry<T>(
  runtime: ClaimRuntime,
  signal: AbortSignal,
  send: () => Promise<T>,
  transfer = false,
): Promise<T> {
  for (;;) {
    signal.throwIfAborted();
    try {
      return await send();
    } catch (e) {
      signal.throwIfAborted();
      if (e instanceof KanbanError) {
        if (e.status < 500 && ![408, 429].includes(e.status)) throw e;
      } else if (
        transfer &&
        !(e instanceof TypeError && e.cause) &&
        !(e instanceof Error && ["AbortError", "TimeoutError"].includes(e.name))
      )
        throw e;
      await delay(runtime.opts.poll, signal);
    }
  }
}

export async function delay(ms: number, signal: AbortSignal) {
  do {
    const part = Math.min(ms, 2 ** 31 - 1);
    await sleep(part, undefined, { signal });
    ms -= part;
  } while (ms > 0);
}

export class ClaimSession<R extends ClaimRuntime> {
  readonly r: R;
  readonly claim: Claim;
  private readonly controller = new AbortController();
  readonly signal: AbortSignal;
  pending = false;
  committed = false;
  stale = false;
  generator?: ProcessClock;
  verifier?: ProcessClock;
  waiting = 0;

  constructor(runtime: R, claim: Claim, parent: AbortSignal) {
    this.r = runtime;
    this.claim = claim;
    this.signal = AbortSignal.any([parent, this.controller.signal]);
  }
  cancel(reason?: unknown) {
    this.controller.abort(reason);
  }
  revoke(reason: unknown) {
    this.stale = true;
    this.cancel(reason);
  }
  get abandoned() {
    return this.stale || this.committed || this.pending;
  }

  stage(name: string) {
    const stage = this.claim.board.stages.find((s) => s.name === name);
    if (!stage)
      throw new Error(
        "unknown stage " +
          JSON.stringify(name) +
          " in claimed board definition",
      );
    return stage;
  }
  request(fields: Request = {}): Request {
    return {
      ...fields,
      board_id: this.claim.board.id,
      ticket_id: this.claim.ticket.id,
      expected: this.claim.ticket.revision,
      claim_id: this.claim.id,
      request_id: newId(),
    };
  }
  call<K extends keyof OperationResults>(op: K, fields: Request) {
    const body = JSON.stringify(this.request(fields));
    return retry(this.r, this.signal, () =>
      this.r.client.call(op, body, this.signal),
    );
  }
  activity(kind: string, text: string) {
    return this.call("activity", { kind, text });
  }

  async finish(fields: Request) {
    this.signal.throwIfAborted();
    this.pending = true;
    try {
      const result = await this.call("finish", fields);
      this.committed = true;
      this.generator?.mark(this.generator.event);
      return result;
    } catch (e) {
      if (e instanceof KanbanError) {
        if (e.claim_state) this.revoke(e);
        else if ([401, 403].includes(e.status)) {
          this.cancel(e); // First send might have committed.
        } else if ([404, 409].includes(e.status) && !this.signal.aborted) {
          this.pending = false; // The server definitively rejected the mutation.
          await this.renewOnce().catch((error) => this.revoke(error));
        }
      }
      throw e;
    } finally {
      if (!this.signal.aborted) this.pending = false;
    }
  }

  progress(): RunProgress {
    const clock = this.verifier ?? this.generator;
    if (this.pending || this.committed)
      return { phase: "publishing", idle_ms: 0 };
    if (!this.verifier && this.waiting) return { phase: "working", idle_ms: 0 };
    if (!clock) return { phase: "setup", idle_ms: 0 };
    return {
      phase: this.verifier ? "verifying" : "generating",
      event: clock.event,
      idle_ms: clock.idle,
    };
  }

  renewOnce() {
    return retry(this.r, this.signal, () =>
      this.r.client.call(
        "renew",
        this.request({ progress: this.progress() }),
        this.signal,
      ),
    );
  }
  async renew({ stopAtDeadline = false } = {}) {
    let deadline = Date.parse(this.claim.deadline);
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      for (;;) {
        if (stopAtDeadline) {
          // A hung renew RPC cannot keep a native model turn alive after
          // the board is free to assign this ticket to someone else.
          const expired = () =>
            this.revoke(
              new Error("Board lease expired before renewal was confirmed."),
            );
          const remaining = deadline - Date.now();
          clearTimeout(timer);
          if (!(remaining > 0)) return expired();
          if (remaining <= 2 ** 31 - 1) timer = setTimeout(expired, remaining);
        }
        await delay(
          Math.max(50, Math.min(15_000, (deadline - Date.now()) / 3)),
          this.signal,
        );
        deadline = Date.parse((await this.renewOnce()).deadline);
      }
    } catch (e) {
      // After a lost Finish response, only "finished" permits replay.
      const replay =
        this.pending &&
        e instanceof KanbanError &&
        e.claim_state === "finished";
      if (!this.signal.aborted && !replay && !this.committed) this.revoke(e);
    } finally {
      clearTimeout(timer);
    }
  }
  async backoff(role: string, ms: number) {
    const note = role + " rate limited; retrying in " + ms + "ms";
    console.error("ticket %s: %s", this.claim.ticket.id, note);
    await this.activity("observation", note);
    await delay(ms, this.signal);
  }
}

export class Session extends ClaimSession<Runtime> {}
