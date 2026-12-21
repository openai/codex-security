import { setImmediate } from "node:timers/promises";
import { isDeepStrictEqual } from "node:util";
import type { z } from "zod";
import type { BoardConnection } from "../index.ts";
import type { Board, Proposal, Ticket } from "../types.ts";
import type { Entry, Inventory } from "./contracts.ts";
import { digest } from "./inventory.ts";
import {
  boardPrompt,
  stagesFor,
  discovery,
  done,
  receipt,
  task,
  threat,
  unsupported,
} from "./schemas.ts";
import type {
  Assumption,
  deferred,
  findings,
  openAssumption,
  suspicion,
} from "./schemas.ts";

export function readPlan(b: Board, inv?: Inventory) {
  const { plan } = boardPrompt.parse(JSON.parse(b.prompt ?? "null"));
  if (b.revision !== 1 || !isDeepStrictEqual(b.stages, stagesFor(plan)))
    throw Error("Expected an unmodified Thorough audit board.");
  // Compare the entire plan. The digest alone could be transplanted.
  if (inv && !isDeepStrictEqual(plan, inv.plan))
    throw Error("Audit and source inventory differ.");
  return plan;
}
export async function loadPlan(
  c: BoardConnection,
  boardId: string,
  signal?: AbortSignal,
) {
  return readPlan(await c.call("board", { board_id: boardId }, signal));
}

export function readTask(
  inv: Inventory,
  { assignment }: Pick<Ticket, "assignment">,
) {
  const result = task.parse(JSON.parse(assignment));
  if (result.plan !== inv.plan.digest)
    throw Error("Assignment belongs to another audit plan.");
  return result;
}
export const fileAssignment = (inv: Inventory, e: Entry) =>
  JSON.stringify({
    plan: inv.plan.digest,
    kind: "file",
    key: e.key,
    path: e.path,
    blob: e.oid,
    unsupported: e.unsupported,
  });
export function challengeTask(
  inv: Inventory,
  key: string,
  assumption: z.infer<typeof openAssumption>,
) {
  return {
    plan: inv.plan.digest,
    kind: "challenge" as const,
    id: digest([inv.plan.digest, key, assumption]),
    key,
    assumption,
  };
}
export function candidate(
  inv: Inventory,
  key: string,
  value: z.infer<typeof suspicion>,
  challengeId?: string,
) {
  const id = digest([
    inv.plan.digest,
    key,
    value,
    ...(challengeId ? [challengeId] : []),
  ]);
  return {
    plan: inv.plan.digest,
    kind: "candidate" as const,
    id,
    key,
    suspicion: value,
    ...(challengeId && { challengeId }),
  };
}

export function openQuestions(
  inv: Inventory,
  key: string,
  assumptions: Assumption[] = [],
) {
  return assumptions
    .filter((a) => a.status === "open")
    .map((a) => challengeTask(inv, key, a));
}

export async function start(
  c: BoardConnection,
  inv: Inventory,
  opts: { runId: string; signal?: AbortSignal },
) {
  const { runId, signal } = opts;
  const prompt = boardPrompt.parse({
    kind: "codex-security-thorough",
    runId,
    plan: inv.plan,
  });
  const b = await c.call(
    "board-save",
    {
      request_id: digest(["thorough", runId]),
      board: {
        name: "Security review of " + inv.plan.commit.slice(0, 12),
        prompt: JSON.stringify(prompt),
        stages: stagesFor(inv.plan),
      },
    },
    signal,
  );
  if (!b.id) throw Error("No board ID returned.");
  const boardId = b.id;
  await seed(c, inv, boardId, signal);
  return { boardId };
}

export async function seed(
  c: BoardConnection,
  inv: Inventory,
  boardId: string,
  signal?: AbortSignal,
) {
  const board_id = boardId;
  readPlan(await c.call("board", { board_id }, signal), inv);
  const gate = await c.call(
    "create",
    {
      board_id,
      request_id: digest([boardId, "model"]),
      ticket: {
        stage: threat,
        title: "Map trust boundaries",
        assignment: JSON.stringify({ plan: inv.plan.digest, kind: "model" }),
      },
    },
    signal,
  );
  // Stable batch boundaries are part of version 1. After a lost reply the
  // store returns the original receipts without retriggering reviewed work.
  for (let i = 0; i < inv.files.length; i += 500) {
    await setImmediate();
    signal?.throwIfAborted();
    const tickets: Proposal[] = inv.files.slice(i, i + 500).map((e) => ({
      stage: e.unsupported ? unsupported : discovery,
      title: e.path.trim() ? e.path : JSON.stringify(e.path),
      assignment: fileAssignment(inv, e),
      dependencies: e.unsupported ? undefined : [gate.id],
    }));
    await c.call(
      "create-batch",
      { board_id, request_id: digest([boardId, "files", i]), tickets },
      signal,
    );
  }
}

export function publish(
  stage: string,
  ticket: Ticket,
  input: string,
  body: unknown,
) {
  return JSON.stringify({
    stage,
    assignment: digest(ticket.assignment),
    input,
    body,
  });
}
export function reports(t: Ticket, n: number) {
  const list = t.reports ?? [];
  if (list.length !== n) throw Error("Missing or unexpected stage receipts.");
  return list.map((r) => receipt.parse(JSON.parse(r.text)));
}
export function body(
  r: ReturnType<typeof reports>[number],
  stage: string,
  t: Ticket,
  input: string,
) {
  if (
    r.stage !== stage ||
    r.assignment !== digest(t.assignment) ||
    r.input !== input
  )
    throw Error(
      "Evidence does not match the current assignment and dependencies.",
    );
  return r.body;
}
export function closingHash(
  t: Ticket,
  column: typeof deferred | typeof findings | typeof done = done,
) {
  const final = t.reports?.at(-1);
  if (!t.closed || !final || final.revision !== t.revision)
    throw Error("Expected a closing report on the current revision.");
  if (t.stage !== column)
    throw Error("Report disposition requires the " + column + " column.");
  return digest(final.text);
}
export function parents(t: Ticket, ...ids: string[]) {
  const deps = t.dependencies ?? [];
  if (deps.length !== ids.length || !ids.every((id) => deps.includes(id)))
    throw Error("Ticket dependencies changed.");
}
