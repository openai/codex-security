import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import {
  runCodexTicket,
  type CodexTicketOptions,
} from "../../src/kanban/codex-worker.ts";
import { KanbanError, newId, openLocalBoard } from "../../src/kanban/index.ts";
import type { StructuredReviewRequest } from "../../src/kanban/review-executor.ts";

const evidence = { path: "src/invoice.ts", line: 12 };
const receipt = {
  threadId: "review-thread",
  turnId: "review-turn",
  usage: { total_tokens: 15 },
};
const response = { finalResponse: JSON.stringify(evidence), ...receipt };
const schema = {
  type: "object",
  properties: { path: { type: "string" }, line: { type: "integer" } },
  required: ["path", "line"],
  additionalProperties: false,
};

async function fixture(
  t: TestContext,
  { confidential = false, verifier = "" } = {},
) {
  const dataDir = await mkdtemp(join(tmpdir(), "board-review-"));
  const db = openLocalBoard({ dataDir });
  t.after(async () => {
    db.close();
    await rm(dataDir, { recursive: true, force: true });
  });
  const { id: boardId } = await db.call("board-save", {
    request_id: newId(),
    board: {
      name: "Audit",
      stages: [
        { name: "read", prompt: "Locate the check", confidential },
        { name: "validate", prompt: "Confirm the check", verifier },
        { name: "done", final: true },
      ],
    },
  });
  assert.ok(boardId);
  const ticket = await db.call("create", {
    board_id: boardId,
    request_id: newId(),
    ticket: {
      stage: "read",
      title: "Invoice ownership",
      assignment: evidence.path,
    },
  });
  const dispose = t.mock.fn(async () => {});
  const accept = t.mock.fn((result: unknown) => {
    assert.deepEqual(
      result,
      evidence,
      "evidence must identify the assigned line",
    );
    return { text: JSON.stringify(result), stage: "done" };
  });
  const review = t.mock.fn(
    async (_request: StructuredReviewRequest) => response,
  );
  const options: CodexTicketOptions = {
    connection: { ...db },
    boardId,
    stage: "read",
    worker: "codex",
    workingDirectory: dataDir,
    executor: { review },
    signal: t.signal,
    prepare(claim) {
      return { prompt: claim.ticket.assignment, schema, accept, dispose };
    },
  };
  const show = () =>
    db.call("show", { board_id: boardId, ticket_id: ticket.id });
  return { db, options, show, dispose, accept, review };
}

test("lost claim and Finish responses replay without rerunning Codex or duplicating evidence", async (t) => {
  const { db, options, show, review, dispose } = await fixture(t);
  const lost = new Set(["claim", "finish"]);
  options.connection.call = async (op, request, signal) => {
    if (op === "claim")
      assert.ok(
        typeof request === "object" &&
          "isolated" in request &&
          request.isolated === false,
      );
    const result = await db.call(op, request, signal);
    if (lost.delete(op)) throw new KanbanError(502, "lost response");
    return result;
  };
  assert.equal((await runCodexTicket(options))?.ticket.closed, true);
  assert.equal(await runCodexTicket(options), undefined);
  assert.equal(lost.size, 0);
  assert.equal(dispose.mock.callCount(), 1);
  assert.equal(review.mock.callCount(), 1);
  const { activity, ticket } = await show();
  const turn = activity?.find((item) => item.kind === "codex-turn");
  assert.ok(turn);
  assert.deepEqual(JSON.parse(turn.text), receipt);
  const [{ signal: _, ...launch }] = review.mock.calls[0].arguments;
  assert.deepEqual(launch, {
    prompt: evidence.path,
    schema,
    attemptId: turn.claim_id,
    workingDirectory: options.workingDirectory,
  });
  assert.deepEqual(
    ticket.reports?.map((r) => JSON.parse(r.text)),
    [evidence],
  );
});

for (const [finalResponse, error] of [
  ["unstructured", SyntaxError],
  ['{"path":"src/invoice.ts"}', /must have required property 'line'/],
  ['{"path":"other.ts","line":12}', /evidence must identify the assigned line/],
] as const) {
  test(
    "invalid response cannot complete a ticket: " + finalResponse,
    async (t) => {
      const { options, show, dispose } = await fixture(t);
      await assert.rejects(
        runCodexTicket({
          ...options,
          executor: { review: async () => ({ finalResponse }) },
        }),
        error,
      );
      const { ticket } = await show();
      assert.equal(ticket.failures, 1);
      assert.equal(ticket.reports, undefined);
      assert.equal(dispose.mock.callCount(), 1);
      assert.equal((await runCodexTicket(options))?.ticket.closed, true);
    },
  );
}

test("cancellation releases the lease without crediting late evidence or charging a failure", async (t) => {
  const { options, show, accept } = await fixture(t);
  const controller = new AbortController();
  const reason = new Error("paused");
  await assert.rejects(
    runCodexTicket({
      ...options,
      signal: controller.signal,
      executor: {
        review: async ({ signal }) => {
          controller.abort(reason);
          assert.equal(signal.reason, reason);
          return response;
        },
      },
    }),
    reason,
  );
  const { ticket } = await show();
  assert.equal(ticket.failures, undefined);
  assert.equal(ticket.hold, undefined);
  assert.equal(accept.mock.callCount(), 0);
  assert.equal((await runCodexTicket(options))?.ticket.closed, true);
});

for (const [op, commit] of [
  ["claim", true],
  ["finish", false],
  ["finish", true],
] as const) {
  test(`pause settles lost ${op} response (committed=${commit})`, async (t) => {
    const { db, options, show } = await fixture(t);
    const cancel = new AbortController(),
      reason = new Error("pause requested");
    options.connection.call = async (operation, body, signal) => {
      if (operation === op) {
        if (commit) await db.call(operation, body, signal);
        cancel.abort(reason);
        throw new KanbanError(502, "connection lost");
      }
      return db.call(operation, body, signal);
    };
    await assert.rejects(
      runCodexTicket({ ...options, signal: cancel.signal }),
      reason,
    );
    const { ticket } = await show();
    assert.equal(ticket.failures, undefined);
    assert.equal(ticket.claim_id, undefined);
    const published = op === "finish" && commit;
    assert.equal(ticket.closed, published);
    assert.equal(ticket.reports?.length ?? 0, published ? 1 : 0);
    assert.equal(
      Boolean(await runCodexTicket({ ...options, connection: db })),
      !published,
    );
  });
}

for (const loss of ["operator stop", "stalled renewal"] as const) {
  test(
    loss + " aborts the model turn and rejects its late result",
    { timeout: 10_000 },
    async (t) => {
      const { db, options, show, accept } = await fixture(t);
      let renewals = 0;
      options.connection.call = async (op, body, signal) => {
        if (op === "renew" && ++renewals === 2) {
          if (loss === "operator stop") await db.call("stop", body);
          else {
            assert.ok(signal);
            await new Promise((resolve) =>
              signal.addEventListener("abort", resolve, { once: true }),
            );
          }
        }
        const result = await db.call(op, body, signal);
        // Advertise a short lease to exercise heartbeat loss on the real store.
        if ("deadline" in result)
          result.deadline = new Date(Date.now() + 1_000).toISOString();
        return result;
      };
      options.executor = {
        review: async ({ signal }) => {
          await new Promise((resolve) =>
            signal.addEventListener("abort", resolve, { once: true }),
          );
          return response;
        },
      };
      await assert.rejects(
        runCodexTicket(options),
        loss === "operator stop" ? /claim is stopped/ : /lease expired/,
      );
      assert.equal(renewals, 2);
      assert.equal(accept.mock.callCount(), 0);
      assert.equal((await show()).ticket.reports, undefined);
    },
  );
}

test("ordinary workers cannot claim a confidential board", async (t) => {
  const { options, show, review } = await fixture(t, { confidential: true });
  await assert.rejects(runCodexTicket(options), { status: 412 });
  assert.equal(review.mock.callCount(), 0);
  assert.equal((await show()).ticket.claim_id, undefined);
});

test("a policy refusal holds the ticket for review", async (t) => {
  const { options, show } = await fixture(t);
  const refusal = new Error("worker permission profile is unavailable");
  options.executor = {
    review: async () => {
      throw refusal;
    },
    isNonRetryable: (e) => e === refusal,
  };
  await assert.rejects(runCodexTicket(options), refusal);
  assert.equal((await show()).ticket.hold, "Needs attention");
  assert.equal(await runCodexTicket(options), undefined);
});

test("proposed children cannot bypass a stage verifier", async (t) => {
  const { options, show } = await fixture(t, {
    verifier: "Require a reproduction",
  });
  options.prepare = () => ({
    prompt: "Check",
    schema,
    accept: () => ({
      stage: "done",
      text: "Read",
      prepared: [
        {
          stage: "validate",
          title: "Verify",
          assignment: "missing reproduction",
        },
      ],
    }),
  });
  await assert.rejects(
    runCodexTicket(options),
    /requires|requiring a proposal verifier/,
  );
  const { children, ticket } = await show();
  assert.equal(children, undefined);
  assert.equal(ticket.reports, undefined);
});
