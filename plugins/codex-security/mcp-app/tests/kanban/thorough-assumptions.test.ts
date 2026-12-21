import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { runCodexTicket } from "../../src/kanban/codex-worker.ts";
import type {
  BoardConnection,
  OperationResults,
} from "../../src/kanban/index.ts";
import { challengeTask } from "../../src/kanban/thorough/board-plan.ts";
import {
  loadPlan,
  reconcile,
  stages,
  start,
} from "../../src/kanban/thorough/engine.ts";
import { Evidence } from "../../src/kanban/thorough/evidence.ts";
import { page } from "../../src/kanban/thorough/presentation.ts";
import {
  threat,
  discovery,
  challenge,
  validate,
  trace,
} from "../../src/kanban/thorough/schemas.ts";
import { thoroughRepo } from "./fixtures/thorough-repo.ts";

const pluginRoot = fileURLToPath(new URL("../../../", import.meta.url));
const path = "notes.js";
const lines = [
  'const notes = { 72: { owner: "Bea", text: "Private" } };',
  "// A session may read only its owner's notes.",
  "const read = id => notes[id].text;",
  "export const web = (session, id) => notes[id].owner === session.user ? read(id) : null;",
  "export const mobile = (session, id) => session.user ? read(id) : null;",
];
const source = lines.join("\n");
const sha256 = createHash("sha256").update(source).digest("hex");
const delivery = [{ startByte: 0, endByte: Buffer.byteLength(source), sha256 }];
const [, policy, operation, web, mobile] = lines.map((quote, i) => ({
  path,
  start: i + 1,
  end: i + 1,
  quote,
}));
const assessment = "The shared read relies on the caller to check ownership.";
const open = {
  at: operation,
  condition: "Callers may pass only IDs owned by the signed-in user.",
  consequence: "Reading another user's note would disclose its contents.",
  status: "open" as const,
  question: "Can mobile pass an ID that web would reject?",
};
const inline = {
  at: web,
  condition: "Web checks the owner before reading.",
  consequence: open.consequence,
  status: "supported" as const,
  reasoning: "An owner mismatch returns null without calling read.",
  evidence: [web],
};
const suspicion = {
  at: operation,
  title: "Mobile clients can read another user's note",
  hypothesis: "A signed-in user can supply an ID owned by someone else.",
  callerAndSink: "Mobile passes the supplied ID to the shared read.",
  counterevidence: "Web verifies ownership at its own call site.",
};
const counterexample = {
  status: "counterexample",
  reasoning: "mobile({user: 'Ari'}, 72) returns Bea's note.",
  evidence: [operation, mobile],
  suspicion,
};

// Check the schema actually sent to Codex. Local Ajv accepts open objects
// and optional fields that strict model output rejects, including nested ones.
function assertClosedObjects(value: unknown) {
  if (!value || typeof value !== "object") return;
  if ("type" in value && value.type === "object") {
    assert.ok(
      "properties" in value &&
        value.properties &&
        typeof value.properties === "object",
    );
    assert.ok(
      "additionalProperties" in value && value.additionalProperties === false,
    );
    assert.ok("required" in value && Array.isArray(value.required));
    assert.deepEqual(
      [...value.required].sort(),
      Object.keys(value.properties).sort(),
    );
  }
  assert.ok(!("oneOf" in value), "strict model output supports anyOf");
  for (const child of Object.values(value)) assertClosedObjects(child);
}

async function setup(t: TestContext) {
  const repo = await thoroughRepo(t, { [path]: source });
  let inv = await repo.snapshot();
  const [file] = inv.files;
  const { boardId } = await start(repo.c, inv, { runId: "caller-review" });
  const review = {
    path,
    blob: file.oid,
    sha256,
    assessment,
    ranges: [{ start: 1, end: lines.length, sha256, assessment }],
    functions: file.functions.map(({ id, start }) => ({
      id,
      quote: lines[start - 1].split(" => ")[1].slice(0, -1),
      assessment,
    })),
    suspicions: [],
    deferred: [],
  };
  const run = (stage: string, value: unknown) =>
    runCodexTicket({
      connection: repo.c,
      boardId,
      stage,
      worker: "worker-" + stage,
      workingDirectory: inv.workingDirectory,
      signal: t.signal,
      prepare: stages(inv, { pluginRoot })[stage],
      executor: {
        async review(req) {
          assert.equal(req.schema.type, "object");
          assert.ok(!("anyOf" in req.schema));
          assertClosedObjects(req.schema);
          if (stage === challenge)
            assert.ok(!req.prompt.includes(inline.reasoning));
          return {
            finalResponse: JSON.stringify(value),
            delivery: req.sourcePath ? delivery : undefined,
          };
        },
      },
    });
  await run(threat, { markdown: assessment, evidence: [policy] });
  const progress = (c = repo.c) => reconcile(c, inv, boardId);
  return {
    run,
    progress,
    review,
    repo,
    file,
    inv,
    async reopen() {
      await inv.dispose();
      repo.restart();
      inv = await repo.snapshot(await loadPlan(repo.c, boardId));
      return progress();
    },
  };
}

function omit(c: BoardConnection, ticketId: string): BoardConnection {
  return {
    ...c,
    async call(op, q, signal) {
      const result = await c.call(op, q, signal);
      if (op === "ticket-page") {
        const page = result as OperationResults["ticket-page"];
        page.tickets = page.tickets.filter((t) => t.id !== ticketId);
      }
      return result;
    },
  };
}
const paging = { offset: 0, limit: 10 };

test("an unanswered caller question survives full file coverage and a restart", async (t) => {
  const { run, progress, review, repo, reopen } = await setup(t);
  await run(discovery, { ...review, assumptions: [inline, open] });
  const pending = await progress();
  assert.deepEqual(pending.issues, []);
  assert.equal(pending.totals.reviewedFunctions, 3);
  assert.equal(pending.functionReviewComplete, true);
  assert.equal(pending.fileReviewComplete, true);
  assert.equal(pending.workflowComplete, false);
  assert.equal(pending.complete, false);
  assert.deepEqual(pending.candidates, []);

  const gaps = page(pending, { ...paging, view: "gaps" });
  assert.equal(gaps.challenges, 1); // The supported web check needed no ticket.
  const [question] = pending.challenges;
  assert.ok(question.ticketId);
  assert.equal(question.status, "pending");
  assert.deepEqual(gaps.items, [{ kind: "challenge", ...question }]);
  assert.deepEqual(await reopen(), pending);
  assert.equal(await run(validate, {}), undefined);

  await run(challenge, { challengeId: question.id, ...counterexample });
  const challenged = await progress();
  assert.deepEqual(challenged.issues, []);
  const [candidate] = challenged.candidates;
  assert.ok(candidate.ticketId);
  assert.equal(candidate.challengeId, question.id);
  assert.equal(challenged.challenges[0].candidateId, candidate.id);
  assert.equal(challenged.challenges[0].status, "counterexample");
  assert.equal(candidate.status, "unvalidated");
  assert.equal(challenged.complete, false);
  assert.deepEqual(page(challenged, { ...paging, view: "findings" }).items, []);

  const proof = {
    candidateId: candidate.id,
    counterevidence: suspicion.counterevidence,
    evidence: [policy, mobile, operation],
  };
  await run(validate, {
    ...proof,
    status: "validated",
    reasoning: "Neither mobile nor read checks ownership.",
  });
  assert.equal((await progress()).complete, false);
  await run(trace, {
    ...proof,
    status: "reportable",
    path: suspicion.callerAndSink,
    prerequisites: "An account and someone else's note ID.",
    impact: "Disclosure of private notes.",
    severity: "medium",
  });
  const final = await progress();
  assert.deepEqual(final.issues, []);
  assert.equal(final.complete, true);
  assert.equal(page(final, { ...paging, view: "findings" }).total, 1);
  assert.deepEqual(await reopen(), final);

  // Even with a previously complete board, losing either link in the chain
  // must make the gap visible and invalidate the finding on reconciliation.
  for (const id of [question.ticketId, candidate.ticketId]) {
    const broken = await progress(omit(repo.c, id));
    assert.equal(broken.complete, false);
    assert.ok(page(broken, { ...paging, view: "gaps" }).total > 0);
    assert.equal(page(broken, { ...paging, view: "findings" }).total, 0);
  }

  const board_id = final.boardId;
  const { ticket } = await repo.c.call("show", {
    board_id,
    ticket_id: question.ticketId,
  });
  const { assignment, title, dependencies } = ticket;
  await repo.c.call("create", {
    board_id,
    request_id: "duplicate",
    ticket: { assignment, title, dependencies, stage: challenge },
  });
  const duplicate = await progress();
  assert.equal(duplicate.fileReviewComplete, true);
  assert.equal(duplicate.complete, false);
  assert.equal(duplicate.challenges[0].status, "invalid");
  assert.deepEqual(duplicate.candidates, []);
});

for (const status of ["supported", "deferred"] as const) {
  test(`a challenge marked ${status} produces no finding`, async (t) => {
    const { run, progress, review, reopen } = await setup(t);
    const question = {
      ...open,
      at: web,
      condition: inline.condition,
      question: "Does web enforce the owner check?",
    };
    await run(discovery, { ...review, assumptions: [question] });
    const [{ id }] = (await progress()).challenges;
    const resolved = status === "supported";
    const reasoning = resolved
      ? inline.reasoning
      : "The review budget expired before I checked the caller.";
    await run(challenge, {
      challengeId: id,
      status,
      reasoning,
      evidence: resolved ? [web] : [],
      suspicion: null,
    });
    const after = await reopen();
    assert.deepEqual(after.issues, []);
    assert.equal(after.fileReviewComplete, true);
    assert.equal(after.complete, resolved);
    assert.deepEqual(after.candidates, []);
    assert.equal(after.challenges[0].status, status);
    const gaps = page(after, { ...paging, view: "gaps" });
    assert.equal(gaps.total, resolved ? 0 : 1);
    assert.equal(gaps.unresolvedChallenges, gaps.total);
  });
}

test("neither inline nor independently resolved assumptions can use invented evidence", async (t) => {
  const { file, review, inv } = await setup(t);
  const ev = new Evidence(inv);
  const forged = { ...mobile, quote: "checkOwnership(session)" };
  const report = { ...review, delivery };
  await ev.review(file, { ...report, assumptions: [inline, open] });
  for (const assumptions of [
    undefined, // A pre-upgrade response on a new board.
    [open, open],
    [{ ...open, at: forged }],
    [{ ...open, question: "" }],
    [{ ...inline, evidence: [] }],
    [{ ...inline, evidence: [forged] }],
  ])
    await assert.rejects(ev.review(file, { ...report, assumptions }));

  // A partial review may raise a question about an operation it actually read.
  const partial = {
    ...report,
    ranges: [],
    functions: [],
    assumptions: [open],
    deferred: ["Caller review unfinished."],
  };
  await ev.review(file, partial);
  await assert.rejects(
    ev.review(file, { ...partial, delivery: [] }),
    /read all pages/,
  );

  const task = challengeTask(inv, file.key, open);
  const sibling = challengeTask(inv, file.key, { ...open, at: web });
  const decision = { challengeId: task.id, ...counterexample };
  await ev.challenge(task, decision);
  for (const patch of [
    { challengeId: sibling.id },
    { evidence: [] },
    { evidence: [forged] },
    { suspicion: null },
    { suspicion: { ...suspicion, at: web } }, // True quote, different operation.
    { status: "supported" },
    { status: "deferred" },
    { status: "supported", suspicion: null, evidence: [] },
  ])
    await assert.rejects(ev.challenge(task, { ...decision, ...patch }));
});

test("a held challenge remains a visible gap after all file reviews finish", async (t) => {
  const { run, progress, review, reopen } = await setup(t);
  await run(discovery, { ...review, assumptions: [open] });
  const [{ id }] = (await progress()).challenges;
  const unproven = { challengeId: id, ...counterexample, evidence: [] };
  for (let attempt = 0; attempt < 2; attempt++)
    await assert.rejects(run(challenge, unproven), /requires source evidence/);
  const after = await reopen();
  assert.equal(after.fileReviewComplete, true);
  assert.equal(after.complete, false);
  assert.deepEqual(after.candidates, []);
  const [held] = after.challenges;
  assert.equal(held.status, "held");
  assert.equal(held.reason, "Needs attention");
  assert.deepEqual(page(after, { ...paging, view: "gaps" }).items, [
    { kind: "challenge", ...held },
  ]);
});
