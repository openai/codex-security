import { test } from "node:test";
import { ok } from "node:assert/strict";
import {
  boardStages,
  discovery,
  findings,
  trace,
} from "../../src/kanban/thorough/schemas.ts";
import { auditHeader, auditReport } from "../../src/kanban/ui/audit.ts";
const plan = {
  version: 1,
  evidencePolicy: "source-delivery-v1",
  repo: "/target",
  commit: "a".repeat(40),
  tree: "b".repeat(40),
  scope: [],
  fileCount: 160_001,
  digest: "c".repeat(64),
};
const board = {
  name: "Audit",
  id: "d".repeat(32),
  stages: boardStages,
  prompt: JSON.stringify({
    kind: "codex-security-thorough",
    runId: "one",
    plan,
  }),
};

test("board shows the denominator and links directly to the backlog and findings", () => {
  const html = auditHeader(
    board,
    new Map([
      [discovery, 159_978],
      [findings, 1],
    ]),
  )!.toString();
  ok(html.includes("160,001 files in scope"));
  ok(html.includes("159,978</strong> Awaiting file review"));
  ok(html.includes('?stage=Findings"><strong>1</strong> Findings'));
  ok(!auditHeader({ ...board, prompt: "Review the evidence." }, new Map()));
});
test("finding opens on severity and impact, renders source literally, and retains its receipt", () => {
  const text = JSON.stringify({
    stage: trace,
    input: "review",
    assignment: "one",
    body: {
      candidateId: "c",
      status: "reportable",
      severity: "medium",
      impact: "Leaks the code",
      prerequisites: "An account",
      path: "Direct request",
      counterevidence: "Desk checks ownership.",
      evidence: [
        {
          path: "server.js",
          start: 2,
          end: 4,
          quote: "<script>example</script>",
        },
      ],
    },
  });
  const html = auditReport(board, { text, revision: 3 })!.toString();
  const fold = html.indexOf("<details");
  ok(html.indexOf("medium severity") < fold);
  ok(html.indexOf("Leaks the code") < fold);
  ok(
    html.includes("Lines 2–4") &&
      html.includes("&lt;script&gt;") &&
      !html.includes("<script>"),
  );
  ok(html.slice(fold).includes("Receipt JSON"));
});
