import { test } from "node:test";
import { doesNotMatch, equal, match, ok } from "node:assert/strict";
import {
  challenge,
  discovery,
  findings,
  stagesFor,
  trace,
} from "../../src/kanban/thorough/schemas.ts";
import {
  auditAssignment,
  auditHeader,
  auditReport,
} from "../../src/kanban/ui/audit.ts";
const legacyPlan = {
  version: 1 as const,
  evidencePolicy: "source-delivery-v1" as const,
  repo: "/target",
  commit: "a".repeat(40),
  tree: "b".repeat(40),
  scope: [],
  fileCount: 160_001,
  digest: "c".repeat(64),
};
const boardFor = (plan: Parameters<typeof stagesFor>[0]) => ({
  name: "Audit",
  id: "d".repeat(32),
  stages: stagesFor(plan),
  prompt: JSON.stringify({
    kind: "codex-security-thorough",
    runId: "one",
    plan,
  }),
});
const board = boardFor({ ...legacyPlan, assumptionPolicy: "challenge-v1" });
const legacy = boardFor(legacyPlan);

test("board shows the denominator and links directly to the backlog and findings", () => {
  const html = auditHeader(
    board,
    new Map([
      [discovery, 159_978],
      [challenge, 2],
      [findings, 1],
    ]),
  )!.toString();
  ok(html.includes("160,001 files in scope"));
  ok(html.includes("159,978</strong> Awaiting file review"));
  ok(html.includes('?stage=Findings"><strong>1</strong> Findings'));
  ok(
    html.includes(
      '?stage=Assumption%20challenge"><strong>2</strong> Awaiting assumption review',
    ),
  );
  const oldHeader = auditHeader(legacy, new Map())!.toString();
  ok(
    oldHeader.includes("160,001 files in scope") &&
      !oldHeader.includes("Awaiting assumption review"),
  );
  ok(!auditHeader({ ...board, stages: legacy.stages }, new Map()));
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

const at = {
  path: "labels.mjs",
  start: 2,
  end: 2,
  quote: "code: order.pickupCode",
};
const assumption = {
  at,
  condition: "Callers check ownership.",
  consequence: "Another customer receives the code.",
};
const open = {
  ...assumption,
  status: "open",
  question: "Does every caller check <owner>?",
};
const evidence = [
  { ...at, path: "desk.mjs", quote: "order.customer !== session.customer" },
];
const supported = {
  ...assumption,
  status: "supported",
  evidence,
  reasoning: "Only the owner reaches the label printer.",
};
const suspicion = {
  at: { ...at, path: "kiosk.mjs", quote: "return pickupLabel(order)" },
  title: "Kiosk leaks pickup codes",
  hypothesis: "A kiosk customer can read another order.",
  callerAndSink: "The kiosk passes a customer-chosen order to the printer.",
  counterevidence: "The desk checks ownership.",
};
const report = (stage: string, body: unknown) => ({
  revision: 2,
  text: JSON.stringify({ stage, body, input: "review", assignment: "one" }),
});
// Exclude the original JSON so it cannot satisfy assertions about rendered evidence.
function beforeRaw(rendered: ReturnType<typeof auditReport>) {
  ok(rendered);
  const parts = rendered
    .toString()
    .split(/<summary>(?:Receipt|Assignment) JSON<\/summary>/);
  ok(parts[1]);
  return parts[0];
}

test("file review distinguishes evidence, follow-up questions and no reported assumptions", () => {
  const file = (assumptions?: unknown[]) =>
    report(discovery, {
      path: at.path,
      blob: legacyPlan.tree,
      sha256: legacyPlan.digest,
      assessment: "Returns the pickup code.",
      delivery: [],
      ranges: [],
      functions: [],
      suspicions: [],
      deferred: [],
      assumptions,
    });
  const html = beforeRaw(auditReport(board, file([supported, open])));
  ok(html.includes("Supported · " + assumption.condition));
  ok(html.includes(supported.reasoning) && html.includes(evidence[0].quote));
  match(html, /Follow-up requested · Does every caller check &lt;owner&gt;/);
  doesNotMatch(html, /<owner>/);
  ok(html.includes('href="?tab=relationships"'));
  match(beforeRaw(auditReport(board, file([]))), /no security assumptions/);
  const original = beforeRaw(auditReport(legacy, file()));
  match(original, /Returns the pickup code/);
  doesNotMatch(original, /assumption/i);
  ok(!auditReport(board, file()));
});

test("a challenge with no report shows its question and links back to the file review", () => {
  const ticket = {
    board_id: board.id,
    id: "child",
    parent: "file",
    title: "Ownership",
    revision: 1,
    closed: false,
    stage: challenge,
    status: "open",
    assignment: JSON.stringify({
      plan: legacyPlan.digest,
      key: "file",
      id: "c",
      kind: "challenge",
      assumption: open,
    }),
  };
  const html = beforeRaw(auditAssignment(board, ticket));
  ok(html.includes("Does every caller check &lt;owner&gt;?"));
  ok(
    html.includes(assumption.condition) &&
      html.includes(assumption.consequence),
  );
  ok(html.includes(at.path) && html.includes(at.quote));
  match(html, /href="[^"]+\/tickets\/file"/);
  const hiddenParent = auditAssignment(board, { ...ticket, parent: undefined });
  doesNotMatch(beforeRaw(hiddenParent), /\/tickets\/file/);
});

test("challenge verdicts explain what answered the question or what's still missing", () => {
  const results = [
    [
      "supported",
      "Evidence supports the assumption",
      supported.reasoning,
      evidence,
    ],
    [
      "deferred",
      "Question still unresolved",
      "The kiosk caller is outside the scan scope.",
      [],
    ],
    [
      "counterexample",
      "Counterexample found",
      "The kiosk never compares the owner.",
      [suspicion.at],
    ],
  ] as const;
  for (const [status, label, reasoning, anchors] of results) {
    const counterexample = status === "counterexample";
    const answer = report(challenge, {
      challengeId: "c",
      status,
      reasoning,
      evidence: anchors,
      suspicion: counterexample ? suspicion : null,
    });
    const html = beforeRaw(auditReport(board, answer));
    ok(html.includes(label) && html.includes(reasoning));
    for (const anchor of anchors)
      ok(html.includes(anchor.path) && html.includes(anchor.quote));
    equal(html.includes("through validation"), counterexample);
    if (counterexample) ok(html.includes(suspicion.counterevidence));
  }
});
