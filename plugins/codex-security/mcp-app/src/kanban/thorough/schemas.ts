/** Wire formats shared by the coordinator, worker and board UI. */
import { z } from "zod";

export const oid = z.string().regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/);
export const planSchema = z.strictObject({
  version: z.literal(1),
  evidencePolicy: z.literal("source-delivery-v1"),
  assumptionPolicy: z.literal("challenge-v1").optional(),
  repo: z.string(),
  commit: oid,
  tree: oid,
  scope: z.array(z.string()),
  userContext: z.string().optional(),
  fileCount: z.number().int().nonnegative(),
  digest: z.string().regex(/^[a-f0-9]{64}$/),
});

export const threat = "Threat model",
  discovery = "Source review",
  challenge = "Assumption challenge",
  validate = "Validation",
  trace = "Attack path",
  done = "Done",
  findings = "Findings",
  deferred = "Deferred",
  unsupported = "Unsupported";

export const decisionColumn = {
  validated: trace,
  dismissed: done,
  deferred,
  reportable: findings,
} as const;
export const fileColumn = (review: { deferred: string[] }) =>
  review.deferred.length ? deferred : done;

export const boardStages = [
  { name: threat, prompt: "Map trust boundaries at the pinned commit." },
  {
    name: discovery,
    prompt:
      "Review the assigned source and record function and range evidence.",
  },
  {
    name: challenge,
    prompt: "Try to falsify the condition at the cited operation.",
  },
  {
    name: validate,
    prompt: "Test the candidate against its strongest counterevidence.",
  },
  { name: trace, prompt: "Trace attacker reachability, impact and severity." },
  { name: findings, final: true },
  { name: done, final: true },
  { name: deferred, final: true },
  { name: unsupported, final: true },
];
const legacyStages = boardStages.filter((s) => s.name !== challenge);
export const stagesFor = (plan: z.infer<typeof planSchema>) =>
  plan.assumptionPolicy ? boardStages : legacyStages;

export const boardPrompt = z.strictObject({
  kind: z.literal("codex-security-thorough"),
  runId: z.string().regex(/\S/),
  plan: planSchema,
});

const text = z.string().regex(/\S/);
const line = z.number().int().positive();
const anchor = z.strictObject({
  path: z.string().min(1),
  start: line,
  end: line,
  quote: text,
});
export const evidence = z.array(anchor);
const assumptionFields = {
  at: anchor,
  condition: text.describe("What must already be true at this operation?"),
  consequence: text.describe("What could go wrong if this condition fails?"),
};
export const openAssumption = z.strictObject({
  ...assumptionFields,
  status: z.literal("open"),
  question: text,
});
const supportedAssumption = z.strictObject({
  ...assumptionFields,
  status: z.literal("supported"),
  reasoning: text,
  evidence: evidence.min(1),
});
export const suspicion = z.strictObject({
  title: text,
  hypothesis: text,
  at: anchor,
  callerAndSink: text,
  counterevidence: text,
});
const sha = z.string().regex(/^[a-f0-9]{64}$/);
export const model = z.strictObject({ markdown: text, evidence });
export const review = z.strictObject({
  path: z.string().min(1),
  blob: text,
  sha256: sha,
  assessment: text,
  ranges: z.array(
    z.strictObject({ start: line, end: line, sha256: sha, assessment: text }),
  ),
  functions: z.array(
    z.strictObject({ id: text, quote: text, assessment: text }),
  ),
  suspicions: z.array(suspicion),
  deferred: z
    .array(text)
    .describe(
      "Identify any parts of the assigned file whose review you could not finish, and why. Return [] when you finished reviewing the file. Put missing-caller or exploitability questions in suspicions for validation.",
    ),
});
export const validation = z.strictObject({
  candidateId: text,
  status: z.enum(["validated", "dismissed", "deferred"]),
  reasoning: text,
  counterevidence: text,
  evidence,
});

// Added by the host, outside the model's output schema. Preserve the observed
// pages in the receipt so reopening a board performs the same checks.
const byte = z.number().int().nonnegative();
export const delivery = z.array(
  z.strictObject({ startByte: byte, endByte: byte, sha256: sha }),
);
export const discoveryReceipt = review.extend({ delivery });
export const assumptionReview = review.extend({
  assumptions: z.array(z.union([supportedAssumption, openAssumption])),
});
export const assumptionDiscoveryReceipt = assumptionReview.extend({ delivery });
export type Assumption = z.infer<
  typeof assumptionReview
>["assumptions"][number];

export const challengeDecision = z.strictObject({
  challengeId: text,
  status: z.enum(["supported", "counterexample", "deferred"]),
  reasoning: text,
  evidence,
  suspicion: suspicion.nullable(),
});
export const challengeColumn = {
  supported: done,
  counterexample: done,
  deferred,
} as const;

export const attack = z.strictObject({
  candidateId: text,
  status: z.enum(["reportable", "dismissed", "deferred"]),
  path: text,
  prerequisites: text,
  impact: text,
  counterevidence: text,
  evidence,
  severity: z.enum(["low", "medium", "high", "critical"]).nullable(),
});

const base = { plan: z.string() };
export const task = z.discriminatedUnion("kind", [
  z.strictObject({ ...base, kind: z.literal("model") }),
  z.strictObject({
    ...base,
    kind: z.literal("file"),
    key: z.string(),
    path: z.string(),
    blob: z.string(),
    unsupported: z.string().optional(),
  }),
  z.strictObject({
    ...base,
    kind: z.literal("challenge"),
    id: text,
    key: text,
    assumption: openAssumption,
  }),
  z.strictObject({
    ...base,
    kind: z.literal("candidate"),
    challengeId: text.optional(),
    id: z.string(),
    key: z.string(),
    suspicion,
  }),
]);

export const receipt = z.strictObject({
  stage: z.string(),
  assignment: z.string(),
  input: z.string(),
  body: z.unknown(),
});
