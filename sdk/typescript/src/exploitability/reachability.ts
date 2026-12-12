import { text, digest } from "./schemas.js";
// One advisory can lead to different verdicts for different callers. The report
// puts assessed calls in uses and accounts for the remaining leads in coverage.
import { z } from "zod";
import { dependencyPremiseRefSchema } from "./analyzers/repository/review-queue.js";
import {
  dependencyGitCommitSchema,
  dependencyTargetSchema,
} from "./source-identity.js";
import {
  dependencyCitationRangeSchema,
  dependencyReceiptSelectionSchema,
  evidenceJsonValue,
} from "./evidence.js";

const lineReference = z.strictObject({
  path: z.string().min(1),
  line: z.number().int().positive(),
});

const condition = z
  .strictObject({
    label: z.string().trim().min(1),
    status: z.enum(["met", "unknown", "ruled_out"]),
    explanation: z.string().trim().min(1),
    citations: z.array(lineReference),
  })
  .refine(
    ({ status, citations }) => status === "unknown" || citations.length > 0,
    {
      path: ["citations"],
      message: "A met or ruled-out condition requires at least one cited line.",
    },
  );

// The sink is the operation under review. Each condition is a prerequisite
// from the advisory. Its citations point into this use's source excerpts.
const dependencyUseProofSchema = z.strictObject({
  sink: z
    .strictObject({
      function: text.describe(
        "Affected function or wrapper operation established for this use. Do not present an unresolved native target as established.",
      ),
      callSite: lineReference,
    })
    .optional(),
  conditions: z.array(condition),
});

export function assertDependencyUseProofCitations(
  proof: z.infer<typeof dependencyUseProofSchema>,
  evidence: readonly {
    path: string;
    startLine: number;
    endLine: number;
    commit?: string;
  }[],
  context = "this use",
): void {
  const refs: { path: string; line: number; commit?: string }[] =
    proof.conditions.flatMap(({ citations }) => citations);
  if (proof.sink) refs.push(proof.sink.callSite);
  for (const { path, line, commit } of refs) {
    if (
      !evidence.some(
        (cite) =>
          cite.path === path &&
          (commit === undefined || cite.commit === commit) &&
          cite.startLine <= line &&
          line <= cite.endLine,
      )
    )
      throw new Error(
        `Proof line ${path}:${line} is outside the citations for ${context}.`,
      );
  }
}

const verdict = z.enum([
  "exploitable",
  "potentially_exploitable",
  "ruled_out",
  "unknown",
]);
const inventoryFact = z.enum(["affected_copy", "running", "access"]);
const fact = z.enum([...inventoryFact.options, "affected_use"]);
const evidence = dependencyCitationRangeSchema.extend({
  path: z.string().min(1).describe("Repository-relative source path."),
  supports: z
    .array(fact)
    .describe(
      "Facts these lines establish for this use. affected_copy identifies the affected build, including local patches; affected_use shows the operation and its advisory prerequisites in this code. running requires an observation of this deployed revision. access requires observed evidence that the relevant caller can reach that deployment under the advisory's conditions. A desired deployment or route alone cannot establish either runtime fact. Use [] for other citations.",
    ),
});
// One caller's use of one dependency copy. An affected copy and an applicable
// call can be potentially_exploitable even when deployment is unknown.
export const dependencyUseSchema = z
  .strictObject({
    location: z
      .string()
      .min(1)
      .describe("Consumer, service or build that uses this dependency."),
    component: z
      .string()
      .min(1)
      .describe("Name of the dependency covered by the advisory."),
    version: z
      .string()
      .nullable()
      .describe(
        "Version selected for this use by a bound import, package, build, artifact or runtime record, including a package revision when verified. A matching runtime record can establish the loaded dependency's upstream version even when package revision and patch are unknown. A bound configured selection does not require a live observation. Keep an unbound version declaration in reason and use null here. Explain packaging and patches in reason.",
      ),
    verdict: verdict.describe(
      "potentially_exploitable requires a source-supported path to the applicable operation. If the version is unresolved, keep it null and name the missing evidence. Caller code, an API contract or integration tests can support ordinary transfers; state the assumptions. exploitable also requires the affected version, confirmation of the running revision and relevant caller access. Rule out a use when cited evidence disproves a condition necessary to every applicable trigger, even if the copy or version is unknown. Use unknown when a missing fact could change the conclusion.",
    ),
    deployment: z
      .enum(["confirmed", "configured", "unknown"])
      .describe(
        "Confirmed requires evidence that this use is running. Build or deployment configuration alone is configured.",
      ),
    reason: z.string().min(1),
    evidence: z
      .array(evidence)
      .min(1)
      .describe(
        "Cite the lines that tie the dependency to this use and support its version, deployment and verdict. Keep supporting build and package citations with the use they establish.",
      ),
    proof: dependencyUseProofSchema
      .optional()
      .describe(
        "The actual sink and advisory conditions for this use, checked against its own evidence. State each condition as met, unknown, or ruled_out with an explanation; do not infer statuses from the overall verdict. Every sink or condition reference must fall within this use's cited source ranges.",
      ),
  })
  .superRefine((use, context) => {
    if (!use.proof) return;
    try {
      assertDependencyUseProofCitations(use.proof, use.evidence);
    } catch (error) {
      context.addIssue({
        code: "custom",
        path: ["proof"],
        message: error instanceof Error ? error.message : String(error),
      });
    }
  });

export type DependencyUse = z.infer<typeof dependencyUseSchema>;
export type DependencyVerdict = DependencyUse["verdict"];

export const dependencyVerdictLabels = {
  exploitable: "Exploitable",
  potentially_exploitable: "Potentially exploitable",
  unknown: "Requires more information",
  ruled_out: "Ruled out",
} satisfies Record<DependencyVerdict, string>;

// An observation quotes a particular tool response.
const observation = z.strictObject({
  server: text.describe(
    "Configured inventory MCP server that returned the observation.",
  ),
  record: text.describe(
    "Specific returned record, record identifier, or lookup result. For an empty result, identify the lookup and its scope. Identify the unit, revision, environment and observation time when supplied.",
  ),
  tool: text,
  sha256: digest,
  supports: z
    .array(inventoryFact)
    .describe(
      "Facts this record establishes for the same affected use. affected_copy requires build evidence identifying the dependency version and applicable patch state in the same artifact proven to be running. running identifies the observed running revision. access requires actual access by the relevant caller. Use [] when the record establishes none of these facts.",
    ),
});
const placeText = text.nullable();
// The place identifies which build or workload the evidence covers. Two workers
// at the same source revision can load different copies of a library.
export const dependencyPlaceSchema = z.strictObject({
  kind: z
    .enum([
      "service",
      "job",
      "configured_build",
      "artifact",
      "library_caller",
      "unknown",
    ])
    .describe(
      "Kind of place supported by this item's evidence. Use unknown when the caller or consumer type is unresolved.",
    ),
  environment: placeText,
  revision: placeText,
  artifact: placeText.describe("Immutable artifact identity when established."),
  observationWindow: placeText.describe(
    "Exact timestamp or time window supported by the cited records. Specify whether the observation is historical. Use null without a bounded observation.",
  ),
  deploymentBasis: z
    .enum(["observed", "configured", "assumed_not_deployed", "unknown"])
    .describe(
      "A no-match or incomplete inventory response does not establish absence. Use assumed_not_deployed only for an explicit assumption in the supplied caller scope, and quote its boundary in deploymentDetail.",
    ),
  deploymentDetail: placeText.describe(
    "Workload, rollout, configuration or explicit caller assumption establishing this place's deployment scope.",
  ),
  dependencySelection: placeText.describe(
    "Material binding from this consumer/build/artifact to the actual dependency copy.",
  ),
  patch: placeText.describe(
    "Advisory-specific patch or override status for the selected copy. Use null when unresolved or immaterial to a source exclusion.",
  ),
  workload: text.optional(),
  variant: text.optional(),
  role: text.optional(),
  platform: text.optional(),
  unresolvedQuestions: z
    .array(text)
    .describe(
      "Deciding questions still open for this place, including the missing fact or unavailable check. Use [] for a decisive scoped exclusion.",
    ),
});

// A reviewer can cite source lines or a saved tool response (a receipt).
// A selection identifies the particular record within that response.
const reviewReference = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("source"),
    ...dependencyCitationRangeSchema.shape,
    path: z.string(),
  }),
  z.strictObject({
    kind: z.literal("receipt"),
    receiptId: z.string(),
    originalPayloadSha256: z.string(),
    selection: dependencyReceiptSelectionSchema
      .omit({ receiptId: true })
      .optional(),
  }),
]);
export type DependencyReviewReference = z.infer<typeof reviewReference>;

const serviceAssociation = z.strictObject({
  id: text.describe(
    "Stable service identity from the identified mapping source.",
  ),
  name: text.describe("Readable service name or verified display alias."),
  source: text.describe(
    "The catalog or other explicitly identified mapping source.",
  ),
  evidence: z
    .array(reviewReference)
    .min(1)
    .describe(
      "Original bound evidence that establishes this service association.",
    ),
});
const site = lineReference.extend({
  commit: dependencyGitCommitSchema.optional(),
});
const argument = text.describe(
  "Exact single-line expression carrying the input at the cited site. Omit when ambiguous.",
);
// Follow the input through cited calls. A gap marks a transfer we couldn't
// verify. The final operation, when known, is in proof.sink.
export const dependencyTraceSchema = z
  .array(
    z.discriminatedUnion("kind", [
      z.strictObject({
        kind: z.enum(["source", "handoff"]),
        label: text,
        site,
        argument: argument.optional(),
      }),
      z.strictObject({ kind: z.literal("gap"), label: text }),
    ]),
  )
  .refine(
    (frames) =>
      frames.every((frame, index) => index === 0 || frame.kind !== "source"),
    "The source, if known, starts the trace.",
  );

export const repositoryUseProofSchema = dependencyUseProofSchema.extend({
  sink: dependencyUseProofSchema.shape.sink
    .unwrap()
    .extend({
      callSite: site,
      argument: argument.optional(),
    })
    .optional(),
});

// Reports include both collections, even when the investigator supplied neither.
const findingDetails = z.strictObject({
  trace: dependencyTraceSchema.describe(
    "Trace material input transfers across component boundaries. Cite each call or write feeding a selected component, even for an excluded use. For a selection or transformation that decides a trigger, cite the implementation, contract, or test proving what happens to the critical input property; bind it to a trace site or approved premise. For findings, put configuration and guards in proof.conditions. Mark missing links as gaps.",
  ),
  services: z.array(serviceAssociation),
});
export const dependencyFindingDetailsShape = findingDetails.partial().shape;
const dependencyCoverageHandoffSchema = z.strictObject({
  verified: text,
  missing: text,
});

// Evidence and observations include supporting context. Deciding evidence
// identifies the sources and receipts the reviewer relied on for this verdict.
export const reviewedDependencyUseSchema = dependencyUseSchema.safeExtend({
  observationId: text.optional(),
  proof: repositoryUseProofSchema.optional(),
  observations: z.array(observation),
  place: dependencyPlaceSchema,
  ...findingDetails.shape,
  decidingEvidence: z.array(reviewReference),
  conclusionClaim: dependencyPremiseRefSchema.optional(),
  supportingClaims: z.array(dependencyPremiseRefSchema).optional(),
});
export type ReviewedDependencyUse = z.infer<typeof reviewedDependencyUseSchema>;

const dependencyTestScopeClassification = z.literal("test_only_outside_scope");
// A disposition explains why a lead has no verdict. Dismissed leads can fall
// outside the caller scope. Unresolved leads still need investigation.
// For an assessed use, unknown means a deciding fact is missing and ruled_out
// means the evidence disproved a prerequisite.
export const dependencyCoverageDispositionSchema = z.strictObject({
  observationId: text.optional(),
  kind: z.enum(["dismissed", "unresolved"]),
  reason: z.string().min(1),
  location: text.optional(),
  place: dependencyPlaceSchema.optional(),
  handoff: dependencyCoverageHandoffSchema.optional(),
  ...findingDetails.shape,
  evidence: z.array(evidence),
  observations: reviewedDependencyUseSchema.shape.observations,
  decidingEvidence: z.array(reviewReference).optional(),
  conclusionClaim: dependencyPremiseRefSchema.optional(),
  supportingClaims: z.array(dependencyPremiseRefSchema).optional(),
  classification: dependencyTestScopeClassification.optional(),
  locations: z
    .array(
      z.strictObject({
        path: z.string(),
        line: z.number().int().positive().optional(),
      }),
    )
    .optional(),
});

// A claim can record a reusable fact (a premise), a use, a disposition or
// overall coverage. Approval applies to one revision and hash. Dependencies
// identify the exact earlier claims on which that approval relies.
export const dependencyApprovedClaimSchema = dependencyPremiseRefSchema.extend({
  state: z.literal("approved"),
  payload: evidenceJsonValue,
  dependencies: z.array(dependencyPremiseRefSchema),
  decision: z.strictObject({
    reason: text,
    evidenceKeys: z.array(text),
  }),
  evidence: z.strictObject({
    sourceIds: z.array(text),
    receiptIds: z.array(text),
  }),
});

// Look up the excerpts and tool responses by the evidence IDs on each claim.
export const dependencyClaimEvidenceSchema = z.strictObject({
  sources: z.record(text, evidenceJsonValue),
  receipts: z.record(text, evidenceJsonValue),
});

const tokens = z.number().int().nonnegative();
// Keep the result and completeness separate. Zero matches in a partial search
// cannot rule out callers in files the tool never examined.
export const dependencySearchSchema = z.strictObject({
  source: z.string(),
  tool: z.string(),
  scope: z.array(z.string()),
  startedAt: z.iso.datetime().nullable(),
  finishedAt: z.iso.datetime(),
  result: z.enum(["matches", "no_match", "returned", "unknown", "not_run"]),
  completeness: z.enum([
    "complete",
    "partial",
    "error",
    "unknown",
    "unavailable",
    "skipped",
  ]),
  details: z.array(z.string()),
  evidenceReferences: z.array(z.string()),
});
export type DependencySearch = z.infer<typeof dependencySearchSchema>;

export const dependencyTokenUsageSchema = z
  .object({
    input_tokens: tokens,
    cached_input_tokens: tokens,
    cache_write_input_tokens: tokens,
    cache_write_input_tokens_reported: z.boolean().optional(),
    output_tokens: tokens,
    reasoning_output_tokens: tokens,
  })
  .nullable();

const requiredRecordCheck = z.strictObject({
  requiredRecord: text,
  selection: dependencyReceiptSelectionSchema,
  missing: z.boolean(),
});
const unavailableDataCoverage = z.discriminatedUnion("basis", [
  z.strictObject({
    basis: z.literal("observed_scope"),
    scope: text,
    checked: z.number().int().min(2),
    missing: z.number().int().min(2),
    checks: z.array(requiredRecordCheck).min(2),
    representativeness: text,
  }),
  z.strictObject({
    basis: z.literal("provider_declared"),
    receiptId: text.describe(
      "Current lookup whose structured coverage.available is false. The request and coverage must name affectedScope as their scope.",
    ),
    representativeness: text,
  }),
  z.strictObject({
    basis: z.literal("server_startup"),
    server: text,
    receiptId: text,
    requiredCheck: text,
  }),
]);
// A missing fact about one use can leave its verdict unknown. Stopping the
// investigation requires evidence of a wider loss of required data.
export const dependencyAbortInputSchema = z.strictObject({
  reason: text,
  category: z.literal("widespread_required_data_unavailable"),
  tool: z.strictObject({ server: text, name: text }).optional(),
  affectedScope: text,
  coverage: unavailableDataCoverage,
  scopeImpact: text,
  unblockCondition: text,
  evidenceReferences: z.array(text).default([]),
});
const retainedEvidence = z.strictObject({
  assessmentRevisions: z.array(
    z.strictObject({
      id: text,
      revision: z.number().int().positive(),
      status: text,
    }),
  ),
  inventoryReceiptIds: z.array(text),
});
const dependencyScopedBlockedSchema = dependencyAbortInputSchema.extend({
  status: z.literal("blocked"),
  code: z.literal("INVESTIGATION_BLOCKED"),
  cve: text.optional(),
  target: dependencyTargetSchema.optional(),
  nativeThreadId: text,
  retainedEvidence,
});
export type DependencyBlockDetails = Omit<
  z.infer<typeof dependencyScopedBlockedSchema>,
  "status" | "code" | "cve"
>;
