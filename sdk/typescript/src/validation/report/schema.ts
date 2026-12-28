import { text } from "../schemas.js";
import { z } from "zod";
import * as reachability from "../reachability.js";
import { dependencyTargetSchema } from "../source-identity.js";
import { frozenDependencyAdvisorySchema } from "../advisory.js";
const advisory = z.strictObject({ kind: z.literal("advisory"), id: text });
const packageSubject = z.strictObject({
  kind: z.literal("package"),
  ecosystem: text,
  name: text,
});
const hypothesis = z.strictObject({
  kind: z.literal("hypothesis"),
  description: text,
});
const analysisStatus = z.enum(["complete", "blocked", "pending", "skipped"]);
const analyzer = z.enum(["repository", "stacks"]);

const observationCoverage = z.strictObject({
  ids: z.array(text),
  observed: z.int().nonnegative(),
  noMatch: z.int().nonnegative(),
  noCoverage: z.int().nonnegative(),
});

export const exploitabilityResultSchema = z.strictObject({
  verdict: reachability.dependencyUseSchema.shape.verdict,
  reason: text,
  questions: z.array(z.string()),
  findingRefs: z.array(z.int().nonnegative()),
  review: z.strictObject({
    status: z.enum(["approved", "not_reviewed"]),
    reason: text.optional(),
  }),
});

export const exploitabilityFindingSchema =
  reachability.reviewedDependencyUseSchema.safeExtend({ analyzer });

export const exploitabilityAnalysisSchema = z.strictObject({
  analyzer,
  status: analysisStatus,
  reason: text.optional(),
  coverage: z
    .strictObject({
      observations: observationCoverage.optional(),
      searches: z.array(reachability.dependencySearchSchema),
      dispositions: z.array(reachability.dependencyCoverageDispositionSchema),
      assumptions: z.array(z.string()),
      limitations: z.array(z.string()),
    })
    .optional(),
  claims: z.array(reachability.dependencyApprovedClaimSchema).optional(),
  evidence: reachability.dependencyClaimEvidenceSchema.optional(),
  audit: z
    .strictObject({
      advisoryDetails: z.array(frozenDependencyAdvisorySchema).optional(),
      usage: reachability.dependencyTokenUsageSchema.optional(),
      inputDigest: z.string().optional(),
      reviews: z
        .array(z.strictObject({ assessmentId: text, reason: text }))
        .optional(),
      block: z
        .object({
          status: z.literal("blocked"),
          code: z.literal("INVESTIGATION_BLOCKED"),
          reason: text,
        })
        .passthrough()
        .optional(),
    })
    .optional(),
});
// Preserve references to the item schemas across each report variant.
interface Analyses extends z.ZodArray<typeof exploitabilityAnalysisSchema> {}
interface Findings extends z.ZodArray<typeof exploitabilityFindingSchema> {}
const vulnerabilityFields: { analyses: Analyses; findings: Findings } = {
  analyses: z.array(exploitabilityAnalysisSchema),
  findings: z.array(exploitabilityFindingSchema),
};
const complete = {
  ...vulnerabilityFields,
  status: z.literal("complete"),
  result: exploitabilityResultSchema,
};
const incomplete = {
  ...vulnerabilityFields,
  status: z.enum(["blocked", "pending"]),
  result: z.null(),
};
export const exploitabilityVulnerabilitySchema = z.union([
  advisory.extend(complete),
  advisory.extend(incomplete),
  hypothesis.extend(complete),
  hypothesis.extend(incomplete),
]);
export const exploitabilityReportSchema = z.strictObject({
  schemaVersion: z.literal(4),
  subject: z.discriminatedUnion("kind", [advisory, packageSubject]),
  target: dependencyTargetSchema.optional(),
  status: z.enum(["complete", "blocked"]),
  vulnerabilities: z.array(exploitabilityVulnerabilitySchema),
  reason: text.optional(),
});

export type ExploitabilityReport = z.output<typeof exploitabilityReportSchema>;
// A supplied claim is already the unit of investigation. It has neither an
// advisory nor a list of independently reviewed dependency uses.
const findingEvidenceSchema = z.strictObject({
  path: text,
  startLine: z.int().positive(),
  endLine: z.int().positive(),
  reason: text,
});
const coverage = z.array(text).min(1);
const evidence = z.array(findingEvidenceSchema);
const questions = z.array(text);
// Keep the same verdict requirements in the model's flat answer and the
// published report, where the verdict and evidence are at different levels.
const findingVariants = [
  {
    // A checkout alone cannot confirm a running deployment or caller access.
    verdict: exploitabilityResultSchema.shape.verdict.exclude([
      "exploitable",
      "unknown",
    ]),
    questions,
    evidence: evidence.min(1),
  },
  { verdict: z.literal("unknown"), questions: questions.min(1), evidence },
];
export const findingAssessmentSchema = z.union(
  findingVariants.map((variant) =>
    z.strictObject({
      index: z.int().nonnegative(),
      ...variant,
      reason: text,
      coverage,
    }),
  ),
);
const notReviewed = z.strictObject({ status: z.literal("not_reviewed") });
const reportedFindingSchema = z.union(
  findingVariants.map(({ verdict, questions, evidence }) =>
    z.strictObject({
      kind: z.literal("finding"),
      id: text,
      title: text,
      status: z.literal("complete"),
      result: exploitabilityResultSchema.extend({
        verdict,
        questions,
        findingRefs: exploitabilityResultSchema.shape.findingRefs.max(0),
        review: notReviewed,
      }),
      coverage,
      evidence,
    }),
  ),
);
export const firstPartyReportSchema = z.strictObject({
  schemaVersion: exploitabilityReportSchema.shape.schemaVersion,
  subject: z.strictObject({ kind: z.literal("findings") }),
  target: dependencyTargetSchema,
  status: z.literal("complete"),
  usage: reachability.dependencyTokenUsageSchema.optional(),
  vulnerabilities: z.array(reportedFindingSchema),
});
export const checkReportSchema = z.union([
  exploitabilityReportSchema,
  firstPartyReportSchema,
]);
export type FirstPartyReport = z.output<typeof firstPartyReportSchema>;
export type CheckReport = z.output<typeof checkReportSchema>;
export type ExploitabilityResult = z.output<typeof exploitabilityResultSchema>;
export type ExploitabilityFinding = z.output<
  typeof exploitabilityFindingSchema
>;
export type ExploitabilityAnalysis = z.output<
  typeof exploitabilityAnalysisSchema
>;

export type VulnerabilityIdentity = z.output<
  typeof advisory | typeof hypothesis
>;
// Drafts may be marked complete before synthesis has produced their result.
export type ExploitabilityVulnerabilityDraft = VulnerabilityIdentity &
  Pick<
    z.output<typeof exploitabilityVulnerabilitySchema>,
    "status" | "result" | "analyses" | "findings"
  >;
export type ExploitabilityReportDraft = Omit<
  ExploitabilityReport,
  "vulnerabilities"
> & {
  vulnerabilities: ExploitabilityVulnerabilityDraft[];
};

// A hosted investigation reports every use before independent review and
// multi-analyzer synthesis. Its verdict follows directly from these uses.
export function hostedVerdict(
  uses: readonly Pick<ExploitabilityFinding, "verdict">[],
  limitations: readonly string[],
): ExploitabilityResult["verdict"] {
  if (uses.some((u) => u.verdict === "exploitable")) return "exploitable";
  if (uses.some((u) => u.verdict === "potentially_exploitable"))
    return "potentially_exploitable";
  if (
    !uses.length ||
    limitations.length ||
    uses.some((u) => u.verdict === "unknown")
  )
    return "unknown";
  return "ruled_out";
}

const hostedAnalysis = exploitabilityAnalysisSchema.extend({
  status: complete.status,
  audit: exploitabilityAnalysisSchema.shape.audit.unwrap(),
  coverage: exploitabilityAnalysisSchema.shape.coverage.unwrap().extend({
    dispositions: z.array(
      reachability.dependencyCoverageDispositionSchema.required({
        conclusionClaim: true,
      }),
    ),
  }),
});
const hostedComplete = {
  status: complete.status,
  result: exploitabilityResultSchema.extend({ review: notReviewed }),
  analyses: z.tuple([hostedAnalysis]),
  findings: z.array(
    exploitabilityFindingSchema.safeExtend({
      conclusionClaim:
        exploitabilityFindingSchema.shape.conclusionClaim.unwrap(),
    }),
  ),
};
const hostedVulnerability = z
  .discriminatedUnion("kind", [
    advisory.extend(hostedComplete),
    hypothesis.extend(hostedComplete),
  ])
  .refine(
    ({ analyses: [analysis], findings, result }) =>
      findings.every((finding) => finding.analyzer === analysis.analyzer) &&
      result.verdict ===
        hostedVerdict(findings, analysis.coverage.limitations) &&
      result.findingRefs.length === findings.length &&
      result.findingRefs.every((index, i) => index === i),
    "Investigation result contradicts its findings.",
  );
export const hostedReportSchema = exploitabilityReportSchema.extend({
  target: dependencyTargetSchema,
  status: complete.status,
  vulnerabilities: z.tuple([hostedVulnerability]),
});
