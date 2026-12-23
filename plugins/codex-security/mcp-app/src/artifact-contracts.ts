import { VALIDATION_DISPOSITIONS } from "./finding-store.ts";
import { threatModelSchemas } from "./threat-model-schema.ts";
import * as z from "zod/v4";
import { findingDetailSchemas } from "./finding-detail-schemas.ts";

// JSON consumers historically apply formats and integer bounds differently from
// live tools. Keep compatibility-export metadata separate from tools/list.
export const artifactJsonMetadata = z.registry<Record<string, unknown>>();
function integer(minimum: number, maximum?: number) {
  const schema = z.int().min(minimum);
  return (maximum === undefined ? schema : schema.max(maximum)).register(
    artifactJsonMetadata,
    { maximum },
  );
}

function pattern(schema: z.ZodString, source: string) {
  return schema.regex(new RegExp(source)).register(artifactJsonMetadata, {
    pattern: source,
  });
}

// Preserve existing blank-text checks for BOM and C0/NEL whitespace.
const nonEmptyText = z
  .string()
  .min(1)
  .regex(
    /[^\u0009-\u000d\u001c-\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/,
  );

const scanId = z
  .uuid()
  .toLowerCase()
  .register(artifactJsonMetadata, { pattern: undefined });
export const scanSchema = { scanId };

const repositoryPath = pattern(
  z.string().min(1).max(4096),
  "^(?:\\./)?(?!/)(?![A-Za-z]:)(?![\\s\\S]*\\\\)(?![\\s\\S]*(?:^|/)\\.\\.?(/|$))(?![\\s\\S]*//)(?![\\s\\S]*[\\u0000-\\u001f\\u007f])(?![\\s\\S]*\\/$)[\\s\\S]+$",
);

// Reject blank IDs, including NEL and BOM.
const candidateId = z
  .string()
  .min(1)
  .max(512)
  .regex(/^(?!\.{1,2}$)(?![\s\u0085\ufeff]+$)[^/\\\u0000-\u001f\u007f]+$/);

const page = z.strictObject({
  cursor: z.string().regex(new RegExp("^(?:0|[1-9][0-9]*)$")).optional(),
  limit: integer(1, 1000).optional(),
});

const nonEmptyTextWithoutMinimum = z.string().regex(new RegExp("\\S"));
const discoveryScanId = nonEmptyTextWithoutMinimum.toLowerCase();

const cweId = z
  .string()
  .regex(new RegExp("^\\s*[Cc][Ww][Ee]-0*[1-9][0-9]*\\s*$"));

const locationRole = z.enum([
  "entrypoint",
  "entrypoint/wrapper",
  "source",
  "root_control",
  "sink",
  "concrete_implementation",
  "evidence",
]);

const rawDiscoveryLocation = z.strictObject({
  path: nonEmptyTextWithoutMinimum,
  start_line: integer(1),
  end_line: integer(1).optional(),
  role: locationRole,
});

const normalizedDiscoveryLocation = rawDiscoveryLocation
  .extend({ end_line: integer(1) })
  .refine(({ start_line, end_line }) => end_line >= start_line, {
    error: "end_line must be greater than or equal to start_line",
    path: ["end_line"],
  });

const rawDiscoveryCandidate = z.strictObject({
  cwe_ids: z.array(cweId),
  locations: z.array(rawDiscoveryLocation).min(1),
  summary: nonEmptyTextWithoutMinimum,
  evidence: nonEmptyTextWithoutMinimum,
  context: nonEmptyTextWithoutMinimum.optional(),
  instance: nonEmptyTextWithoutMinimum.optional(),
});

const discoveryCandidate = z.looseObject({
  candidate_id: z
    .string()
    .regex(new RegExp("^(?!\\.{1,2}$)[^/\\\\]+$"))
    .refine((id) => /\S/u.test(id), "Must contain non-whitespace text"),
  ...rawDiscoveryCandidate.shape,
  cwe_ids: z.array(z.string().regex(new RegExp("^CWE-[1-9][0-9]*$"))),
  locations: z.array(normalizedDiscoveryLocation).min(1),
});

const attackPathFields = {
  dataflow: nonEmptyText,
  reachability: nonEmptyText,
  counterevidence: nonEmptyText,
  impact: z.enum(["high", "medium", "low", "ignore", "unknown"]),
  likelihood: z.enum(["high", "medium", "low", "ignore", "unknown"]),
  severity_rationale: nonEmptyText,
  change_conditions: nonEmptyText,
};
const { severity_rationale, change_conditions, ...attackPathEvidence } =
  attackPathFields;

const reportableAttackPath = z.looseObject({
  decision: z.literal("reportable"),
  ...attackPathEvidence,
  severity: z.enum(["critical", "high", "medium", "low"]),
  severity_rationale,
  change_conditions,
});
const ignoredAttackPath = reportableAttackPath.extend({
  decision: z.literal("ignore"),
  severity: z.literal("ignore"),
});
const deferredAttackPath = reportableAttackPath.extend({
  decision: z.literal("deferred"),
  severity: z.enum(["critical", "high", "medium", "low", "unknown"]),
  proof_gap: nonEmptyText,
});

const attackPath = z.xor([
  reportableAttackPath,
  ignoredAttackPath,
  deferredAttackPath,
]);

const attackPathUpdate = z.strictObject({ candidateId, attackPath });

const evidence = z.union([nonEmptyText, z.array(nonEmptyText).min(1)]);
const validationRecord = z.looseObject({
  disposition: z
    .enum(VALIDATION_DISPOSITIONS)
    .register(artifactJsonMetadata, { type: "string" }),
  method: nonEmptyText,
  confidence: z
    .enum(["high", "medium", "low"])
    .register(artifactJsonMetadata, { type: "string" }),
  confidence_rationale: nonEmptyText,
  rubric: z.union([
    nonEmptyText,
    z.looseObject({}),
    z.array(z.union([nonEmptyText, z.looseObject({})])).min(1),
  ]),
  evidence,
  counterevidence_or_proof_gap: z.string(),
  remaining_uncertainty: z.string(),
  artifact_paths: z.array(nonEmptyText).optional(),
  source: nonEmptyText.optional(),
  control: nonEmptyText.optional(),
  sink: nonEmptyText.optional(),
  preconditions: evidence.optional(),
});

const validationUpdate = z.strictObject({
  candidateId,
  validation: validationRecord,
});

const prepareInput = z.strictObject({
  scanId,
  handoffClaimToken: nonEmptyText.optional(),
});

const details = findingDetailSchemas(nonEmptyText, repositoryPath, integer(1));
const { textList, slug, identity, severity, confidence, location } = details;

const handoffClaimToken = z
  .string()
  .regex(
    new RegExp(
      "^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|recovery_[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$",
    ),
  );

const taxonomy = z.looseObject({
  category: nonEmptyText.describe(
    "The actual primary broken security control, not a CWE identifier.",
  ),
  cwe: textList.describe(
    "Copy the reviewed candidate's exact cwe_ids array. Use an empty array when no CWE is established; do not invent one.",
  ),
});

const codeEvidence = details.codeEvidence.extend({
  code: nonEmptyText.describe(
    "The genuine, nonempty source snippet at this evidence location.",
  ),
});

// Zod applies uniqueItems to raw input before parsing each item.
const uniqueArray = z.fromJSONSchema({ type: "array", uniqueItems: true });

const finding = z.looseObject({
  findingId: z.never().optional(),
  occurrenceId: z.never().optional(),
  fingerprints: z.never().optional(),
  ruleId: slug.describe(
    "A stable lowercase vulnerability-family slug, such as prototype-pollution.json-patch; a CWE is taxonomy, not a rule ID.",
  ),
  identity: identity.optional(),
  title: nonEmptyText,
  summary: nonEmptyText,
  severity,
  confidence,
  taxonomy,
  locations: z.array(location).min(1),
  writeup: z
    .looseObject({
      reportPath: pattern(
        z.string(),
        "^findings/([a-z0-9][a-z0-9._-]*)/\\1\\.md$",
      ),
    })
    .optional(),
  codeEvidence: z.array(codeEvidence).optional(),
  code_evidence: z.never().optional(),
  rootCause: z
    .union([
      nonEmptyText,
      z.looseObject({
        summary: nonEmptyText,
        code: z.never().optional(),
        language: z.never().optional(),
        evidenceRefs: textList.optional(),
        evidence_refs: z.never().optional(),
      }),
    ])
    .optional(),
  root_cause: z.never().optional(),
  remediation: nonEmptyText,
  // Keep nested issue paths visible to MCP, which only renders top-level issues.
  validation: details.findingValidation.nullable().optional(),
  attackPath: details.findingAttackPath.nullable().optional(),
  remediationTests: textList.optional(),
  preventiveControls: textList.optional(),
  provenance: z.looseObject({
    sourceFindingIds: z
      .transform((value, context) => {
        const result = uniqueArray.safeParse(value);
        if (!result.success)
          for (const issue of result.error.issues)
            context.addIssue({ ...issue });
        return value;
      })
      .pipe(
        z
          .array(nonEmptyText)
          .meta({ uniqueItems: true })
          .describe(
            "IDs of the Standard scan findings grouped into this Deep scan finding.",
          ),
      )
      .optional(),
    sourceFindings: z
      .array(z.strictObject({ id: nonEmptyText, finding: z.looseObject({}) }))
      .describe("Original Standard scan findings retained by the host.")
      .optional(),
    source: nonEmptyText.describe(
      "The actual finding producer. Use local_plugin only for a finding discovered by this plugin.",
    ),
  }),
  extensions: z.looseObject({}).optional(),
});

const scope = z.looseObject({
  includePaths: z.never().optional(),
  excludePaths: z.never().optional(),
  summary: nonEmptyText.optional(),
  artifactsReviewed: textList.optional(),
  runtimeStatus: nonEmptyText.optional(),
  validationMode: nonEmptyText.optional(),
  context: nonEmptyText.optional(),
  limitations: textList.optional(),
});

// Authored Markdown follows the scan manifest's \S rule, including for drafts.
const { schema: threatModel } = threatModelSchemas(
  textList,
  z.string().regex(/\S/u),
);

export const surfaceDispositionSchema = z.enum([
  "reported",
  "no_issue_found",
  "rejected",
  "not_applicable",
  "needs_follow_up",
]);

const surface = z.looseObject({
  id: z.string().regex(new RegExp("^[a-z0-9][a-z0-9._/-]*$")).optional(),
  label: nonEmptyText.describe(
    "The meaningful name of the reviewed security surface.",
  ),
  disposition: surfaceDispositionSchema.describe(
    "The evidence-supported review result for this surface.",
  ),
  receiptRefs: z
    .array(
      pattern(
        z.string().min(1),
        "^(?!.*(?:^|/)\\.\\.(?:/|$))(?!.*\\\\)artifacts/.+$",
      ),
    )
    .optional(),
  riskArea: nonEmptyText.optional(),
  notes: nonEmptyText.optional(),
  groupedFinding: z
    .strictObject({ candidateId, summaryExcerpt: nonEmptyText })
    .describe(
      "Standard parent only. When rejecting a separate report as a duplicate, put its candidateId on the surface. Link to the retained finding's candidateId and quote this path's trigger and effect from its summary.",
    )
    .optional(),
});

const reviewState = z.looseObject({
  documentType: z.never().optional(),
  schemaVersion: z.never().optional(),
  scanId: z.never().optional(),
  mode: z.never().optional(),
  includePaths: z.never().optional(),
  excludePaths: z.never().optional(),
  receiptRefs: z.never().optional(),
  inventoryStrategy: z.never().optional(),
  reviewedFiles: z
    .array(z.string().min(1))
    .describe(
      "In a Standard parent draft, list the repository-relative paths of in-scope files you finished reviewing in this batch.",
    )
    .optional(),
  surfaces: z.array(surface),
  explicitExclusions: z.array(
    z.looseObject({ pattern: nonEmptyText, reason: nonEmptyText }),
  ),
  deferred: z
    .array(
      z.looseObject({
        id: nonEmptyText.optional(),
        candidateId: candidateId.optional(),
        reason: nonEmptyText,
        paths: textList.optional(),
        surfaceIds: textList.optional(),
      }),
    )
    .describe(
      "Each supplied id identifies one task and must be unique within this draft. Reuse saved IDs in later updates.",
    ),
  resolvedDeferred: z
    .array(z.strictObject({ id: nonEmptyText, reason: nonEmptyText }))
    .describe(
      "On final Standard or diff drafts, close generic tasks by saved ID and completion reason. Reuse saved surface IDs for updates. Candidate tasks need findings or dispositions; redundant closure entries for those outcomes are ignored.",
    )
    .optional(),
  openQuestions: z
    .array(
      z.union([
        nonEmptyText,
        z.looseObject({
          question: nonEmptyText,
          followUpPrompt: nonEmptyText.optional(),
        }),
      ]),
    )
    .optional(),
});

const scanDraftInput = z.strictObject({
  complete: z
    .boolean()
    .describe(
      "Set false to save progress without declaring this worker or parent audit finished. Omit or set true only for the terminal result. Put provisional candidates in reviewState.deferred, not findings.",
    )
    .optional(),
  scanId,
  handoffClaimToken: handoffClaimToken.optional(),
  scope: scope.optional(),
  threatModel: threatModel.optional(),
  findings: z.array(finding),
  reviewState,
});

/** Native tool contracts; JSON resources are generated compatibility exports. */
export const artifactSchemaDocuments = {
  "definitions/artifact-common": {
    $defs: { nonEmptyText, scanId, repositoryPath, candidateId },
  },
  "definitions/discovery-candidate": {
    $defs: {
      nonEmptyText: nonEmptyTextWithoutMinimum,
      cweId,
      locationRole,
      rawDiscoveryLocation,
      normalizedDiscoveryLocation,
      rawDiscoveryCandidate,
      discoveryCandidate,
    },
  },
  "tools/discovery-candidates": {
    $defs: {
      workbenchRecordDiscoveryCandidatesInput: z.strictObject({
        scanId: discoveryScanId,
        candidates: z.array(rawDiscoveryCandidate),
      }),
      workbenchListCandidatesInput: z.strictObject({
        scanId: discoveryScanId,
        ...page.shape,
      }),
    },
  },
  "tools/candidate-attack-paths": {
    title: "Record Codex Security candidate attack paths",
    $ref: "#/$defs/input",
    $defs: {
      input: z.strictObject({
        scanId,
        attackPaths: z.array(attackPathUpdate),
      }),
      attackPathUpdate,
      attackPath,
      attackPathFields,
      reportableAttackPath,
      ignoredAttackPath,
      deferredAttackPath,
    },
  },
  "tools/candidate-validations": {
    title: "Record compact Codex Security candidate validations",
    $ref: "#/$defs/input",
    $defs: {
      input: z.strictObject({
        scanId,
        validations: z.array(validationUpdate),
      }),
      validationUpdate,
      validationRecord,
    },
  },
  "tools/review-items": {
    $defs: {
      prepareInput,
      reviewItemsInput: prepareInput.extend(page.shape),
      reviewItem: z.strictObject({ path: repositoryPath }),
    },
  },
  "tools/scan-draft": {
    title: "Codex Security semantic scan draft",
    $ref: "#/$defs/scanDraftInput",
    $defs: {
      text: nonEmptyText,
      textList,
      scanId,
      handoffClaimToken,
      repositoryPath,
      location,
      identity,
      severity,
      confidence,
      taxonomy,
      codeEvidence,
      findingAssessment: details.findingAssessment,
      textOrSummary: details.textOrSummary,
      findingReachability: details.findingReachability,
      findingValidation: details.findingValidation,
      findingAttackPath: details.findingAttackPath,
      finding,
      scope,
      threatModel,
      surface,
      reviewState,
      scanDraftInput,
      completedScanInput: z.strictObject({
        scanId,
        handoffClaimToken: handoffClaimToken.optional(),
      }),
    },
  },
};
