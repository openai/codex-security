import { z } from "zod";
import type { StoredClaim } from "../../attempt-store.js";
import { text, filePath, digest } from "../../schemas.js";
import { dependencyGitCommitSchema } from "../../source-identity.js";
import {
  dependencyPremiseRefSchema,
  submitPremisesSchema,
} from "./review-queue.js";
import {
  dependencyCitationRangeSchema,
  dependencyReceiptSelectionSchema,
  dependencySourceNoteSchema,
} from "../../evidence.js";
import {
  dependencyFindingDetailsShape,
  repositoryUseProofSchema,
  dependencyCoverageDispositionSchema,
  dependencyPlaceSchema,
  dependencyUseSchema,
} from "../../reachability.js";

const source = dependencyCitationRangeSchema.extend({
  commit: dependencyCitationRangeSchema.shape.commit.describe(
    "Omit to cite the checkout under investigation; use an immutable commit for historical context.",
  ),
  supports: z.array(
    z.enum([
      "affected_copy",
      "affected_use",
      "attacker_control",
      "exclusion",
      "context",
    ]),
  ),
});
const receipt = z.strictObject({
  server: text,
  tool: text,
  sha256: digest.describe("The original response ID."),
  supports: z
    .array(
      z.enum(["running", "access", "affected_copy", "exclusion", "context"]),
    )
    .length(1),
  quote: text,
  reason: text,
});
export const proposedUse = z.strictObject({
  scope: text,
  premises: z.array(dependencyPremiseRefSchema).optional(),
  embeddedComponent: text
    .optional()
    .describe(
      "Omit for the scoped dependency. For a library inside that artifact, give its name here, even if the names match. Cite the selected parent and the separate library entry with its own version.",
    ),
  place: dependencyPlaceSchema
    .partial()
    .optional()
    .describe(
      "Structured deployment scope and dependency selection established by this use's citations.",
    ),
  ...dependencyFindingDetailsShape,
  location: text
    .optional()
    .describe(
      "Specific consumer, service or build identified by the cited evidence.",
    ),
  verdict: dependencyUseSchema.shape.verdict,
  reason: text,
  version: text
    .nullable()
    .describe(dependencyUseSchema.shape.version.description!),
  evidence: z.array(source).min(1),
  observations: z.array(receipt),
  receiptSelections: z.array(dependencyReceiptSelectionSchema).optional(),
  proof: repositoryUseProofSchema,
  remainingQuestions: z.array(text),
});
export const proposedDisposition = dependencyCoverageDispositionSchema
  .omit({
    evidence: true,
    observationId: true,
    observations: true,
    decidingEvidence: true,
    conclusionClaim: true,
    supportingClaims: true,
    locations: true,
  })
  .extend({
    ...dependencyFindingDetailsShape,
    scope: text,
    evidence: z.array(source),
    observations: z.array(receipt),
    receiptSelections: proposedUse.shape.receiptSelections,
    premises: proposedUse.shape.premises,
    locations: z
      .array(z.strictObject({ path: filePath, line: z.int().positive() }))
      .describe(
        "Exact observed caller or dependency selection lines this disposition addresses. An unresolved handoff may have no known location.",
      ),
  });

const boundSelectionSchema = z.strictObject({
  key: digest,
  receiptId: dependencyReceiptSelectionSchema.shape.receiptId,
  server: z.string(),
  origin: z.strictObject({
    tool: z.string(),
    arguments: z.unknown().optional(),
    parentReceiptId:
      dependencyReceiptSelectionSchema.shape.receiptId.optional(),
  }),
  originalPayloadSha256: digest,
  selection: dependencyReceiptSelectionSchema.omit({ receiptId: true }),
});
export type BoundReceiptSelection = z.infer<typeof boundSelectionSchema>;

// Source notes share the premise ledger, but never establish a reviewed premise.
const capturedCitationSchema = dependencyCitationRangeSchema.extend({
  commit: dependencyGitCommitSchema,
  blob: dependencyGitCommitSchema,
  contentSha256: digest,
  excerpt: z.string(),
});
const storedNoteSchema = dependencySourceNoteSchema
  .pick({ question: true, scope: true })
  .extend({
    kind: z.literal("note"),
    statement: dependencySourceNoteSchema.shape.claim,
    sources: z.array(capturedCitationSchema).min(1),
  });
export type SourceNote = z.infer<typeof storedNoteSchema>;

const premiseSchema = submitPremisesSchema.shape.claims.element
  .pick({
    scope: true,
    statement: true,
    receiptIds: true,
    dependencies: true,
  })
  .extend({
    kind: z.literal("premise"),
    receiptHashes: z.record(digest, digest).optional(),
    sources: z.array(capturedCitationSchema),
    boundReceipts: z.array(boundSelectionSchema).optional(),
  });
export type Premise = z.infer<typeof premiseSchema>;

// Prepared assessments keep the proposed facts and add the original evidence
// bound during verification. They are different from the published report.
const bound = {
  revision: dependencyGitCommitSchema,
  location: text,
  evidence: z.array(
    capturedCitationSchema.extend({ supports: source.shape.supports }),
  ),
  observations: z.array(
    receipt.extend({
      originalPayloadSha256: digest,
      evidenceKeys: z.array(text).optional(),
    }),
  ),
  boundReceipts: z.array(boundSelectionSchema),
  findingEvidence: z.array(
    z.strictObject({ field: text, keys: z.array(text) }),
  ),
};
const verifiedUse = proposedUse.extend({
  ...bound,
  component: text,
  evidence: bound.evidence.min(1),
  boundReceipts: bound.boundReceipts.optional(),
  findingEvidence: bound.findingEvidence.optional(),
});
const verifiedDisposition = proposedDisposition.extend(bound);

const claimValue = z.discriminatedUnion("kind", [
  storedNoteSchema,
  premiseSchema,
  z.strictObject({
    kind: z.literal("use"),
    use: verifiedUse,
    observationId: text.optional(),
  }),
  z.strictObject({
    kind: z.literal("disposition"),
    disposition: verifiedDisposition,
    observationId: text.optional(),
  }),
  z.strictObject({ kind: z.literal("coverage"), limitations: z.array(text) }),
]);
export const storedClaimSchema = dependencyPremiseRefSchema
  .extend({ value: claimValue })
  .refine(({ id, hash, value }) => {
    if (value.kind === "note") return id === "note:" + hash;
    if (id.startsWith("note:")) return false;
    return id.startsWith("premise:") === (value.kind === "premise");
  });
export type LedgerEntry = z.infer<typeof storedClaimSchema>;
export type Claim = StoredClaim<
  Exclude<LedgerEntry["value"], { kind: "note" }>
>;
export type VerifiedUse = z.infer<typeof verifiedUse>;
export type VerifiedDisposition = z.infer<typeof verifiedDisposition>;
