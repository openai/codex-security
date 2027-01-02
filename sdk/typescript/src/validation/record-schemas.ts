import { z } from "zod";
import { reviewSchema } from "./analyzers/repository/review-queue.js";
import { savedSourceSchema } from "./analyzers/repository/source-evidence.js";
import { sourceWorkMutationSchema } from "./analyzers/repository/source-worklist.js";
import { dependencyEvidenceRecordSchema } from "./evidence-sources.js";
import { graphChangeSchema } from "./graph-evidence.js";
import { dependencySearchSchema } from "./reachability.js";
import { digest } from "./schemas.js";

export const planSchema = z.strictObject({
  explanation: z.string().optional(),
  plan: z.array(
    z.strictObject({
      step: z.string().trim().min(1),
      status: z.enum(["pending", "in_progress", "completed"]),
    }),
  ),
});

export const recordSchemas = {
  "approved-use": z.int().positive(),
  "capture-source": z.strictObject({
    key: z.string(),
    receiptId: digest.optional(),
  }),
  "dependency-review": reviewSchema.shape.decisions.element,
  evidence: dependencyEvidenceRecordSchema,
  // The graph helper uses the serialized order of selections and native matches.
  "graph-change": z.unknown().refine(graphChangeSchema.validate),
  "observation-batch": z.strictObject({ observationIds: z.array(z.string()) }),
  plan: planSchema,
  search: dependencySearchSchema,
  "source-artifact": savedSourceSchema,
  "source-request": digest,
  "source-work": sourceWorkMutationSchema,
};
