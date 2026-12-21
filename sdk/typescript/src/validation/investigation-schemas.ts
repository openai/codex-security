import { z } from "zod";
import { isRecord } from "../record.js";
import {
  frozenDependencyAdvisorySchema,
  sinkCatalogSchema,
  sourceCatalogSchema,
  triggerAnalysisSchema,
} from "./advisory.js";
import { scopeSchema } from "./analyzers/repository/scopes.js";
import {
  type StackPacket,
  stackPacketSchema,
  stackSubjectSchema,
} from "./analyzers/stacks/packet.js";
import {
  exploitabilityReportSchema,
  type ExploitabilityReport,
} from "./report/schema.js";
import { fail, nonempty, text } from "./schemas.js";
import { dependencyTargetSchema } from "./source-identity.js";

export const investigationMetadataSchema = z.strictObject({
  advisory: sinkCatalogSchema.shape.advisory,
  callerScope: text.optional(),
  sources: sourceCatalogSchema.shape.sources.optional(),
  sinks: sinkCatalogSchema.shape.sinks,
});

const contextSchema = z.strictObject({
  repo: nonempty,
  target: dependencyTargetSchema,
  metadata: investigationMetadataSchema.and(stackSubjectSchema),
  scopes: z.array(scopeSchema),
  advisoryDetails: z.array(frozenDependencyAdvisorySchema),
  triggerAnalysis: triggerAnalysisSchema.optional(),
});

// Reference the existing report type instead of expanding it in the declarations.
interface SavedReportSchema extends z.ZodType<ExploitabilityReport> {}
const savedReport: SavedReportSchema = z.preprocess((value) => {
  if (
    isRecord(value) &&
    typeof value["schemaVersion"] === "number" &&
    value["schemaVersion"] !==
      exploitabilityReportSchema.shape.schemaVersion.value
  )
    fail(
      `This saved report uses unsupported schema version ${value["schemaVersion"]}. Export it with the original CLI version or start a new investigation with a new --state file.`,
    );
  return value;
}, exploitabilityReportSchema);

export const investigationSchemas = {
  // Preserve catalog and capture fields exactly as hashed. These schemas
  // narrow opaque fields from unknown to JsonValue without changing types
  // through defaults or coercions.
  context: z
    .unknown()
    .refine((value): value is z.output<typeof contextSchema> =>
      contextSchema.validate(value),
    ),
  packet: z
    .unknown()
    .refine((value): value is StackPacket => stackPacketSchema.validate(value)),
  triggers: triggerAnalysisSchema,
  final: z.strictObject({
    report: savedReport,
  }),
};
