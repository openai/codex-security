import { z } from "zod";

export const sessionSchema = z.object({
  threadId: z.string(),
  model: z.string(),
  reasoningEffort: z.string().exactOptional(),
  permissionProfile: z.unknown(),
});
export type DeepSession = z.output<typeof sessionSchema>;
export const engineInputSchema = sessionSchema.extend({
  scanId: z.string(),
  hosted: z.boolean().exactOptional(),
  diagnosticsVersion: z.number().exactOptional(),
});
