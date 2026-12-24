import { z } from "zod";

export const findingPreviewSchema = z.object({
  title: z.string(),
  severity: z.string(),
  summary: z.string(),
  validation: z.string(),
  locations: z.array(z.object({ file: z.string(), line: z.int() })),
});

export const changedFieldsSchema = z.array(z.string());

export const findingUpdateSchema = z.object({
  cursor: z.int().positive(),
  findingId: z.string(),
  kind: z.enum(["reviewed", "updated", "withdrawn", "finalized"]),
  ...findingPreviewSchema.shape,
  changedFields: changedFieldsSchema.optional(),
});
