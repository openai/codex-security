import { z } from "zod";

export const findingUpdateSchema = z.object({
  cursor: z.int().positive(),
  findingId: z.string(),
  kind: z.enum(["reviewed", "updated", "withdrawn", "finalized"]),
  title: z.string(),
  severity: z.string(),
  summary: z.string(),
  validation: z.string(),
  changedFields: z.array(z.string()).optional(),
  locations: z.array(z.object({ file: z.string(), line: z.int() })),
});
