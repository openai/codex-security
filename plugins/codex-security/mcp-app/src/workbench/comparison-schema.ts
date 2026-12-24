import { z } from "zod";

const reason = z
  .string()
  .min(1)
  .refine((value) => value.trim().length > 0);
const findingPairSchema = z.strictObject({
  beforeOccurrenceId: z.string(),
  afterOccurrenceId: z.string(),
  reason,
});
export const comparisonSchema = z.strictObject({
  matches: z.array(
    z.strictObject({
      beforeOccurrenceIds: z.array(z.string()).min(1),
      afterOccurrenceIds: z.array(z.string()).min(1),
      confidence: z.literal("high"),
      reason,
    }),
  ),
  uncertain: z.array(findingPairSchema),
  related: z.array(findingPairSchema).exactOptional(),
});

export type Comparison = z.infer<typeof comparisonSchema>;
