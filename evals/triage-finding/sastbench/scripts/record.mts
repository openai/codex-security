import { z } from "zod";

const nonblank = z.string().regex(/\S/);
export const labels = z.enum(["true_positive", "false_positive"], {
  error: "unsupported ground_truth",
});
// Line zero means file-level scope. An upstream empty span can end before it starts.
const location = z.looseObject({
  file: nonblank,
  line_start: z.int().nonnegative(),
  line_end: z.int().nonnegative(),
  function: z.string().nullish(),
});
const record = z
  .looseObject({
    repo_name: nonblank,
    repo_url: nonblank,
    commit_hash: z.string().regex(/^[a-f0-9]{40}$/i),
    ground_truth: labels,
    metadata: z.looseObject({
      cwe_id: z.string().nullish(),
      languages: z.array(z.string()).nullish(),
    }),
    to_analyzer: z.looseObject({
      vulnerability_type: nonblank,
      vulnerability_name: z.string(),
      description: z.string(),
      locations: z.array(location).min(1),
      commit_context: z.looseObject({ repo: nonblank, commit: nonblank }),
    }),
  })
  .refine((r) => r.to_analyzer.commit_context.commit === r.commit_hash, {
    error: "commit_context.commit does not match commit_hash",
  });
export const dataset = z.array(record);
export type SastBenchRecord = z.infer<typeof record>;
export type SastLocation = z.infer<typeof location>;
export type LabelCounts = Record<z.infer<typeof labels>, number>;
