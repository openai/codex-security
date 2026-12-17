import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { z } from "zod";

// Both src/ and dist/ resolve the same packaged assets, independent of the checkout.
const assets = new URL("../../multi-pass/", import.meta.url);
function prompt(file: string) {
  const text = readFileSync(new URL("prompt/" + file, assets), "utf8");
  return z.string().trim().min(1).parse(text);
}

export const reviewerRole = z.enum([
  "completeness",
  "behavior",
  "maintainability",
]);
const score = z.number().min(0).max(10);
const agent = z.strictObject({
  history: z.literal(true),
  prompt_file: z.string(),
});
const config = z
  .strictObject({
    version: z.literal(2),
    max_rounds: z.int().positive(),
    accept_thresh: score,
    iter_stop_thresh: score,
    solver: agent,
    reviewers: z
      .array(
        agent.extend({
          id: reviewerRole,
          history: z.literal(false),
          share_solver_container: z.literal(false),
        }),
      )
      .length(reviewerRole.options.length),
    review_agg: agent.extend({
      use_container: z.literal(true),
      scoring_rubric_file: z.string(),
    }),
  })
  .refine((c) => c.iter_stop_thresh >= c.accept_thresh)
  .parse(parse(readFileSync(new URL("flows/latest.yaml", assets), "utf8")));

const history = prompt("runtime/history.txt");
const evidence = prompt("runtime/evidence.txt");
const reviewer = prompt("runtime/reviewer.txt");
function instructions(
  spec: { prompt_file: string; history: boolean },
  runtime: string,
) {
  // The CLI passes the report as execution context, including for large inputs.
  const instructions = prompt(spec.prompt_file)
    .replace(
      "write the PR description to\nthe supplied output path",
      "return the PR description in pr_desc_md",
    )
    .replace(
      "The original bug report and public reproduction inputs are under inputs_directory.",
      "Read the original bug report and reproduction inputs from finding in the execution context.",
    );
  return [instructions, evidence, runtime, spec.history && history]
    .filter(Boolean)
    .join("\n\n");
}

// Require one prompt per reviewer even if a flow accidentally repeats an ID.
const reviews = z
  .record(reviewerRole, z.string())
  .parse(
    Object.fromEntries(
      config.reviewers.map((spec) => [spec.id, instructions(spec, reviewer)]),
    ),
  );

export const flow = {
  maxRounds: config.max_rounds,
  acceptThreshold: config.accept_thresh,
  stopThreshold: config.iter_stop_thresh,
  scoringRubric: prompt(config.review_agg.scoring_rubric_file),
  noPatch: {
    solver: prompt("runtime/solver_no_patch.txt"),
    judge: prompt("runtime/judge_no_patch.txt"),
  },
  prompts: {
    solver: instructions(config.solver, prompt("runtime/solver.txt")),
    ...reviews,
    judge: instructions(config.review_agg, prompt("runtime/judge.txt")),
  },
};
