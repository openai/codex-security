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
function readFlow(name: "latest" | "graph"): unknown {
  return parse(
    readFileSync(new URL("flows/" + name + ".yaml", assets), "utf8"),
  );
}
const finish = z.enum(["reassess", "select"]);
const next = z.enum(["refine", "restart", "select"]);
const routes = z.strictObject({
  on_limit: finish,
  on_target: finish,
  on_selected: next,
  on_rejected: next,
});

const graph = z
  .strictObject({
    version: z.literal(1),
    serial: routes,
    // A batch has no single proposal to reassess or refine after rejection.
    parallel: routes.extend({
      on_limit: z.literal("select"),
      on_target: z.literal("select"),
      on_rejected: z.enum(["restart", "select"]),
    }),
  })
  .parse(readFlow("graph"));

const score = z.number().min(0).max(10);
const modelPair = z.strictObject({
  solver: z.string().min(1),
  reviewer: z.string().min(1),
});
const agent = z.strictObject({
  history: z.literal(true),
  prompt_file: z.string(),
  // The shared flow also configures a host with per-agent budgets.
  juice: z.int().positive().optional(),
});
const config = z
  .strictObject({
    version: z.literal(2),
    max_rounds: z.int().positive(),
    accept_thresh: score,
    iter_stop_thresh: score,
    model_defaults: z.strictObject({ blue: modelPair, red: modelPair }),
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
    // The CLI runs repair only. Never load the comparison prompts.
    upstream_comparison: agent
      .extend({
        two_phase: z.literal(true),
        comparison_prompt_file: z.string(),
        scoring_rubric_file: z.string(),
      })
      .optional(),
  })
  .refine((c) => c.iter_stop_thresh >= c.accept_thresh)
  .parse(readFlow("latest"));

const history = prompt("runtime/history.txt");
const evidence = prompt("runtime/evidence.txt");
const reviewer = prompt("runtime/reviewer.txt");
function instructions(
  spec: { prompt_file: string; history: boolean },
  runtime: string,
) {
  // Adapt host-specific I/O when assembling the prompt.
  // Preserve the shared repair instructions and scoring rubric on disk.
  const instructions = prompt(spec.prompt_file)
    .replace(
      /write the PR description to\r?\nthe supplied output path/u,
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
  graph,
  modelDefaults: config.model_defaults,
  reviewers: config.reviewers.map(({ id }) => id),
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
