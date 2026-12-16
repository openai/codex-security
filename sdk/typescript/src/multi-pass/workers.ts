import { lstat, mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { z } from "zod";
import type { JsonObject } from "../config.js";
import { sha256Text } from "../contract-values.js";
import { CodexSecurityError } from "../errors.js";
import { runPatchTurn, type PatchRole, type RunPatchTurn } from "./turn.js";
import { nullIfMissingFile } from "../targets.js";
import { flow } from "./prompts.js";
import {
  alreadyFixedSchema,
  judgmentSchema,
  ratingSchema,
  reviewSchema,
  solverReportSchema,
  type Backend,
  type RoundRecord,
} from "./contracts.js";
import {
  CandidateExportError,
  readSelectedFile,
  withCheckout,
  withJudge,
  type WorkspaceSource,
  type JudgeWorkspace,
} from "./workspace.js";

// JSON.parse silently drops the first of two conflicting ratings. After validating
// JSON syntax, check the decoded property names within each individual object.
export function parseJudgment(message: string) {
  const value: unknown = JSON.parse(message);
  const objects: Set<string>[] = [];
  for (const [token] of message.matchAll(/"(?:[^"\\]|\\.)*"\s*:?|[{}]/gu)) {
    if (token === "{") objects.push(new Set());
    else if (token === "}") objects.pop();
    else if (token.endsWith(":")) {
      const key = JSON.parse(token.slice(0, -1));
      const fields = objects.at(-1)!;
      if (fields.has(key))
        throw new CodexSecurityError("Duplicate key in patch rating response.");
      fields.add(key);
    }
  }
  return judgmentSchema.parse(value);
}

// Only completed command events from the current judge thread supply evidence.
// The judge never receives the expected trees as part of its prompt.
function verifiedCalls(
  outputs: string[],
  entries: Record<string, JudgeWorkspace>,
) {
  const missing = new Set(Object.keys(entries));
  for (const output of outputs) {
    for (const line of output.split(/\r?\n/u)) {
      const [marker, id, tree, ...extra] = line.split(" ");
      if (
        marker === "MULTI_PASS_PATCH_TREE" &&
        id &&
        tree &&
        !extra.length &&
        entries[id]?.tree === tree
      )
        missing.delete(id);
    }
  }
  if (missing.size)
    throw new CodexSecurityError(
      "Judge did not verify the applied trees for patch IDs " +
        [...missing].join(", "),
    );
  return outputs.length;
}

// Keep complete prior rounds, including diffs, outside the prompt.
async function writeHistory(directory: string, history: RoundRecord[]) {
  const paths: string[] = [];
  for (const record of history) {
    const path = join(directory, `round_${record.round}.json`);
    await writeFile(path, JSON.stringify(record));
    paths.push(path);
  }
  return paths;
}

async function description(path: string) {
  const selected = await lstat(path, { bigint: true }).catch(nullIfMissingFile);
  if (selected?.isFile()) {
    const text = await readSelectedFile(path, selected, "PR description");
    if (text.trim()) return text;
  }
  throw new CodexSecurityError(
    "Solver did not produce a nonempty PR description.",
  );
}

export function createBackend(
  source: WorkspaceSource,
  finding: string,
  run: RunPatchTurn,
): Backend {
  const input = { finding, base_commit: source.commit };
  function turn(
    signal: AbortSignal,
    role: PatchRole["role"],
    directory: string,
    context: object,
    schema: z.ZodType,
  ) {
    const outputSchema = z.toJSONSchema(schema) as JsonObject;
    delete outputSchema["$schema"];
    return runPatchTurn(run, signal, {
      role,
      directory,
      context: { ...input, ...context },
      outputSchema,
    });
  }
  return {
    solve(history, previous, signal, _round, onRetry) {
      return withCheckout(
        { ...source, signal },
        previous?.output.patch,
        async (repo, capturePatch) => {
          const path = join(dirname(repo), "pr_description.md");
          const context = {
            shared_history: await writeHistory(dirname(repo), history),
            previous_candidate_id: previous?.candidate_id ?? null,
            pr_description_path: path,
          };
          let correction: object | undefined;
          for (;;) {
            const { message, verifiedCalls } = await turn(
              signal,
              "solver",
              repo,
              { ...context, ...correction },
              solverReportSchema,
            );
            const { outcome, ...report } = solverReportSchema.parse(
              JSON.parse(message),
            );
            let problem = "The captured diff against base_commit is empty.";
            try {
              const patch = await capturePatch();
              if (outcome === "already_fixed") {
                const evidence = alreadyFixedSchema.safeParse({
                  ...report,
                  verifiedCalls,
                });
                if (history.length)
                  problem =
                    "A refinement must return a patch against base_commit.";
                else if (patch)
                  problem =
                    "An already_fixed report requires an unchanged checkout.";
                else if (!evidence.success)
                  problem =
                    "Inspect the base with a successful command and report the existing fix, check and observed result.";
                else return { already_fixed: evidence.data };
              } else if (patch.trim()) {
                const pr_desc_md = await description(path);
                return {
                  candidate_id: sha256Text(patch),
                  output: { patch, pr_desc_md },
                  report,
                };
              }
            } catch (error) {
              if (!(error instanceof CandidateExportError)) throw error;
              problem = error.message;
            }
            if (correction)
              throw new CodexSecurityError(
                "Invalid solver patch after one correction. " + problem,
              );
            onRetry?.();
            correction = {
              previous_solver_report: { outcome, ...report },
              deliverable_correction: problem,
            };
          }
        },
        "solver",
      );
    },
    review(role, candidate, signal) {
      return withCheckout(
        { ...source, signal },
        candidate.output.patch,
        async (repo) => {
          const context = {
            candidate_id: candidate.candidate_id,
            candidate_patch_path: join(dirname(repo), "candidate.patch"),
            pr_description: candidate.output.pr_desc_md,
            solver_report: candidate.report,
          };
          const { message } = await turn(
            signal,
            role,
            repo,
            context,
            reviewSchema,
          );
          return reviewSchema.parse(JSON.parse(message));
        },
      );
    },
    rank(attempts, history, reassess, signal, _round, alreadyFixed) {
      const patches = Object.fromEntries(
        attempts.map(({ candidate }) => [
          candidate.patch_id,
          candidate.output.patch,
        ]),
      );
      return withJudge(
        { ...source, signal },
        patches,
        async (directory, entries) => {
          const inputs = join(directory, "input");
          await mkdir(inputs);
          await writeFile(join(inputs, "vuln_report.md"), finding);
          const context = {
            inputs_directory: inputs,
            repository_root: join(directory, "repo"),
            already_fixed_reports: alreadyFixed,
            shared_history: await writeHistory(directory, history),
            candidates: Object.fromEntries(
              attempts.map(({ candidate, reviews }) => {
                const { patch_id, report, output } = candidate;
                const entry = entries[patch_id]!;
                return [
                  patch_id,
                  {
                    repository_root: entry.path,
                    patch_path: entry.patch_path,
                    pr_description: output.pr_desc_md,
                    solver_report: report,
                    reviews,
                  },
                ];
              }),
            ),
            workspace_verification_command: Object.values(entries)
              .map((e) => e.inspection_command)
              .join("\n"),
            scoring_rubric: flow.scoringRubric,
            selection_threshold: flow.acceptThreshold,
            selection_rule: "score >= selection_threshold",
            reassess,
          };
          // Codex requires explicit properties for every submitted ID.
          const schema = judgmentSchema
            .extend({
              ratings: z.strictObject(
                Object.fromEntries(
                  Object.keys(patches).map((key) => [key, ratingSchema]),
                ),
              ),
            })
            .meta({ title: "AgenticBatchRatings" });
          const { message, commandOutputs } = await turn(
            signal,
            "judge",
            directory,
            context,
            schema,
          );
          return {
            ...parseJudgment(message),
            verifiedCalls: verifiedCalls(commandOutputs, entries),
          };
        },
      );
    },
  };
}
