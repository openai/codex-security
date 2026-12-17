import { writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { z } from "zod";
import { sha256Text } from "../contract-values.js";
import { CodexSecurityError } from "../errors.js";
import type { JsonObject } from "./host.js";
import { runPatchTurn, type PatchRole, type RunPatchTurn } from "./turn.js";
import { flow } from "./prompts.js";
import {
  alreadyFixedSchema,
  judgmentSchema,
  initialJudgmentSchema,
  initialSolverReportSchema,
  ratingSchema,
  reviewSchema,
  solverReportSchema,
  type Backend,
  type RoundRecord,
} from "./contracts.js";
import {
  CandidateExportError,
  withCheckout,
  withJudge,
  type WorkspaceSource,
} from "./workspace.js";

// JSON.parse silently drops the first of two conflicting ratings. After validating
// JSON syntax, check the decoded property names within each individual object.
export function parseJudgment(message: string, hasReports = false) {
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
  return (hasReports ? initialJudgmentSchema : judgmentSchema).parse(value);
}

// Keep complete prior rounds, including diffs, outside the prompt.
async function writeHistory(
  directory: string,
  history: RoundRecord[],
  resume = false,
) {
  const paths: string[] = [];
  for (const record of history) {
    const path = join(directory, `round_${record.round}.json`);
    if (!resume) await writeFile(path, JSON.stringify(record));
    paths.push(path);
  }
  return paths;
}

export function createBackend(
  source: WorkspaceSource,
  finding: string,
  run: RunPatchTurn,
): Backend {
  // This cache lives for one finding, including refinements.
  const workspace = { ...source, cache: {} };
  const { dispatch } = source;
  const input = { finding, base_commit: source.commit };
  function turn(
    signal: AbortSignal,
    role: PatchRole["role"],
    directory: string,
    context: object,
    schema: z.ZodType,
    instructions?: string,
    onCommandOutput?: (output: string) => void,
  ) {
    const outputSchema = z.toJSONSchema(schema) as JsonObject;
    delete outputSchema["$schema"];
    return runPatchTurn(run, signal, {
      role,
      directory,
      context: { ...input, ...context },
      inline: !!dispatch,
      outputSchema,
      instructions,
      onCommandOutput,
    });
  }
  return {
    solve(history, previous, signal, _round, allowNoPatch, onRetry, slot = 1) {
      const schema = allowNoPatch
        ? initialSolverReportSchema
        : solverReportSchema;
      return withCheckout(
        { ...workspace, signal },
        previous?.output.patch,
        async (repo, capturePatch) => {
          const context = {
            shared_history: await writeHistory(
              dirname(repo),
              history,
              dispatch?.resume,
            ),
            previous_candidate_id: previous?.candidate_id ?? null,
          };
          let correction = dispatch?.correction;
          for (;;) {
            const { message, verifiedCalls } = await turn(
              signal,
              "solver",
              repo,
              { ...context, ...correction },
              schema,
              allowNoPatch ? flow.noPatch.solver : undefined,
            );
            // A missing or blank description from an older worker must not
            // reuse a stale file or a prior turn's description on correction.
            const reply = JSON.parse(message);
            const { outcome, pr_desc_md, ...report } = schema.parse({
              ...reply,
              pr_desc_md:
                typeof reply?.pr_desc_md === "string" &&
                reply.pr_desc_md.trim() === ""
                  ? null
                  : (reply?.pr_desc_md ?? null),
            });
            let problem = "The captured diff against base_commit is empty.";
            try {
              const patch = await capturePatch();
              if (outcome === "already_fixed") {
                if (pr_desc_md !== null || patch)
                  throw new CodexSecurityError(
                    "An already_fixed report requires an unchanged checkout and a null PR description.",
                  );
                const evidence = alreadyFixedSchema.safeParse({
                  ...report,
                  verifiedCalls,
                });
                if (!evidence.success)
                  throw new CodexSecurityError(
                    "An already_fixed report requires a successful command, an explanation and observed results.",
                  );
                return { already_fixed: evidence.data };
              }
              if (patch.trim()) {
                if (!pr_desc_md)
                  problem =
                    "Return a nonempty Markdown PR description in pr_desc_md for this patch.";
                else
                  return {
                    candidate_id: sha256Text(patch),
                    output: { patch, pr_desc_md },
                    report,
                  };
              }
            } catch (error) {
              // The correction turn only repairs an invalid patch deliverable.
              if (
                outcome === "already_fixed" ||
                !(error instanceof CandidateExportError)
              )
                throw error;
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
            if (dispatch) dispatch.correction = correction;
          }
        },
        "solver",
        slot,
        previous ? history.at(-1)?.selected_slot : undefined,
      );
    },
    review(role, candidate, signal, slot) {
      return withCheckout(
        { ...workspace, signal },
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
          return JSON.parse(message) as unknown;
        },
        "reviewer",
        slot,
      );
    },
    rank(attempts, history, reassess, signal, _round, alreadyFixed) {
      const hasReports = alreadyFixed.length > 0;
      if (!attempts.length && !hasReports)
        throw new CodexSecurityError("Missing proposals for judgment.");
      const patches = Object.fromEntries(
        attempts.map(({ candidate }) => [
          candidate.patch_id,
          candidate.output.patch,
        ]),
      );
      return withJudge(
        { ...workspace, signal },
        patches,
        async (directory, entries, baseline) => {
          const inspections = new Map<string, typeof baseline>(
            Object.entries(entries),
          );
          if (hasReports) inspections.set("base", baseline);
          const context = {
            repository_root: join(directory, "repo"),
            ...(!source.sequential &&
              !hasReports && {
                baseline_instructions:
                  "The root is a candidate checkout. Inspect the common base with git show HEAD:<path> or compare a candidate to HEAD.",
              }),
            already_fixed_reports: alreadyFixed,
            shared_history: await writeHistory(
              directory,
              history,
              dispatch?.resume,
            ),
            candidates: Object.fromEntries(
              attempts.map(({ candidate, reviews }) => {
                const { patch_id, report, output } = candidate;
                const entry = entries[patch_id]!;
                return [
                  patch_id,
                  {
                    ...(source.sequential
                      ? { commit: entry.commit }
                      : { repository_root: entry.path }),
                    patch_path: entry.patch_path,
                    pr_description: output.pr_desc_md,
                    solver_report: report,
                    reviews,
                  },
                ];
              }),
            ),
            workspace_verification_command: [...inspections.values()]
              .map((e) => e.inspection_command)
              .join("\n"),
            scoring_rubric: flow.scoringRubric,
            selection_threshold: flow.acceptThreshold,
            selection_rule: "score >= selection_threshold",
            reassess,
          };
          // Codex requires explicit properties for every submitted ID.
          const schema = (hasReports ? initialJudgmentSchema : judgmentSchema)
            .extend({
              ratings: z.strictObject(
                Object.fromEntries(
                  Object.keys(patches).map((key) => [key, ratingSchema]),
                ),
              ),
            })
            .meta({ title: "AgenticBatchRatings" });
          // Keep only missing markers. Judge command output can contain entire build logs.
          const missing = new Map(
            [...inspections].map(([id, entry]) => [
              "MULTI_PASS_PATCH_TREE " + id + " " + entry.tree,
              id,
            ]),
          );
          const { message, verifiedCalls } = await turn(
            signal,
            "judge",
            directory,
            context,
            schema,
            hasReports ? flow.noPatch.judge : undefined,
            (output) => {
              if (missing.size)
                for (const line of output.split(/\r?\n/u)) missing.delete(line);
            },
          );
          // A file submission carries no authenticated command events. The
          // checkout verifies each tree before the controller sees the result.
          if (dispatch)
            return {
              ...parseJudgment(message),
              verifiedCalls: inspections.size,
            };
          if (missing.size)
            throw new CodexSecurityError(
              "Judge did not verify the applied trees for " +
                [...missing.values()].join(", "),
            );
          return { ...parseJudgment(message, hasReports), verifiedCalls };
        },
        Object.fromEntries(
          attempts.map(({ candidate, slot }) => [candidate.patch_id, slot]),
        ),
        hasReports,
      );
    },
  };
}
