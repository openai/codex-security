import { isDeepStrictEqual } from "node:util";
import {
  validateExperiment,
  type ExperimentConfig,
  type RunRecord,
} from "./experiment.mts";

interface Trial {
  experiment: Required<ExperimentConfig> & {
    source: Record<string, string>;
    evaluator: Record<string, string>;
    plugin: Record<string, string>;
    sdk: Record<string, string>;
    codexExecutable: { files: { path: string; sha256: string }[] };
  };
  runs: RunRecord[];
}

function indexTrial({ experiment, runs }: Trial) {
  const { reasoningEffort, ...conditions } = experiment;
  const { pairs, budgetMinutes } = validateExperiment(experiment);
  if (
    !reasoningEffort ||
    !experiment.codexExecutable?.files?.length ||
    [
      conditions.source,
      conditions.evaluator,
      conditions.plugin,
      conditions.sdk,
    ].some((snapshot) => !snapshot || !Object.keys(snapshot).length)
  )
    throw new Error(
      "Use the saved experiment.json with effort and runtime snapshots.",
    );

  const records = new Map<string, RunRecord>();
  for (const run of runs) {
    const { pair, variant } = run;
    const key = `${pair}-${variant}`;
    if (
      !Number.isSafeInteger(pair) ||
      pair < 1 ||
      pair > pairs ||
      (variant !== "baseline" && variant !== "time-aware") ||
      run.reasoningEffort !== reasoningEffort ||
      run.advisoryBudgetMinutes !==
        (variant === "baseline" ? null : budgetMinutes)
    ) {
      throw new Error(`Attempt does not match the saved experiment: ${key}`);
    }
    if (records.has(key)) throw new Error(`Duplicate attempt: ${key}`);
    records.set(key, run);
  }
  return { reasoningEffort, conditions, records };
}

/** Match two saved time-budget experiments that vary only the requested effort.
 * Pass each report directory's parsed { experiment, runs } JSON files.
 * A null slot means no result was saved. Keep failed attempts in the comparison.
 */
export function pairEffortRuns(control: Trial, candidate: Trial) {
  const left = indexTrial(control);
  const right = indexTrial(candidate);
  if (
    left.reasoningEffort === right.reasoningEffort ||
    !isDeepStrictEqual(left.conditions, right.conditions)
  ) {
    throw new Error("Only reasoningEffort should differ between experiments.");
  }
  const rows = [];
  for (let pair = 1; pair <= left.conditions.pairs; pair++) {
    for (const variant of ["baseline", "time-aware"] as const) {
      const key = `${pair}-${variant}`;
      rows.push({
        pair,
        variant,
        control: left.records.get(key) ?? null,
        candidate: right.records.get(key) ?? null,
      });
    }
  }
  return rows;
}
