import { randomInt } from "node:crypto";

interface Workload {
  pairId: string;
  repository: string;
  revision: string;
  scope: string;
  runtimeVersion: string;
  cache: string;
  concurrency: number;
  arrivalsPerHour: number;
}

interface Trial {
  baseline: { model: string; reasoningEffort: string };
  candidateEffort: string;
  budgetMinutes: number;
  workloads: Workload[];
  heldOutRepositories: string[];
}

function required(value: string, name: string) {
  if (typeof value !== "string" || !value.trim() || value !== value.trim()) {
    throw new Error(`Expected a nonempty, trimmed ${name}.`);
  }
  return value;
}

function checkedConditions(work: Workload, budgetMinutes: number) {
  if (!Number.isFinite(budgetMinutes) || budgetMinutes <= 0) {
    throw new Error("Expected a positive time allowance in minutes.");
  }
  if (
    !Number.isSafeInteger(work.concurrency) ||
    work.concurrency < 1 ||
    !Number.isFinite(work.arrivalsPerHour) ||
    work.arrivalsPerHour <= 0
  ) {
    throw new Error("Expected positive concurrency and arrival rate.");
  }
  return {
    pairId: required(work.pairId, "pair ID"),
    repository: required(work.repository, "repository"),
    revision: required(work.revision, "revision"),
    scope: required(work.scope, "scope"),
    runtimeVersion: required(work.runtimeVersion, "runtime version"),
    cache: required(work.cache, "cache condition"),
    concurrency: work.concurrency,
    arrivalsPerHour: work.arrivalsPerHour,
    budgetMinutes,
  };
}

/** Keep this schedule private until reviewers have recorded their judgments. */
export function planEffortTrial(
  {
    baseline,
    candidateEffort,
    budgetMinutes,
    workloads,
    heldOutRepositories,
  }: Trial,
  candidateFirst = () => randomInt(2) === 1,
) {
  const model = required(baseline.model, "model");
  const control = required(baseline.reasoningEffort, "baseline effort");
  if (required(candidateEffort, "candidate effort") === control) {
    throw new Error("The two reasoning efforts must differ.");
  }
  const holdout = new Set(heldOutRepositories);
  const repositories = new Set(workloads.map((work) => work.repository));
  if (
    !holdout.size ||
    holdout.size >= repositories.size ||
    [...holdout].some((repo) => !repositories.has(repo))
  ) {
    throw new Error("Reserve a nonempty proper subset of repositories.");
  }
  const pairs = new Set<string>();
  const schedule = workloads.map((work) => {
    const conditions = { ...checkedConditions(work, budgetMinutes), model };
    const { pairId } = conditions;
    if (pairs.has(pairId)) throw new Error(`Duplicate pair ID: ${pairId}`);
    pairs.add(pairId);
    const arms = [
      { ...conditions, arm: "baseline" as const, reasoningEffort: control },
      {
        ...conditions,
        arm: "candidate" as const,
        reasoningEffort: candidateEffort,
      },
    ];
    return candidateFirst() ? arms.reverse() : arms;
  });
  return {
    pilot: schedule.filter(([first]) => !holdout.has(first.repository)).flat(),
    final: schedule.filter(([first]) => holdout.has(first.repository)).flat(),
  };
}

export type ScheduledArm = ReturnType<typeof planEffortTrial>["pilot"][number];

/** Read the workload from a saved row using the planner's checks. */
export function scheduledWorkload(row: ScheduledArm) {
  if (row.arm !== "baseline" && row.arm !== "candidate") {
    throw new Error("Expected a baseline or candidate arm.");
  }
  required(row.model, "model");
  required(row.reasoningEffort, "reasoning effort");
  const { pairId, runtimeVersion, ...conditions } = checkedConditions(
    row,
    row.budgetMinutes,
  );
  return { pairId, arm: row.arm, ...conditions };
}
