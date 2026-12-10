import type { ScheduledArm } from "./effort-plan.mts";
import type { RunRecord } from "./experiment.mts";

type Plan = Pick<ScheduledArm, "runtimeVersion" | "model" | "reasoningEffort">;
type Attempt = Pick<RunRecord, "sessions">;

/** Compare every attempt for one scheduled arm, including retries and failures. */
export function checkRuntime(plan: Plan, attempts: Attempt[]) {
  for (const value of [plan.runtimeVersion, plan.model, plan.reasoningEffort]) {
    if (typeof value !== "string" || !value.trim()) {
      throw new Error(
        "Specify the planned CLI version, model and reasoning effort.",
      );
    }
  }
  if (!attempts.length) throw new Error("No attempts for this scheduled arm.");

  return attempts.map(({ sessions = [] }) => {
    const missing: string[] = [];
    const differences: { field: string; expected: string; observed: string }[] =
      [];
    function compare(field: string, expected: string, observed: string | null) {
      if (typeof observed !== "string" || !observed.trim()) missing.push(field);
      else if (observed !== expected)
        differences.push({ field, expected, observed });
    }

    if (!sessions.some((session) => session.delegated === false))
      missing.push("main session");
    for (const [index, session] of sessions.entries()) {
      const path = `sessions[${index}]`;
      compare(`${path}.cliVersion`, plan.runtimeVersion, session.cliVersion);
      if (!session.turns.length) missing.push(`${path}.turns`);
      for (const [i, turn] of session.turns.entries()) {
        const key = `${path}.turns[${i}]`;
        compare(`${key}.model`, plan.model, turn.model);
        compare(
          `${key}.reasoningEffort`,
          plan.reasoningEffort,
          turn.reasoningEffort,
        );
      }
    }
    return { missing, differences };
  });
}

type Workload = Omit<ScheduledArm, keyof Plan>;

type Observation = { [K in keyof Workload]?: Workload[K] | null };

/** Check one arm against independent scheduler observations in attempt order. */
export function checkTrialAttempts(
  plan: ScheduledArm,
  attempts: (Attempt & { workload?: Observation })[],
) {
  const labels = [
    "pairId",
    "arm",
    "repository",
    "revision",
    "scope",
    "cache",
  ] as const;
  for (const field of labels) {
    if (typeof plan[field] !== "string" || !plan[field].trim()) {
      throw new Error(`Missing planned ${field}.`);
    }
  }
  if (!Number.isSafeInteger(plan.concurrency) || plan.concurrency < 1) {
    throw new Error("Invalid planned concurrency.");
  }
  if (!Number.isFinite(plan.arrivalsPerHour) || plan.arrivalsPerHour <= 0) {
    throw new Error("Invalid planned arrival rate.");
  }
  if (!Number.isFinite(plan.budgetMinutes) || plan.budgetMinutes <= 0) {
    throw new Error("Invalid planned time allowance.");
  }
  const fields = [
    ...labels,
    "concurrency",
    "arrivalsPerHour",
    "budgetMinutes",
  ] as const;
  return checkRuntime(plan, attempts).map((runtime, index) => {
    const { workload } = attempts[index];
    const missing: string[] = [];
    const differences: {
      field: string;
      expected: string | number;
      observed: string | number;
    }[] = [];
    for (const field of fields) {
      const expected = plan[field];
      const observed = workload?.[field];
      if (
        observed == null ||
        (typeof observed === "string" && !observed.trim())
      ) {
        missing.push(field);
      } else if (observed !== expected) {
        differences.push({ field, expected, observed });
      }
    }
    return { runtime, workload: { missing, differences } };
  });
}
