interface Plan {
  runtimeVersion: string;
  model: string;
  reasoningEffort: string;
}

interface Attempt {
  sessions?: {
    delegated: boolean;
    cliVersion: string | null;
    turns: { model: string | null; reasoningEffort: string | null }[];
  }[];
}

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
