/* Generated from plugin scan-time-budget.ts. Run `pnpm generate:models`. */
import { readFile } from "node:fs/promises";
import { join } from "node:path";

export interface ScanTimeBudget {
  budgetMinutes: number;
  startedAt: string;
  deadlineAt: string;
}

export function readScanTimeBudgetPolicy(pluginRoot: string): Promise<string> {
  return readFile(
    join(pluginRoot, "references", "investigation-time-budget.md"),
    "utf8",
  );
}

export function scanTimeBudget(
  maxTimeMinutes: number,
  startedMs = Date.now(),
): ScanTimeBudget {
  // Add the fractional minute separately so short allowances survive Date's
  // millisecond precision even when the start time is a large epoch value.
  const micros = Math.round((maxTimeMinutes % 1) * 60_000_000);
  const deadline = new Date(
    startedMs + Math.trunc(maxTimeMinutes) * 60_000 + Math.floor(micros / 1000),
  );
  const remainder = micros % 1000;
  const iso = deadline.toISOString();
  return {
    budgetMinutes: maxTimeMinutes,
    startedAt: new Date(startedMs).toISOString(),
    deadlineAt: remainder
      ? iso.slice(0, -1) + String(remainder).padStart(3, "0") + "Z"
      : iso,
  };
}

export function renderScanTimeBudgetPolicy(
  template: string,
  timing: ScanTimeBudget,
): string {
  return template.replace(
    /\{\{(budgetMinutes|startedAt|deadlineAt)\}\}/gu,
    (_, key: keyof ScanTimeBudget) => String(timing[key]),
  );
}
