import { completionTime } from "../workbench/completion-time.ts";

export const invalidDeadline =
  "Cannot verify the original discovery deadline. Cancel the paused scan and start a new one after the allowance resets.";

// Saved runs have microsecond precision. Round up once, before adding
// epoch seconds, so discovery, progress and finalization share a cutoff.
export function discoveryCutoff(
  createdAt?: string,
  maxTimeHours = 96,
  timeoutMs = maxTimeHours * 3_600_000,
  fallbackStart = NaN,
) {
  const start = completionTime(createdAt);
  if (!start) return fallbackStart + Math.ceil(timeoutMs);
  const micros = Number(start.fraction.slice(0, 6).padEnd(6, "0"));
  return start.second * 1000 + Math.ceil(micros / 1000 + timeoutMs);
}

export function discoveryDeadlineAt(createdAt?: string, maxTimeHours = 96) {
  if (!Number.isFinite(maxTimeHours) || maxTimeHours <= 0 || maxTimeHours > 96)
    return;
  return (
    new Date(discoveryCutoff(createdAt, maxTimeHours)).toJSON() ?? undefined
  );
}
