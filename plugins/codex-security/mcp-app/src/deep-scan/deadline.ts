import { completionTime } from "../workbench/completion-time.ts";

export function discoveryCutoff(
  start: number,
  maxTimeHours = 96,
  timeoutMs = maxTimeHours * 60 * 60 * 1_000,
) {
  return start + timeoutMs;
}

// Report the first millisecond when rejoining cannot start discovery.
// Without a saved start time, the coordinator's fallback depends on when it starts.
export function discoveryDeadlineAt(createdAt?: string, maxTimeHours?: number) {
  if (!createdAt || !completionTime(createdAt)) return;
  const cutoff = discoveryCutoff(Date.parse(createdAt), maxTimeHours);
  return new Date(Math.ceil(cutoff)).toJSON() ?? undefined;
}
