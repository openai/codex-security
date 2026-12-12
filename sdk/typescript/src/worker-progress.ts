import { asRecord, isRecord } from "./record.js";
import { parseJson } from "./value.js";
import { z } from "zod";

const WORKER_STATUS_PREFIX = "CODEX_SECURITY_WORKER_STATUS ";
const SCAN_PROGRESS_PREFIX = "CODEX_SECURITY_SCAN_PROGRESS ";
const workerPhaseSchema = z.enum([
  "ranking",
  "file_review",
  "validation",
  "attack_path",
]);

export type ScanWorkerPhase = z.infer<typeof workerPhaseSchema>;

export const scanPhaseSchema = z.enum([
  "preflight",
  "threat_model",
  "discovery",
  "validation",
  "attack_path",
  "reporting",
]);
export type ScanPhase = z.infer<typeof scanPhaseSchema>;

const count = z.number().int().nonnegative();
const scanProgressSchema = z
  .object({ phase: scanPhaseSchema, filesCompleted: count, filesTotal: count })
  .refine(({ filesCompleted, filesTotal }) => filesCompleted <= filesTotal);
const dispatchSchema = z
  .object({ phase: workerPhaseSchema, planned: count, started: count })
  .refine(({ started, planned }) => started <= planned);

export interface ScanProgress extends z.infer<typeof scanProgressSchema> {
  /** Saved reviews or coverage surfaces; these are not necessarily files. */
  reviewItems?: { completed: number; total: number };
}

export function scanProgressCount(progress: ScanProgress): {
  label: "files" | "reviews";
  completed: number;
  total: number;
} {
  if (progress.reviewItems !== undefined && progress.reviewItems.total > 0) {
    return { label: "reviews", ...progress.reviewItems };
  }
  return {
    label: "files",
    completed: progress.filesCompleted,
    total: progress.filesTotal,
  };
}

export function formatScanProgressCount(
  progress: ScanProgress,
  style: "phase" | "status" | "component",
): string {
  const { label, completed, total } = scanProgressCount(progress);
  const totalText = total.toLocaleString("en-US");
  if (label === "files" && completed === 0) {
    if (style === "component")
      return total === 0 ? "0 files" : `—/${totalText} files`;
    return style === "phase"
      ? `${totalText} ${total === 1 ? "file" : "files"} inventoried`
      : `File inventory: ${totalText}`;
  }
  const ratio = `${completed.toLocaleString("en-US")}/${totalText}`;
  return style !== "status"
    ? `${ratio} ${label}`
    : `${label === "reviews" ? "Reviews" : "Files"}: ${ratio}`;
}

export function scanPhaseLabel(value: ScanWorkerPhase | ScanPhase): string {
  return {
    preflight: "preflight",
    threat_model: "building threat model",
    discovery: "reviewing files",
    ranking: "ranking scan targets",
    file_review: "reviewing files",
    validation: "validating findings",
    attack_path: "analyzing attack paths",
    reporting: "writing report",
  }[value];
}

/** Dispatch counts depend on model-emitted markers. */
export type ScanWorkerStatus = {
  kind: "dispatch";
} & z.infer<typeof dispatchSchema>;

export function workerStatusFromEvent(
  event: Readonly<Record<string, unknown>>,
): ScanWorkerStatus | null {
  if (event["type"] !== "item.completed" || !isRecord(event["item"])) {
    return null;
  }
  const item = event["item"];
  if (item["type"] === "agent_message") return dispatchStatus(item);
  return null;
}

export function scanProgressUpdatesFromEvent(
  event: Readonly<Record<string, unknown>>,
): ScanProgress[] {
  if (event["type"] !== "item.completed" || !isRecord(event["item"])) {
    return [];
  }
  const item = event["item"];
  const output =
    item["type"] === "agent_message"
      ? item["text"]
      : item["type"] === "command_execution"
        ? item["aggregated_output"]
        : null;
  return typeof output === "string" ? scanProgressUpdatesFromText(output) : [];
}

export function scanProgressUpdatesFromText(output: string): ScanProgress[] {
  const updates: ScanProgress[] = [];
  for (const line of linesOutsideFences(output)) {
    if (!line.startsWith(SCAN_PROGRESS_PREFIX)) continue;
    const progress = scanProgressFromMarker(line);
    if (progress !== null) updates.push(progress);
  }
  return updates;
}

/** Return lines outside Markdown fences so quoted markers are not read as live. */
function linesOutsideFences(text: string): string[] {
  const lines: string[] = [];
  let fence: { marker: string; length: number } | null = null;
  for (const line of text.split(/\r?\n/u)) {
    const delimiter = /^\s*(`{3,}|~{3,})(.*)$/u.exec(line);
    if (delimiter !== null) {
      const run = delimiter[1]!;
      if (fence === null) {
        fence = { marker: run[0]!, length: run.length };
      } else if (
        run[0] === fence.marker &&
        run.length >= fence.length &&
        delimiter[2]!.trim() === ""
      ) {
        fence = null;
      }
      continue;
    }
    if (fence === null) lines.push(line);
  }
  return lines;
}

function scanProgressFromMarker(marker: string): ScanProgress | null {
  const parsed = scanProgressSchema.safeParse(
    parseJson(() => marker.slice(SCAN_PROGRESS_PREFIX.length)),
  );
  return parsed.success ? parsed.data : null;
}

function dispatchStatus(
  item: Readonly<Record<string, unknown>>,
): ScanWorkerStatus | null {
  if (typeof item["text"] !== "string") return null;
  const markers = linesOutsideFences(item["text"]).filter((line) =>
    line.startsWith(WORKER_STATUS_PREFIX),
  );
  const marker = markers[0];
  if (markers.length !== 1 || marker === undefined) return null;
  const parsed = dispatchSchema.safeParse(
    parseJson(() => marker.slice(WORKER_STATUS_PREFIX.length)),
  );
  return parsed.success ? { kind: "dispatch", ...parsed.data } : null;
}

/** An attempt on the parent stream, numbered by first observation in this run. */
export type ScanWorkerSpawnEvent =
  | { kind: "dispatch"; attempt: number }
  | { kind: "failed"; attempt: number; reason: string };

export function createWorkerSpawnObserver(
  notify: (event: ScanWorkerSpawnEvent) => void,
) {
  const attempts = new Map<string, { attempt: number; failed: boolean }>();
  return (event: Readonly<Record<string, unknown>>) => {
    const item = asRecord(event["item"]);
    const id = item?.["id"];
    if (
      item?.["type"] !== "collab_tool_call" ||
      item["tool"] !== "spawn_agent" ||
      typeof id !== "string"
    )
      return;
    const completed = event["type"] === "item.completed";
    const failed = completed && item["status"] === "failed";
    if (
      !failed &&
      event["type"] !== "item.started" &&
      !(completed && item["status"] === "completed")
    )
      return;
    const previous = attempts.get(id);
    if (previous && (!failed || previous.failed)) return;
    const attempt = previous?.attempt ?? attempts.size + 1;
    attempts.set(id, { attempt, failed });
    notify(
      failed
        ? { kind: "failed", attempt, reason: spawnFailureReason(item) }
        : { kind: "dispatch", attempt },
    );
  };
}

function spawnFailureReason(item: Readonly<Record<string, unknown>>): string {
  const error =
    item["error"] ??
    Object.values(asRecord(item["agents_states"]) ?? {}).find(
      (state) => asRecord(state)?.["status"] === "errored",
    );
  const reason = isRecord(error) ? error["message"] : error;
  return typeof reason === "string" && reason.trim() !== ""
    ? reason
    : "Delegated worker failed to start.";
}
