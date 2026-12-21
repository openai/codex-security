import { isRecord } from "./record.js";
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
// Model markers report file counts only. Review counts come from the host.
export const hostedProgressSchema = scanProgressSchema
  .safeExtend({
    reviewItems: z
      .strictObject({ completed: count, total: count })
      .refine(({ completed, total }) => completed <= total)
      .optional(),
  })
  .strict();

const dispatchSchema = z
  .object({ phase: workerPhaseSchema, planned: count, started: count })
  .refine(({ started, planned }) => started <= planned);

/** Review counts refer to saved reviews or coverage surfaces, which may span files. */
export interface ScanProgress extends z.infer<typeof hostedProgressSchema> {}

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
  let listIndent = "";
  const source = text.split(/\r\n?|\n/u);
  for (const [index, line] of source.entries()) {
    // List contents (including nested fences) cannot contain a column-zero
    // marker. On dedent, look for a new top-level fence on the same line.
    if (!fence && line.trim()) {
      if (listIndent && (line.startsWith(listIndent) || /^ *\t/u.test(line)))
        continue;
      const item = /^ {0,3}(?:[-+*]|(\d{1,9})[.)]) {1,4}(?=\S)/u.exec(line);
      // Horizontal rules and numbered paragraph continuations aren't lists.
      const paragraph = !listIndent && source[index - 1]?.trim();
      listIndent =
        item &&
        !(paragraph && item[1] && item[1] !== "1") &&
        !/^ *([-*])(?:\s*\1){2,}\s*$/u.test(line)
          ? " ".repeat(item[0].length)
          : "";
    }
    const delimiter = /^ {0,3}(`{3,}|~{3,})(.*)$/u.exec(line);
    if (delimiter !== null) {
      const run = delimiter[1]!;
      if (fence === null) {
        // A backtick fence cannot contain backticks in its info string.
        if (run[0] === "`" && delimiter[2]!.includes("`")) continue;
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
