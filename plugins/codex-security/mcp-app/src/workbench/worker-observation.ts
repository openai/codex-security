import { hash } from "node:crypto";
import { basename, dirname, join, relative, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { contractJson } from "../contract-json";
import { isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import {
  readCompletionFile,
  readCompletionArtifact,
  type CompletionScan,
} from "./completion-binding";
import { completionDocument, simpleParent } from "./completion-parent";
import { trustedRoot } from "./finding-artifacts";

type Fields = Record<string, unknown>;
export type Observations = {
  sources: Record<string, { digest: string; observedAtNs: string }>;
  heads: Record<string, string>;
};
export type WorkerDraft = {
  workerId: string;
  attempt: number;
  accepted: boolean;
  findings: Fields[];
  review: Fields;
};

export function savedWorkers(db: DatabaseSync, scanId: string) {
  // Keep opaque IDs and paths intact across SQLite bindings.
  return db
    .prepare(
      `SELECT json_object('id',id,'kind',kind,'status',status,'attempt',attempt,
    'artifactDir',artifact_dir,'resultManifestPath',result_manifest_path) AS item
    FROM deep_scan_workers WHERE scan_id=? ORDER BY created_at,id`,
    )
    .all(scanId)
    .map(
      (row) =>
        JSON.parse(String(row.item)) as {
          id: string;
          kind: string;
          status: string;
          attempt: number;
          artifactDir: string;
          resultManifestPath: string | null;
        },
    );
}

// Only current, independent discovery results can be joined without
// reconciling archived attempts, reducer decisions or candidate ancestry.
export function observeWorkers(
  db: DatabaseSync,
  scan: CompletionScan,
  preserveReduction = false,
) {
  const dir = String(scan.scan_dir);
  if (scan.mode !== "deep" || basename(dir).includes(".previous-")) return;
  const rows = savedWorkers(db, String(scan.id));
  const workers = preserveReduction
    ? rows.filter(
        (row) => row.kind === "discovery" && row.status === "canceled",
      )
    : rows;
  if (!workers.length && preserveReduction) return;
  const drafts: WorkerDraft[] = [];
  const observations: Observations = { sources: {}, heads: {} };
  const saved = new Map<string, Buffer>();
  const root = openScanReadRoot(dir, true);
  try {
    if (!trustedRoot(dir, root)) return;
    function names(path: string) {
      try {
        return root.readDirectory(path).map((item) => item.name.toString());
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
        throw error;
      }
    }
    function read(path: string) {
      const file = readCompletionArtifact(dir, path);
      if (!file) return;
      const value = completionDocument(file.data);
      if (!value) throw new Error("Unsupported worker evidence.");
      return {
        value,
        observedAtNs: String(file.modified),
        digest: hash("sha256", contractJson(value)),
      };
    }
    const roots: string[] = [];
    for (const row of workers) {
      const path = relative(dir, row.artifactDir);
      if (
        row.kind !== "discovery" ||
        !Number.isSafeInteger(row.attempt) ||
        row.attempt < 0 ||
        resolve(row.artifactDir) !== row.artifactDir ||
        !path.startsWith("artifacts/") ||
        path.includes("\\") ||
        (row.resultManifestPath !== null &&
          row.resultManifestPath !== join(row.artifactDir, "result.json")) ||
        roots.some(
          (previous) =>
            previous === path ||
            path.startsWith(previous + "/") ||
            previous.startsWith(path + "/"),
        )
      )
        return;
      roots.push(path);
      const attempts = basename(path) === "output" ? dirname(path) : path;
      if (names(attempts + "/attempts").length) return;
      const resultName = path + "/result.json";
      const result = read(resultName);
      const head = read(path + "/checkpoint-head.json");
      const files = names(path + "/checkpoints");
      const snapshots = names(path + "/checkpoint-heads");
      if (
        files.length > 1 ||
        snapshots.length > 1 ||
        (!head && snapshots.length) ||
        (head &&
          (Object.keys(head.value).length !== 1 ||
            typeof head.value.checkpoint !== "string" ||
            head.value.checkpoint !== files[0]))
      )
        return;
      let payload = result?.value;
      if (result)
        observations.sources[resultName] = {
          digest: result.digest,
          observedAtNs: result.observedAtNs,
        };
      if (files.length) {
        const name = files[0]!;
        if (!/^[0-9a-f]{64}\.json$/u.test(name)) return;
        const key = path + "/checkpoints/" + name;
        const checkpoint = read(key);
        if (
          !checkpoint ||
          (payload && !isDeepStrictEqual(checkpoint.value, payload))
        )
          return;
        observations.sources[key] = {
          digest: checkpoint.digest,
          observedAtNs: checkpoint.observedAtNs,
        };
        payload = checkpoint.value;
      }
      if (head) {
        const bytes = Buffer.from(
          contractJson({
            checkpoint: head.value.checkpoint,
            observedAtNs: head.observedAtNs,
          }),
        );
        const digest = hash("sha256", bytes),
          key = path + "/checkpoint-heads/" + digest + ".json";
        if (
          snapshots.length &&
          (snapshots[0] !== basename(key) ||
            !readCompletionFile(dir, key)?.equals(bytes))
        )
          return;
        if (!snapshots.length) saved.set(key, bytes);
        observations.heads[path] = key;
        observations.sources[key] = { digest, observedAtNs: head.observedAtNs };
      }
      if (!payload) continue;
      // A published reducer or a partial result with revision history
      // cannot be treated as this worker's independent observation.
      if (
        payload.scanId !== scan.id ||
        Object.keys(payload).some(
          (key) =>
            ![
              "scanId",
              "findings",
              "reviewState",
              "coverage",
              "complete",
              "scope",
            ].includes(key),
        ) ||
        !Array.isArray(payload.findings) ||
        !payload.findings.every(isRecord)
      )
        return;
      const review =
        "reviewState" in payload ? payload.reviewState : payload.coverage;
      if (!isRecord(review) || !simpleParent(payload.findings, review)) return;
      drafts.push({
        workerId: row.id,
        attempt: row.attempt,
        findings: payload.findings,
        review,
        accepted:
          !!result &&
          payload.complete !== false &&
          row.status === "succeeded" &&
          row.resultManifestPath !== null,
      });
    }
    root.verify();
    return { drafts, observations, saved };
  } finally {
    root.close();
  }
}
