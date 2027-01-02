import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { normalizedScanRelativePath } from "../contract-values";
import { transaction } from "./transaction";

const observations = z.object({
  scanId: z.string(),
  files: z.array(
    z.object({
      path: z
        .string()
        .refine((path) => normalizedScanRelativePath(path) === path),
      threadId: z.string().min(1),
      callId: z.string().min(1),
    }),
  ),
});

export function observedFileSummary(db: DatabaseSync, scanId: string) {
  const row = db
    .prepare(
      `
    SELECT observed_files_read_at AS observedAt,
      (SELECT count(*) FROM scan_observed_files WHERE scan_id = scans.id) AS count
    FROM scans WHERE id = ?`,
    )
    .get(scanId);
  if (!row) throw new Error("Codex Security scan not found.");
  return {
    count: row.observedAt === null ? null : row.count,
    observedAt: row.observedAt,
  };
}

// A resumed scan can have only a subset of its previous session logs.
export function recordObservedFiles(
  db: DatabaseSync,
  input: unknown,
  timestamp: string,
) {
  const { scanId, files } = observations.parse(input);
  return transaction(db, "BEGIN IMMEDIATE", () => {
    const save = db.prepare(`
      INSERT INTO scan_observed_files (scan_id, path, thread_id, call_id)
      VALUES (?, ?, ?, ?) ON CONFLICT (scan_id, path) DO NOTHING`);
    for (const { path, threadId, callId } of files)
      save.run(scanId, path, threadId, callId);
    db.prepare("UPDATE scans SET observed_files_read_at = ? WHERE id = ?").run(
      timestamp,
      scanId,
    );
    return observedFileSummary(db, scanId);
  });
}
