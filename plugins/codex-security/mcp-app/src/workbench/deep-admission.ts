import { pausedGeneration } from "./quota-state";
import type { DatabaseSync } from "node:sqlite";
import { hash } from "node:crypto";
import { coordinatorLeaseLive, DeepStateUnavailable } from "./deep-coordinator";
import { asciiJsonArray } from "../helpers/json";
import { historicalTime } from "./completion-time";

export function existingDeepScan(
  db: DatabaseSync,
  threadId: string,
  repository: string,
  scope: string,
) {
  return db
    .prepare(
      `
    SELECT s.id FROM scans s JOIN workspaces w ON w.id=s.workspace_id
    WHERE (w.thread_id=? OR w.thread_id IS NULL) AND coalesce(s.deep_scan_owner_thread_id,w.thread_id)=?
      AND s.target_path=? AND s.scope=? AND s.mode='deep' AND s.status='running'
    ORDER BY s.updated_at DESC,s.started_at DESC,s.id LIMIT 1`,
    )
    .get(threadId, threadId, repository, scope);
}

export function otherRunningDeepScans(
  database: DatabaseSync,
  scanId: string | null,
) {
  const now = Date.now();
  const cutoff = now - 96 * 3600000;
  const rows = database
    .prepare(
      `
    SELECT json_object('scanId',id,'startedAt',started_at,'updatedAt',updated_at,
      'phase',phase,'targetPath',target_path) AS data
    FROM scans WHERE mode='deep' AND status='running' AND id IS NOT ?
    AND NOT EXISTS (SELECT 1 FROM deep_scan_runs run WHERE scan_id=scans.id AND ${pausedGeneration} IS NOT NULL)
    ORDER BY updated_at DESC, started_at DESC, id
  `,
    )
    .all(scanId);
  const idle = (scan: Record<string, string>) => {
    if (scan.phase !== "preflight") return false;
    const old = (at: string) => {
      // Never suppress consent if a legacy timestamp cannot establish inactivity.
      const updated = historicalTime(at);
      return (
        updated !== null &&
        updated.second * 1000 + Number("0." + updated.fraction) * 1000 < cutoff
      );
    };
    if (!old(scan.updatedAt)) return false;
    const run = database
      .prepare(
        `SELECT r.updated_at,r.coordinator_generation,json_quote(s.scan_dir) AS dir
       FROM deep_scan_runs r JOIN scans s ON s.id=r.scan_id WHERE s.id=?`,
      )
      .get(scan.scanId);
    if (!run) return true;
    const updatedAt = String(run.updated_at);
    if (!old(updatedAt)) return false;
    return !coordinatorLeaseLive(
      database,
      JSON.parse(String(run.dir)),
      scan.scanId,
      { coordinatorGeneration: Number(run.coordinator_generation), updatedAt },
      new Date(now).toISOString(),
    );
  };
  const scans = [];
  for (const row of rows) {
    const scan = JSON.parse(String(row.data)) as Record<string, string>;
    try {
      if (idle(scan)) continue;
    } catch (error) {
      if (!(error instanceof DeepStateUnavailable)) throw error;
    }
    scans.push(scan);
  }
  return scans;
}

export function concurrentConfirmation(db: DatabaseSync, confirmed?: string[]) {
  const scans = otherRunningDeepScans(db, null);
  if (scans.some((scan) => !confirmed?.includes(scan.scanId)))
    return { confirmationRequired: true, otherRunningDeepScans: scans };
}

// Hash the original configuration text, preserving historical spacing and
// ASCII escaping. An existing launch changes updated_at, but keeps the setup.
export function workspaceVersion(db: DatabaseSync, id: string) {
  const row = db
    .prepare(
      `SELECT updated_at,json_array(id,thread_id,target_id,target_path,default_mode,
    default_scope,user_context,deep_scan_config_json) AS setup FROM workspaces WHERE id=?`,
    )
    .get(id)!;
  const digest = hash("sha256", asciiJsonArray(JSON.parse(String(row.setup))));
  return { digest, version: digest + "." + row.updated_at };
}
