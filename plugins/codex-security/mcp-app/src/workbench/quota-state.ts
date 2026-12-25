import type { SQLOutputValue } from "node:sqlite";
import * as z from "zod/v4";
import { discoveryDeadlineAt } from "../deep-scan/deadline.ts";

// Only plugin-owned scans can keep their parent running during a quota pause.
// The SDK owns completion and failure for launches with a saved CLI recipe.
export const pluginRunning = `scans.mode='deep' AND scans.status='running' AND scans.canceled_at IS NULL
  AND scans.recipe_json IS NULL AND scans.seal_manifest_digest IS NULL`;

export const hasSnapshot = `scans.target_snapshot_digest IS NOT NULL
  AND (scans.target_revision='unversioned' OR length(json_extract(scans.source_scopes_json,'$.deepScanGitInventory'))>0)`;

// Legacy interruptions are terminal. The pause marker survives resume for
// log attribution, so require a nonterminal interruption as well.
export const usagePause = `run.status='interrupted' AND run.phase!='terminal'
  AND typeof(run.coordinator_generation)='integer' AND run.coordinator_generation>=1
  AND run.coordinator_generation<${Number.MAX_SAFE_INTEGER}
  AND ${pluginRunning} AND json_type(scans.source_scopes_json,'$.quotaPausedAt')='text'
  AND ${hasSnapshot}`;

export const pauseDetails = `CASE WHEN ${usagePause} THEN
  CASE WHEN typeof(run.created_at)='text' AND run.max_time_hours>0 AND run.max_time_hours<=96
    THEN json_array(run.coordinator_generation,run.created_at,run.max_time_hours)
    ELSE json_array(run.coordinator_generation) END END`;

const savedPause = z.tuple([
  z.int().positive(),
  z.string().optional(),
  z.number().optional(),
]);

export function pausedProgress(details: SQLOutputValue) {
  if (typeof details !== "string") return;
  const [generation, start, hours] = savedPause.parse(JSON.parse(details));
  const deadline = discoveryDeadlineAt(start, hours);
  return {
    pauseReason: "usage_limit",
    resumeAvailable: deadline !== undefined,
    ...(deadline && {
      resumeGeneration: generation,
      discoveryDeadlineAt: deadline,
    }),
  };
}
