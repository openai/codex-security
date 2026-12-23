import { discoveryDeadlineAt } from "../deep-scan/deadline.ts";

// Only plugin-owned scans can keep their parent running during a quota pause.
// The SDK owns completion and failure for launches with a saved CLI recipe.
export const pluginRunning = `scans.mode='deep' AND scans.status='running' AND scans.canceled_at IS NULL
  AND scans.recipe_json IS NULL AND scans.seal_manifest_digest IS NULL`;

export const hasSnapshot = `scans.target_snapshot_digest IS NOT NULL
  AND (scans.target_revision='unversioned' OR length(json_extract(scans.source_scopes_json,'$.deepScanGitInventory'))>0)`;

// Legacy interruptions are terminal. The pause marker survives resume for
// log attribution, so require a nonterminal interruption as well.
export const pausedGeneration = `CASE WHEN run.status='interrupted' AND run.phase!='terminal'
  AND ${pluginRunning} AND json_type(scans.source_scopes_json,'$.quotaPausedAt')='text'
  AND ${hasSnapshot} THEN run.coordinator_generation END`;

export const pauseDetails = `CASE WHEN ${pausedGeneration} THEN
  CASE WHEN typeof(run.created_at)='text' AND run.max_time_hours>0 AND run.max_time_hours<=96
    THEN json_array(run.coordinator_generation,run.created_at,run.max_time_hours)
    ELSE json_array(run.coordinator_generation) END END`;

export function pausedProgress(details: unknown) {
  if (!details) return {};
  const [generation, start, hours] = JSON.parse(String(details));
  const deadline = discoveryDeadlineAt(start, hours);
  return {
    resumeAvailable: true,
    pauseReason: "usage_limit",
    resumeGeneration: generation,
    ...(deadline && { discoveryDeadlineAt: deadline }),
  };
}
