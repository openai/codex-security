// Only plugin-owned scans can keep their parent running during a quota pause.
// The SDK owns completion and failure for launches with a saved CLI recipe.
export const pluginRunning = `scans.mode='deep' AND scans.status='running' AND scans.canceled_at IS NULL
  AND scans.recipe_json IS NULL AND scans.seal_manifest_digest IS NULL`;

export const hasSnapshot = `scans.target_snapshot_digest IS NOT NULL
  AND (scans.target_revision='unversioned' OR length(json_extract(scans.source_scopes_json,'$.deepScanGitInventory'))>0)`;

export const canPause = `${pluginRunning} AND ${hasSnapshot}`;

export function pausedProgress(generation: unknown) {
  return generation
    ? {
        resumeAvailable: true,
        pauseReason: "usage_limit",
        resumeGeneration: Number(generation),
      }
    : {};
}

export const replacedAttempt =
  "coordinator_shutdown_recovered: replacement attempt required";
