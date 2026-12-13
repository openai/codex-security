import { iterateRows } from "./sqlite-rows";
import { prepareTargetCheck } from "./checked-target";
import { authorizeContext } from "./scan-owner";
import { lstatSync } from "node:fs";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import { parseJson, requireFiniteNumbers } from "../helpers/json";
import { isRecord } from "../record";
import { readHistory } from "./database";
import { scanFindingLimit, scanFindings } from "./finding-page";
import { scanContract, storedDiffTarget } from "./scan-contract";
import { scanFiles } from "./scan-files";
import { publicRecipe } from "./scan-metadata";
import { scanProgressResult } from "./scan-progress";
import { latestActivity, scanStartKey, storedCost } from "./scan-summary";
import { resolveScanId, scanThreadFields } from "./scan-thread";

type Row = Record<string, SQLOutputValue>;

// SQLite JSON preserves embedded NULs on Node 22. parseJson also preserves
// the full 64 bits of saved device and inode numbers.
function selectRow(columns: string) {
  const args = columns
    .trim()
    .split(/\s+/u)
    .map((name) => `'${name}',${name}`);
  return `json_object(${args.join(",")}) AS data`;
}

const scanColumns = selectRow(`
  id workspace_id parent_scan_id target_path target_id target_revision target_summary target_snapshot_digest
  target_device target_inode repository_generation mode scope diff_target_kind diff_base_revision
  diff_head_revision diff_content_digest scan_dir status updated_at started_at completed_at
  canceled_at log_completed_at cost_json continuation_thread_id failure_message seal_manifest_digest
  handoff_claimed_at handoff_claim_token handoff_status model name reasoning_effort user_context
  investigation_policy completion_warnings_json recipe_json completed_scope_file_count
  finalized_review_json retained_source_digests_json retained_checkpoint_heads_json
`);

const workspaceColumns = selectRow(`
  id target_path target_title target_summary default_scope default_mode user_context
  diff_target_kind diff_base_revision diff_head_revision diff_content_digest
  submitted updated_at deep_scan_config_json
`);

function updatedAt(database: DatabaseSync, scanId: string, ...times: string[]) {
  const management = iterateRows(
    database.prepare(
      `
    SELECT json_quote(MAX(updated_at)) AS time FROM (
      SELECT t.updated_at FROM finding_triage t
      JOIN finding_occurrences o ON o.id=t.occurrence_id WHERE o.scan_id=?
      UNION ALL
      SELECT r.updated_at FROM finding_remediation_attempts r
      JOIN finding_occurrences o ON o.id=r.occurrence_id WHERE o.scan_id=?
    )
    GROUP BY CASE WHEN updated_at GLOB '*T*Z' THEN length(updated_at) ELSE updated_at END
  `,
    ),
    [scanId, scanId],
  );
  for (const row of management) times.push(JSON.parse(String(row.time)));
  let latest = "";
  for (const time of times) {
    const next = latestActivity(latest, time);
    if (next === undefined) return;
    latest = next;
  }
  return latest;
}

export function otherRunningDeepScans(
  database: DatabaseSync,
  scanId: string | null,
) {
  const cutoff = scanStartKey(
    new Date(Date.now() - 96 * 3600000).toISOString(),
  )!;
  const rows = database
    .prepare(
      `
    SELECT json_object('scanId',id,'startedAt',started_at,'updatedAt',updated_at,
      'phase',phase,'targetPath',target_path) AS data
    FROM scans WHERE mode='deep' AND status='running' AND id IS NOT ?
    ORDER BY updated_at DESC, started_at DESC, id
  `,
    )
    .all(scanId);
  const scans = [];
  for (const row of rows) {
    const scan = JSON.parse(String(row.data)) as Record<string, string>;
    if (scan.phase === "preflight") {
      const updated = scanStartKey(scan.updatedAt);
      // Python checks the coordinator lease before dropping old preflights.
      if (!updated || updated === "legacy" || updated < cutoff) return;
    }
    scans.push(scan);
  }
  return scans;
}

export function validationSelection(snapshot: unknown) {
  if (!isRecord(snapshot) || !isRecord(snapshot.validation)) return {};
  const validation = snapshot.validation;
  if (!("provider" in validation)) return {};
  const config = isRecord(validation.continuum) ? validation.continuum : {};
  const details = config.include_local_validation ? "include" : "omit";
  return {
    validationProvider: validation.provider,
    validationNotice: `After sealing, send reported findings to AWS Continuum environment ${config.environment_id ?? "None"} (${config.aws_region ?? "AWS CLI Region"}). Submissions ${details} the local validation method and summary.`,
  };
}

export function workspaceState(database: DatabaseSync, workspaceId: string) {
  const row = database
    .prepare(`SELECT ${workspaceColumns} FROM workspaces WHERE id=?`)
    .get(workspaceId);
  if (!row)
    throw new Error(
      "Codex Security workspace not found. Reopen it to continue.",
    );
  const workspace = parseJson(String(row.data)) as Row;
  const snapshot =
    workspace.deep_scan_config_json === null
      ? null
      : parseJson(String(workspace.deep_scan_config_json));
  return {
    id: workspace.id,
    diffTarget: storedDiffTarget(workspace),
    mode: workspace.default_mode,
    scope: workspace.default_scope,
    setup: { submitted: Boolean(workspace.submitted) },
    setupValidation: { error: null, valid: Boolean(workspace.submitted) },
    targetPath: workspace.target_path,
    targetSummary: workspace.target_summary,
    targetTitle: workspace.target_title,
    updatedAt: workspace.updated_at,
    userContext: workspace.user_context,
    ...(snapshot && workspace.default_mode === "deep"
      ? { deepScanConfig: snapshot }
      : {}),
    ...validationSelection(snapshot),
  };
}

export type ScanContextRequest = {
  checkTarget?: boolean;
  scanId: string;
  occurrenceId?: string;
  includeCoverageDetails?: boolean;
  modelThreadId?: string;
  contextClaimToken?: string;
};

// Capture the database snapshot synchronously. Only the optional artifact
// reads run after the transaction closes.
export function scanResult(
  database: DatabaseSync,
  scanId: string,
  occurrenceId?: string,
  includeCoverageDetails?: boolean,
  pluginRoot?: string,
) {
  const row = database
    .prepare(`SELECT ${scanColumns} FROM scans WHERE id=?`)
    .get(scanId);
  if (!row) throw new Error("Codex Security scan not found.");
  const scan = parseJson(String(row.data)) as Row;
  const findings = scanFindings(
    database,
    scanId,
    scan.status === "complete",
    occurrenceId,
  );
  if (!findings) return;
  const lifecycle = database
    .prepare(
      "SELECT json_quote(snapshot) AS data FROM scan_lifecycles WHERE scan_id=?",
    )
    .get(scanId);
  if (!lifecycle) return;
  const { progress, reviewUpdatedAt } = scanProgressResult(database, scanId);
  const latest = updatedAt(
    database,
    scanId,
    String(scan.updated_at),
    String(progress.updatedAt),
    reviewUpdatedAt,
  );
  if (latest === undefined) return;

  const recipe =
    scan.recipe_json === null
      ? undefined
      : publicRecipe(String(scan.recipe_json));
  const contract = scanContract(scan, recipe);
  const result = {
    canceledAt: scan.canceled_at,
    logCompletedAt: scan.log_completed_at,
    ...storedCost(scan.cost_json),
    contract,
    continuationThreadId: scan.continuation_thread_id,
    ...scanThreadFields(database, scanId),
    failureMessage: scan.failure_message,
    lifecycle: parseJson(JSON.parse(String(lifecycle.data))),
    ...findings,
    sealManifestDigest: scan.seal_manifest_digest,
    handoffClaimedAt: scan.handoff_claimed_at,
    handoffClaimToken: scan.handoff_claim_token,
    handoffStatus: scan.handoff_status,
    mode: scan.mode,
    model: scan.model,
    diffTarget: contract.diffTarget,
    name: scan.name,
    progress,
    reasoningEffort: scan.reasoning_effort,
    scanDir: scan.scan_dir,
    scanId,
    scope: scan.scope,
    targetPath: scan.target_path,
    targetRevision: scan.target_revision,
    targetSummary: scan.target_summary,
    updatedAt: latest,
    userContext: scan.user_context,
    warnings: parseJson(String(scan.completion_warnings_json)),
  };
  const loadFiles = scanFiles(
    database,
    scan,
    includeCoverageDetails,
    pluginRoot,
  );
  if (!loadFiles) return;
  return { scan, result, recipe, loadFiles };
}

export async function getScan(
  path: string,
  request: ScanContextRequest,
  pluginRoot?: string,
) {
  // A missing history profile is an empty database. Never create it for a read.
  if (!lstatSync(path, { throwIfNoEntry: false })) {
    if ([...request.scanId].length < 8)
      throw new Error("Scan ID prefixes must be at least eight characters.");
    throw new Error("Codex Security scan not found.");
  }
  const render = await readHistory(path, false, (database) => {
    const id = resolveScanId(database, request.scanId);
    authorizeContext(database, id, request);
    const load = scanContext(
      database,
      id,
      request.occurrenceId,
      pluginRoot,
      request.includeCoverageDetails ?? false,
    );
    if (!request.checkTarget || !load) return load;
    const check = prepareTargetCheck(database, id);
    if (!check) return;
    return async () => ((await check()) ? load() : undefined);
  });
  const result = typeof render === "function" ? await render() : undefined;
  return result ?? { requiresPython: true };
}

// Plain get-scan asks for verified coverage and the live investigation policy.
// Actions return the same scan and workspace, without those additional fields.
export function scanContext(
  database: DatabaseSync,
  scanId: string,
  occurrenceId?: string,
  pluginRoot?: string,
  includeCoverageDetails?: boolean,
) {
  const saved = scanResult(
    database,
    scanId,
    occurrenceId,
    includeCoverageDetails,
    pluginRoot,
  );
  if (!saved) return;
  const others = otherRunningDeepScans(database, scanId);
  if (!others) return;
  const workspace = workspaceState(database, String(saved.scan.workspace_id));
  const { scan, result, loadFiles, recipe } = saved;
  return async () => {
    const files = await loadFiles();
    if (!files) return;
    const { coverage, reviewerFeedbackPath, ...artifacts } = files;
    const full = { ...result, ...artifacts };
    const filesTotal = result.progress.coverage.filesTotal;
    const context = {
      otherRunningDeepScans: others,
      ...(reviewerFeedbackPath ? { reviewerFeedbackPath } : {}),
      ...(includeCoverageDetails !== undefined &&
      result.progress.status === "running" &&
      scan.investigation_policy !== null
        ? { investigationPolicy: scan.investigation_policy }
        : {}),
      ...(recipe ? { recipe, parentScanId: scan.parent_scan_id } : {}),
      scan: {
        ...full,
        ...(coverage === undefined ? {} : { coverage }),
        ...(includeCoverageDetails &&
        scan.status === "complete" &&
        filesTotal !== null
          ? {
              sourceFileCountEstimated:
                String(scan.completed_scope_file_count) !== String(filesTotal),
            }
          : {}),
      },
      workspace: {
        ...workspace,
        userContext: result.userContext,
        results:
          result.findings.length > scanFindingLimit
            ? {
                ...full,
                findings: result.findings.slice(0, scanFindingLimit),
                findingsTruncated: true,
              }
            : full,
      },
    };
    requireFiniteNumbers(context);
    return context;
  };
}
