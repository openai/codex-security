import { lstatSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { isWithin } from "../trusted-executable";
import { defaultPluginRoot, resolvedPathText } from "../helpers/helper-files";
import { ancestors } from "../helpers/inventory-paths";
import { canonicalJson } from "../record";
import { instructionDigest } from "./instruction-digest";
import { reviewedFeedback } from "./scan-feedback";
import { escapeNonAscii, stringifyJson } from "../helpers/json";
import { openScanReadRoot, scanParentProblem } from "../scan-read-root";
import type { captureTarget } from "./registration-target";
import type { targetBinding } from "./workspace-setup";

type Binding = NonNullable<ReturnType<typeof targetBinding>>;
type Identity = NonNullable<Awaited<ReturnType<typeof captureTarget>>>;
export type ScanRequest = {
  repository: string;
  mode: string;
  scope: string;
  binding: Binding;
  identity: Identity;
  userContext?: string | null;
  threadId?: string | null;
  targetSummary?: string | null;
};

type ScanWorkspace = ScanRequest & { workspaceId: string; timestamp: string };

function segment(name: string) {
  let value = name.replace(/[^\p{L}\p{N}_.-]/gu, "-");
  if (value !== name) value = value.replace(/^-+|-+$/gu, "");
  return value && value !== "." && value !== ".." ? value : "scan";
}

export function createScanDirectory(
  root: string,
  { repository, identity: { revision }, timestamp }: ScanWorkspace,
) {
  const parent = join(root, segment(basename(repository)));
  if (resolve(root) !== root || resolvedPathText(parent, false) !== parent)
    throw new Error(
      "The scan artifact directory must stay within the scan root.",
    );
  if (isWithin(repository, parent))
    throw new Error(
      "The scan artifact directory must be outside the selected target.",
    );
  for (const path of [...ancestors(parent)].reverse()) {
    if (!lstatSync(path, { throwIfNoEntry: false }))
      mkdirSync(path, { mode: 0o700 });
    const problem = scanParentProblem(lstatSync(path), process.geteuid?.());
    if (problem) throw new Error(`Scan output parent ${problem}.`);
  }
  const date = timestamp.replace(/[-:]|\.\d+/gu, "");
  return mkdtempSync(join(parent, segment(revision) + "_" + date + "_"));
}

function needsFeedback(db: DatabaseSync, binding: Binding) {
  const generations = [binding.generation, ...(binding.aliases ?? [])];
  return !!db
    .prepare(
      `
    SELECT 1 FROM finding_triage t
    JOIN finding_occurrences o ON o.id=t.occurrence_id
    JOIN scans s ON s.id=o.scan_id
    WHERE t.close_reason='false_positive'
      AND (s.target_id=? OR s.repository_generation IN (${generations.map(() => "?").join(",")}) OR s.repository_generation IS NULL) LIMIT 1
  `,
    )
    .get(binding.id, ...generations);
}

// Use the same target and setup fields when inserting or rejoining a scan.
function workspaceValues(args: ScanRequest) {
  const { diff } = args.identity;
  return {
    path: args.repository,
    mode: args.mode,
    scope: args.scope,
    context: args.userContext ?? null,
    summary: args.targetSummary ?? null,
    diff: diff?.kind ?? null,
    base: diff?.baseRevision ?? null,
    head: diff?.headRevision ?? null,
    digest: diff?.contentDigest ?? null,
  };
}

export function scanValues(args: ScanRequest) {
  const { device, inode, volume } = args.binding;
  const { revision, snapshot } = args.identity;
  return {
    ...workspaceValues(args),
    device,
    inode,
    volume,
    revision,
    snapshot,
  };
}

export function insertWorkspace(
  db: DatabaseSync,
  workspace: ScanWorkspace,
  configJson: string | null = null,
) {
  db.prepare(
    `INSERT INTO workspaces(id,thread_id,target_id,target_path,target_title,target_summary,
      default_scope,default_mode,user_context,diff_target_kind,diff_base_revision,diff_head_revision,
      diff_content_digest,submitted,created_at,updated_at,deep_scan_config_json)
      VALUES ($id,$thread,$target,$path,$title,$summary,$scope,$mode,$context,
        $diff,$base,$head,$digest,1,$now,$now,$configJson)`,
  ).run({
    ...workspaceValues(workspace),
    id: workspace.workspaceId,
    thread: workspace.threadId ?? null,
    target: workspace.binding.id,
    title: basename(workspace.repository),
    now: workspace.timestamp,
    configJson,
  });
}

type RunningScan = ScanWorkspace & {
  scanId: string;
  scanDir: string;
  handoffStatus: "pending" | "delivered";
  includeDependencies?: boolean;
  model?: string | null;
  reasoningEffort?: string | null;
  cli?: {
    kind: string;
    surface: string | null;
    packageVersion: string | null;
    hosted: boolean;
    leadsOnly: boolean;
    customValidationSources?: unknown;
  };
};
export function loadedPluginVersion() {
  const path = join(defaultPluginRoot(), ".codex-plugin", "plugin.json");
  try {
    const { version } = JSON.parse(readFileSync(path, "utf8"));
    return typeof version === "string" && version ? version : null;
  } catch {
    return null;
  }
}

export function saved(value: unknown) {
  return escapeNonAscii(canonicalJson(value));
}

export function insertRunningScan(db: DatabaseSync, args: RunningScan) {
  const {
    scanId,
    scanDir,
    workspaceId,
    mode,
    binding,
    cli,
    timestamp: now,
  } = args;
  const kind = cli?.kind ?? "scan";
  let phase = "preflight";
  if (
    mode === "standard" &&
    !cli?.hosted &&
    kind === "scan" &&
    args.handoffStatus === "delivered"
  )
    phase = cli?.leadsOnly ? "discovery" : "threat_model";
  db.prepare(
    `
      INSERT INTO scans(id,workspace_id,target_id,repository_generation,target_path,target_revision,
        target_snapshot_digest,target_device,target_inode,target_volume_uuid,source_scopes_json,scope,mode,
        diff_target_kind,diff_base_revision,diff_head_revision,diff_content_digest,scan_dir,model,reasoning_effort,
        target_summary,user_context,deep_scan_owner_thread_id,status,phase,handoff_status,started_at,created_at,updated_at,
        launch_surface,launch_package_version,launch_plugin_version,launch_kind,include_dependencies,instruction_digest)
      VALUES ($scanId,$workspaceId,$target,$generation,$path,$revision,
        $snapshot,$device,$inode,$volume,$scopes,$scope,$mode,
        $diff,$base,$head,$digest,$scanDir,$model,$effort,
        $summary,$context,$owner,'running',$phase,$handoff,$now,$now,$now,
        $surface,$version,$plugin,$kind,$includeDependencies,$instructions)`,
  ).run({
    ...scanValues(args),
    scanId,
    workspaceId,
    scanDir,
    phase,
    now,
    kind,
    target: binding.id,
    generation: binding.generation,
    scopes: saved(args.identity.scopes),
    model: args.model ?? null,
    effort: args.reasoningEffort ?? null,
    owner: mode === "deep" ? (args.threadId ?? null) : null,
    handoff: args.handoffStatus,
    includeDependencies: args.includeDependencies ? 1 : 0,
    surface: cli ? cli.surface : "plugin",
    version: cli?.packageVersion ?? null,
    plugin: loadedPluginVersion(),
    instructions:
      kind === "scan"
        ? instructionDigest(
            cli ? process.env._CODEX_SECURITY_INSTRUCTION_ROOT : undefined,
            undefined,
            cli?.customValidationSources,
          )
        : null,
  });
  db.prepare(
    "INSERT INTO scan_progress(scan_id,review_items_total,review_items_completed,reportable_findings_count,updated_at) VALUES (?,0,0,0,?)",
  ).run(scanId, now);
  db.prepare(
    "UPDATE workspaces SET active_scan_id=?, updated_at=? WHERE id=?",
  ).run(scanId, now, workspaceId);
  if (!cli && needsFeedback(db, binding)) {
    const { falsePositives } = reviewedFeedback(
      db,
      binding.generation ?? null,
      scanId,
      binding.id,
      binding.aliases,
    );
    if (falsePositives.length) {
      const root = openScanReadRoot(scanDir, true);
      try {
        root.publishFile(
          "artifacts/01_context/false_positive_feedback.json",
          Buffer.from(stringifyJson(falsePositives, 0) + "\n"),
          true,
        );
      } finally {
        root.close();
      }
    }
  }
}
