import { lstatSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { contains } from "./scan-archive";
import type { DatabaseSync } from "node:sqlite";
import { defaultPluginRoot, resolvedPathText } from "../helpers/helper-files";
import { ancestors } from "../helpers/inventory-paths";
import { canonicalJson } from "../record";
import { reviewedFeedback } from "./scan-feedback";
import { stringifyJson } from "../helpers/json";
import { openScanReadRoot, scanParentProblem } from "../scan-read-root";
import type { captureTarget } from "./registration-target";
import type { targetBinding } from "./workspace-setup";

type Binding = NonNullable<ReturnType<typeof targetBinding>>;
type Identity = NonNullable<Awaited<ReturnType<typeof captureTarget>>>;
type ScanWorkspace = {
  workspaceId: string;
  repository: string;
  mode: string;
  scope: string;
  binding: Binding;
  identity: Identity;
  timestamp: string;
  userContext?: string | null;
  threadId?: string | null;
  targetSummary?: string | null;
};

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
  if (contains(repository, parent))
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
  return !!db
    .prepare(
      `
    SELECT 1 FROM finding_triage t
    JOIN finding_occurrences o ON o.id=t.occurrence_id
    JOIN scans s ON s.id=o.scan_id
    WHERE t.close_reason='false_positive'
      AND (s.target_id=? OR s.repository_generation=? OR s.repository_generation IS NULL) LIMIT 1
  `,
    )
    .get(binding.id, binding.generation);
}

export function diffValues({ diff }: Identity) {
  return [
    diff?.kind ?? null,
    diff?.baseRevision ?? null,
    diff?.headRevision ?? null,
    diff?.contentDigest ?? null,
  ];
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
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?)`,
  ).run(
    workspace.workspaceId,
    workspace.threadId ?? null,
    workspace.binding.id,
    workspace.repository,
    basename(workspace.repository),
    workspace.targetSummary ?? null,
    workspace.scope,
    workspace.mode,
    workspace.userContext ?? null,
    ...diffValues(workspace.identity),
    workspace.timestamp,
    workspace.timestamp,
    configJson,
  );
}

type RunningScan = ScanWorkspace & {
  scanId: string;
  scanDir: string;
  handoffStatus: "pending" | "delivered";
  model?: string | null;
  reasoningEffort?: string | null;
  cli?: {
    kind: string;
    surface: string | null;
    packageVersion: string | null;
    hosted: boolean;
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
  return canonicalJson(value).replace(
    /[\u007f-\uffff]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}

export function filesystemId(value: bigint) {
  const id = BigInt.asUintN(64, value);
  return id < 1n << 63n ? id : "stat:" + id.toString(16);
}

export function insertRunningScan(db: DatabaseSync, args: RunningScan) {
  const {
    scanId,
    workspaceId: workspace,
    repository,
    mode,
    scope,
    binding,
    identity,
    scanDir,
    timestamp: now,
    cli,
  } = args;
  const { revision, snapshot, scopes } = identity;
  const kind = cli?.kind ?? "scan";
  const phase =
    mode === "standard" &&
    !cli?.hosted &&
    kind === "scan" &&
    args.handoffStatus === "delivered"
      ? "threat_model"
      : "preflight";
  db.prepare(
    `
      INSERT INTO scans(id,workspace_id,target_id,repository_generation,target_path,target_revision,
        target_snapshot_digest,target_device,target_inode,source_scopes_json,scope,mode,
        diff_target_kind,diff_base_revision,diff_head_revision,diff_content_digest,scan_dir,model,reasoning_effort,
        target_summary,user_context,deep_scan_owner_thread_id,status,phase,handoff_status,started_at,created_at,updated_at,
        launch_surface,launch_package_version,launch_plugin_version,launch_kind)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'running',?,?,?,?,?,?,?,?,?)`,
  ).run(
    scanId,
    workspace,
    binding.id,
    binding.generation,
    repository,
    revision,
    snapshot,
    filesystemId(binding.original.dev),
    filesystemId(binding.original.ino),
    saved(scopes),
    scope,
    mode,
    ...diffValues(identity),
    scanDir,
    args.model ?? null,
    args.reasoningEffort ?? null,
    args.targetSummary ?? null,
    args.userContext ?? null,
    mode === "deep" ? (args.threadId ?? null) : null,
    phase,
    args.handoffStatus,
    now,
    now,
    now,
    cli ? cli.surface : "plugin",
    cli?.packageVersion ?? null,
    loadedPluginVersion(),
    kind,
  );
  db.prepare(
    "INSERT INTO scan_progress(scan_id,review_items_total,review_items_completed,reportable_findings_count,updated_at) VALUES (?,0,0,0,?)",
  ).run(scanId, now);
  db.prepare(
    "UPDATE workspaces SET active_scan_id=?, updated_at=? WHERE id=?",
  ).run(scanId, now, workspace);
  if (!cli && needsFeedback(db, binding)) {
    const { falsePositives } = reviewedFeedback(
      db,
      binding.generation ?? null,
      scanId,
      binding.id,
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
