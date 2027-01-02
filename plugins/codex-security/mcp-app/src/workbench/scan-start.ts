import { asRecord } from "../record";
import { resumeCheckoutDigest } from "./checkout-digest";
import { instructionDigest } from "./instruction-digest";
import { isDeepStrictEqual } from "node:util";
import { matchesGeneration, setupTools } from "./repository-scope";
import { sameDevice } from "./git-generation";
import { optionalText } from "./scan-text";
import { deepSettings } from "./deep-begin";
import { randomUUID } from "node:crypto";
import { rmdirSync } from "node:fs";
import { expandHome } from "../helpers/resolve-security-md";
import { resolvedPathText } from "../helpers/helper-files";
import type { DatabaseSync } from "node:sqlite";
import type { ScanStartName } from "./cli-options";
import {
  concurrentConfirmation,
  existingDeepScan,
  workspaceVersion,
} from "./deep-admission";
import { withWorkbenchDatabase } from "./database";
import {
  targetChanged,
  captureTarget,
  checkoutSnapshot,
} from "./registration-target";
import {
  createScanDirectory,
  insertRunningScan,
  insertWorkspace,
  type ScanRequest,
  scanValues,
} from "./running-scan";
import { requireModelOwner, requireUuid, scanOwner } from "./scan-owner";
import { scanContext } from "./scan-context";
import {
  deepSetup,
  inspectSetup,
  inspectTarget,
  diffSummary,
  type Setup,
} from "./setup-inspection";
import { dataVersion, transaction } from "./transaction";
import { savedSetup, targetBinding } from "./workspace-setup";

export type ScanStart = Partial<Setup> & {
  workspaceId?: string;
  workspaceVersion?: string;
  includeDependencies?: boolean;
  confirmedConcurrentScanId?: string[];
  threadId?: string;
  scanRoot: string;
  model?: string;
  reasoningEffort?: string;
  userContext?: string;
  targetSummary?: string;
  joinOnly?: boolean;
};

export function discardEmptyScanDirectory(path?: string) {
  if (!path) return;
  try {
    rmdirSync(path);
  } catch {
    // Keep any files already written, and preserve the original launch error.
  }
}

export class RetryStart extends Error {}

// A concurrent start can win while the target is being hashed. In that case
// repeat the admission and owner checks against the winning transaction.
export async function retryScanStart<T>(
  db: DatabaseSync,
  start: () => Promise<T>,
) {
  for (let attempt = 0; ; attempt++) {
    try {
      db.exec("PRAGMA busy_timeout=5000");
      return await start();
    } catch (error) {
      if (
        attempt >= 4 ||
        (!(error instanceof RetryStart) &&
          (error as { errcode?: number }).errcode !== 5)
      )
        throw error;
    }
  }
}

export async function launchTarget(
  db: DatabaseSync,
  inspected: Awaited<ReturnType<typeof inspectSetup>>,
  before: ReturnType<typeof dataVersion>,
) {
  const {
    setup: { target, scope, diffTarget },
    tools,
    git,
  } = inspected;
  // A concurrent first launch can register a checkout after setup saw no
  // target. Read ownership from the same database version as that lookup.
  const binding = transaction(db, "BEGIN", () => {
    if (
      dataVersion(db) !== before &&
      !isDeepStrictEqual(setupTools(target.targetPath, db), tools)
    )
      throw new RetryStart(targetChanged);
    return targetBinding(db, target, tools);
  });
  const checkout = { target, tools, git };
  const identity = await captureTarget(
    checkout,
    [scope],
    diffTarget ?? undefined,
  );
  if (!identity)
    throw new Error("Could not snapshot the selected working-tree changes.");
  const summary = diffTarget ? diffSummary(diffTarget) : null;
  // Earlier Node scans used component order. Only hash that inventory
  // for possible matches, before taking the writer lock.
  const digest = identity.snapshot ?? identity.diff?.contentDigest;
  const previousDigest = (candidates: string, ...params: string[]) => {
    if (!target.targetMetadata.isGit || !digest) return;
    const row = db
      .prepare(
        `SELECT 1 ${candidates} AND s.target_revision=?
         AND coalesce(s.target_snapshot_digest,s.diff_content_digest)<>? LIMIT 1`,
      )
      .get(...params, identity.revision, digest);
    if (row) return checkoutSnapshot(checkout, "component")?.digest();
  };
  // Unversioned scans already use the raw directory snapshot. Git scans
  // need one alongside the diff used by history and remediation.
  const captureResumeDigest = async () => {
    if (identity.revision === "unversioned") return;
    const digest = await resumeCheckoutDigest(target.targetPath, tools.git);
    if (!digest) throw new Error(targetChanged);
    identity.scopes.resumeDigest = digest;
  };
  return {
    binding,
    identity,
    scope,
    summary,
    previousDigest,
    captureResumeDigest,
  };
}

type Selection = Pick<ScanRequest, "binding" | "scope" | "identity">;

function sameTarget(first: Selection, second: Selection) {
  return (
    first.binding.id === second.binding.id &&
    first.binding.generation === second.binding.generation &&
    first.binding.volume === second.binding.volume &&
    first.binding.original.dev === second.binding.original.dev &&
    first.binding.original.ino === second.binding.original.ino &&
    first.scope === second.scope &&
    first.identity.revision === second.identity.revision &&
    first.identity.snapshot === second.identity.snapshot &&
    isDeepStrictEqual(first.identity.diff, second.identity.diff)
  );
}

// Recheck the checkout after waiting for writers. Never hold the write
// lock while hashing or wait on it after the final snapshot.
export async function recheckScanTarget<T extends Selection>(
  db: DatabaseSync,
  selected: T,
  inspect: () => Promise<T>,
) {
  transaction(db, "BEGIN IMMEDIATE", () => {});
  const current = await inspect();
  if (!sameTarget(selected, current)) throw new Error(targetChanged);
  db.exec("PRAGMA busy_timeout=0");
  return current;
}

// Match the volume serials stored by Python just as history lookup does.
// A serial can use all 64 bits or be stored as text above SQLite's signed range.
export function registerDeviceMatch(db: DatabaseSync) {
  db.function(
    "same_device",
    { deterministic: true, useBigIntArguments: true },
    (saved, device) => Number(sameDevice(saved, device as bigint | string)),
  );
}

function joinedScan(
  db: DatabaseSync,
  submission: ScanRequest,
  thread: string,
  headless: boolean,
  previous?: string,
) {
  const { binding } = submission;
  registerDeviceMatch(db);
  const row = db
    .prepare(
      `SELECT s.id,s.target_id,s.repository_generation
       FROM scans s JOIN workspaces w ON w.active_scan_id=s.id
       WHERE coalesce(s.continuation_thread_id,w.thread_id)=$thread AND s.recipe_json IS NULL
         AND w.target_path=$path AND w.default_scope=$scope AND w.default_mode=$mode
         AND w.user_context IS $context AND w.target_summary IS $summary AND w.submitted=1
         AND w.diff_target_kind IS $diff AND w.diff_base_revision IS $base
         AND w.diff_head_revision IS $head AND s.target_revision=$revision
         AND (w.diff_content_digest IS $digest OR ($digest IS NOT NULL
            AND w.diff_content_digest=$previous AND s.diff_content_digest=$previous))
         AND (s.target_snapshot_digest IS $snapshot OR ($snapshot IS NOT NULL AND s.target_snapshot_digest=$previous))
         AND (s.target_volume_uuid=$volume OR (s.target_volume_uuid IS NULL AND
            (same_device(s.target_device,$device) OR ($volume IS NOT NULL AND s.target_path=$path))))
         AND s.target_inode=$inode AND s.status='running'
         AND s.handoff_status='delivered'
         AND (s.handoff_claim_token IS NOT NULL)=$headless
         AND (s.handoff_claim_token IS NULL OR s.continuation_thread_id=w.thread_id)
       ORDER BY s.updated_at DESC,s.started_at DESC,s.id LIMIT 1`,
    )
    .get({
      ...scanValues(submission),
      thread,
      headless: Number(headless),
      previous: previous ?? null,
    });
  if (!row) return;
  if (
    row.target_id !== binding.id ||
    !matchesGeneration(binding, row.repository_generation)
  )
    throw new Error(targetChanged);
  requireModelOwner(scanOwner(db, String(row.id)), thread);
  return String(row.id);
}

function context(
  db: DatabaseSync,
  id: string,
  workspace: boolean,
  disposition: "created" | "joined",
) {
  const load = scanContext(db, id, undefined, false);
  if (!load) throw new Error("Could not load the selected scan.");
  const config = db
    .prepare(
      `SELECT w.deep_scan_config_json AS config FROM workspaces w
      JOIN scans s ON w.id=s.workspace_id WHERE s.id=?`,
    )
    .get(id)!.config;
  const validation = config
    ? asRecord(JSON.parse(String(config)))?.validation
    : undefined;
  return async () => {
    const result = await load();
    return {
      ...(workspace
        ? result.workspace
        : { ...result, startDisposition: disposition }),
      ...("validationProvider" in result.workspace &&
      result.workspace.mode !== "deep"
        ? { validationProviderConfiguration: validation }
        : {}),
    };
  };
}

export async function startScan(
  path: string,
  command: ScanStartName,
  args: ScanStart,
) {
  if (!args.scanRoot) throw new Error("A scan artifact root is required.");
  const scanRoot = resolvedPathText(
    expandHome(args.scanRoot, process.env.HOME),
    false,
  );
  return withWorkbenchDatabase(path, { deferred: true }, async (db) => {
    const result = await retryScanStart(db, () =>
      start(db, command, { ...args, scanRoot }),
    );
    return typeof result === "function" ? await result() : result;
  });
}

async function start(
  db: DatabaseSync,
  command: ScanStartName,
  args: ScanStart,
) {
  const before = dataVersion(db);
  const saved = command === "start-scan";
  const headless = command === "start-headless-standard-scan";
  const workspaceId = saved
    ? requireUuid(args.workspaceId ?? "", "workspace-id")
    : randomUUID();
  const workspace = saved ? savedSetup(db, workspaceId) : undefined;
  if (workspace && (!workspace.submitted || !workspace.targetPath))
    throw new Error("Save the Codex Security setup before starting the scan.");
  const fields = workspace ?? args;
  const mode = headless ? ("standard" as const) : fields.mode;
  if (!fields.targetPath || !mode || (!saved && mode === "deep"))
    throw new Error("A standard or diff scan target is required.");
  const includeDependencies = args.includeDependencies ?? false;
  if (
    includeDependencies &&
    (!saved || mode !== "standard" || fields.scope !== ".")
  )
    throw new Error(
      "Dependency review requires a full-repository Standard scan.",
    );
  const setup = { ...fields, targetPath: fields.targetPath, mode };
  const repository = resolvedPathText(
    expandHome(setup.targetPath, process.env.HOME),
    false,
  );
  if (!workspace && args.validationProjectJson != null) {
    const project: unknown = JSON.parse(args.validationProjectJson);
    if (!project || typeof project !== "object" || Array.isArray(project))
      throw new Error("Project validation settings must be a JSON object.");
  }
  const thread = optionalText(setup.threadId, 512);
  if (!saved && !thread) throw new Error("thread-id is required.");
  const active = () =>
    db
      .prepare(
        "SELECT id,target_id,repository_generation,include_dependencies FROM scans WHERE workspace_id=? AND status='running' AND canceled_at IS NULL",
      )
      .get(workspaceId);
  const consent = () => {
    const pending = concurrentConfirmation(db, args.confirmedConcurrentScanId);
    return (
      pending && {
        ...pending,
        workspaceVersion: workspaceVersion(db, workspaceId).version,
      }
    );
  };
  if (workspace) {
    const existing = active();
    if (args.confirmedConcurrentScanId?.length) {
      const expected = workspaceVersion(db, workspaceId);
      const matches = existing
        ? args.workspaceVersion?.split(".")[0] === expected.digest
        : args.workspaceVersion === expected.version;
      if (!matches)
        throw new Error(
          "Concurrent scan confirmation requires the current workspace setup. Try again.",
        );
    }
    if (existing) {
      if (Boolean(existing.include_dependencies) !== includeDependencies)
        throw new Error(
          "The running scan has a different dependency review selection.",
        );
      const inspected = inspectTarget(repository, db);
      const binding = targetBinding(db, inspected.target, inspected.tools);
      if (
        existing.target_id !== binding.id ||
        !matchesGeneration(binding, existing.repository_generation)
      )
        throw new Error(targetChanged);
      return context(db, String(existing.id), true, "joined");
    }
    if (mode === "deep") {
      // A migrated workspace may have no settings snapshot. Validate before
      // registering a scan, while setup can still be corrected.
      const parsed = deepSettings.safeParse(
        workspace.config === undefined
          ? deepSetup().settings
          : asRecord(JSON.parse(workspace.config))?.settings,
      );
      if (!parsed.success)
        throw new Error(
          "Invalid saved Deep Scan settings. Save the setup again. " +
            parsed.error.message,
        );
      const pending = consent();
      if (pending) {
        const checked = await inspectSetup(setup, db);
        if (
          !thread ||
          !existingDeepScan(db, thread, repository, checked.setup.scope)
        )
          return pending;
      }
    }
  } else if (
    args.joinOnly &&
    !db
      .prepare(
        "SELECT 1 FROM scans WHERE target_path=? AND status='running' LIMIT 1",
      )
      .get(repository)
  ) {
    return {
      newScanTarget: inspectTarget(setup.targetPath, db).target.targetPath,
    };
  }
  const inspect = async () =>
    launchTarget(db, await inspectSetup(setup, db), before);
  const selected = await inspect();
  const { binding, scope, identity } = selected;
  if (workspace && workspace.targetId !== binding.id)
    throw new Error(
      "The saved workspace no longer matches the selected repository target.",
    );
  const targetSummary =
    (workspace && mode !== "diff"
      ? null
      : optionalText(setup.targetSummary, 2400)) ?? selected.summary;
  const userContext = optionalText(setup.userContext);
  const previous =
    !workspace && !setup.diffContentDigest
      ? await selected.previousDigest(
          `FROM scans s JOIN workspaces w ON w.active_scan_id=s.id
         WHERE s.status='running' AND s.recipe_json IS NULL
           AND coalesce(s.continuation_thread_id,w.thread_id)=? AND s.target_path=?`,
          thread!,
          repository,
        )
      : undefined;
  const instructions = instructionDigest();
  if (mode === "deep") await selected.captureResumeDigest();
  await recheckScanTarget(db, selected, inspect);
  let scanDir: string | undefined;
  try {
    return transaction(db, "BEGIN IMMEDIATE", () => {
      if (workspace && dataVersion(db) !== before) {
        if (active()) throw new RetryStart(targetChanged);
        if (!isDeepStrictEqual(savedSetup(db, workspaceId), workspace))
          throw new Error(
            "Codex Security setup changed while the scan was starting. Try again.",
          );
      }
      const request = {
        workspaceId,
        repository,
        mode,
        scope,
        binding,
        identity,
        threadId: thread,
        targetSummary,
        userContext,
      };
      if (!workspace) {
        const existing = joinedScan(db, request, thread!, headless, previous);
        if (existing) {
          binding.verify();
          return context(db, existing, false, "joined");
        }
        if (args.joinOnly) return { newScanTarget: repository };
      }
      if (mode === "deep") {
        if (thread && existingDeepScan(db, thread, repository, scope))
          throw new Error(
            "This Codex thread already has an active Deep Scan for the selected target and scope. Rejoin that scan instead of starting another one.",
          );
        const pending = consent();
        if (pending) return pending;
      }
      const timestamp = new Date().toISOString(),
        scanId = randomUUID();
      binding.register(timestamp);
      const submission = { ...request, timestamp };
      if (!workspace)
        insertWorkspace(db, submission, args.validationProjectJson);
      scanDir = createScanDirectory(args.scanRoot, submission);
      insertRunningScan(db, {
        instructions,
        ...submission,
        scanId,
        scanDir,
        handoffStatus: workspace ? "pending" : "delivered",
        includeDependencies,
        model: optionalText(args.model, 200),
        reasoningEffort: args.reasoningEffort,
      });
      if (headless) {
        const claim = db
          .prepare(
            `UPDATE scans SET handoff_claim_token=?, continuation_thread_id=?
             WHERE id=? AND status='running' AND handoff_status='delivered'
               AND handoff_claim_token IS NULL AND continuation_thread_id IS NULL`,
          )
          .run(randomUUID(), thread, scanId);
        if (claim.changes !== 1)
          throw new Error(
            "Codex Security headless scan ownership could not be recorded.",
          );
      }
      return context(db, scanId, saved, "created");
    });
  } catch (error) {
    discardEmptyScanDirectory(scanDir);
    throw error;
  }
}
