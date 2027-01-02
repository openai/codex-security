import { scanRecipe } from "./scan-contract";
import { verifyOwners } from "./scan-owners";
import { storedCompletionWarnings } from "./scan-summary";
import { hash } from "node:crypto";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { recordSealedFindingUpdates } from "./finding-updates";
import { canonicalManifestBytes } from "../contract-json";
import { SealedContractError } from "../contract-values";
import { asRecord, isArray, isRecord } from "../record";
import {
  bindFinalizationInputs,
  prepareScanFinalization,
  RecoverableContractError,
  writePreparedScanFinalization,
} from "../scan-finalization";
import { manifestIsSealed } from "../sealed-contract";
import { isReportable } from "../scan-report";
import {
  completionScan,
  indexScan,
  publishedManifestDigest,
  readCompletionFile,
  registeredFindings,
  requestedFindingScope,
  verifyManifestBinding,
  workbenchCompletionBinding,
  type CompletionScan,
  type CompletionBinding,
} from "./completion-binding";
import { budgetDraft } from "./completion-budget";
import {
  budgetStop,
  budgetStopRecord,
  budgetStopSources,
  pendingBudgetStop,
  committedBudgetStop,
} from "./completion-stop";
import { withScanCompletionLock } from "./completion-lock";
import { captureSavedResults } from "./retained-coverage";
import { savedWorkers } from "./worker-observation";
import {
  captureParent,
  completionDocument,
  matchesPendingDraft,
  readCompletionDraft,
  verifyLegacySurfaceCount,
} from "./completion-parent";
import {
  findingSourceWarnings,
  targetWarning,
  targetWarnings,
} from "./completion-target";
import { requireDeepScanWorkersFinished } from "./deep-finish";
import { timestamp } from "./deep-workers";
import { canPreviewFindings } from "./finding-page";
import { remediationReason } from "./scan-availability";
import { scanContext } from "./scan-context";
import {
  requireClaim,
  requireModelOwner,
  requireUuid,
  scanOwner,
} from "./scan-owner";
import { authorizeStop, parseStopRequest, recordStopLocked } from "./scan-stop";
import { stoppedContext } from "./scan-retention";
import { collectScanUsage } from "./scan-usage";
import {
  resolveScanId,
  saveScanSessions,
  type SessionLinks,
} from "./scan-thread";
import { unlinkedFollowUp, verifiedReviewUpdate } from "./scan-manifest";
import { scopeCount } from "./scope-count";
import { transaction } from "./transaction";
import {
  encodeScanCost,
  mergeScanUsageFields,
  parseScanCost,
} from "./usage-merge";
import { parseUsageJson } from "./usage-values";

export function checkFindingScope(
  db: DatabaseSync,
  request: { scanId: string; locations: unknown[] },
) {
  const scan = completionScan(db, resolveScanId(db, request.scanId));
  const findings = request.locations.map((locations) => ({
    locations: isArray(locations)
      ? locations.filter(
          (location): location is { path: string } =>
            isRecord(location) && typeof location.path === "string",
        )
      : [],
  }));
  const included = new Set(registeredFindings(scan, findings));
  return {
    included: findings.map(
      (row) => row.locations.length > 0 && included.has(row),
    ),
  };
}

const ids = {
  scanId: z.string(),
  claimToken: z.string().optional(),
  modelThreadId: z.string().optional(),
};
const schemas = {
  "prepare-scan-completion": z.strictObject({
    scanId: ids.scanId,
    claimToken: ids.claimToken,
  }),
  "complete-scan": z.strictObject({
    ...ids,
    ownerSuggestions: z.boolean().optional(),
    threadId: z.string().optional(),
    turnId: z.string().optional(),
    costJson: z.string().optional(),
  }),
  "complete-budget-exhausted-scan": z.strictObject({
    scanId: z.string(),
    costJson: z.string(),
    message: z.string().optional(),
  }),
};
export type CompletionCommand = keyof typeof schemas;
type Request = z.infer<(typeof schemas)["complete-scan"]> & {
  message?: string;
};

function authorize(db: DatabaseSync, req: Request) {
  const owner = scanOwner(db, req.scanId);
  requireModelOwner(owner, req.modelThreadId);
  if (owner.row.status !== "running" && owner.row.status !== "complete")
    throw new Error("Only a running scan can be completed.");
  requireClaim(
    owner,
    req.claimToken,
    "Scan completion is owned by another continuation.",
  );
}

function requireDiscovery(db: DatabaseSync, scan: CompletionScan) {
  if (scan.mode !== "deep") return;
  const run = db
    .prepare(
      `SELECT status,terminal_reason,json_quote(manifest_path) AS path,
       terminal_reviewed_surface_count FROM deep_scan_runs WHERE scan_id=?`,
    )
    .get(scan.id);
  if (!run || run.status !== "succeeded" || run.path === "null")
    throw new Error(
      "Deep Scan discovery orchestration must finish and persist its manifest before the parent scan can be completed.",
    );
  if (run.terminal_reason === "capped")
    requireDeepScanWorkersFinished(db, String(scan.id), "capped");
  return {
    status: run.status,
    terminal_reason: run.terminal_reason,
    terminal_reviewed_surface_count: run.terminal_reviewed_surface_count,
    manifest_path: JSON.parse(String(run.path)) as string,
  };
}

async function measuredCost(
  db: DatabaseSync,
  state: string,
  scan: CompletionScan,
  req: Request,
  receipt: ReturnType<typeof parseScanCost>,
  time: string,
  sessionLinks: SessionLinks,
) {
  const completed = scan.status === "complete";
  const value =
    completed && scan.cost_json
      ? parseUsageJson(String(scan.cost_json), true)
      : {};
  if (!isRecord(value)) throw new Error("Invalid saved scan usage.");
  const stored =
    "usage" in value ? value : Object.keys(value).length ? { cost: value } : {};
  const completion = completed
    ? isRecord(value.usage) && isRecord(value.usage.completion)
      ? value.usage.completion
      : undefined
    : req.threadId !== undefined && req.turnId !== undefined
      ? { threadId: req.threadId, turnId: req.turnId, finalized: false }
      : undefined;
  const threadId = completed
    ? String(completion?.threadId ?? "")
    : (req.threadId ?? "");
  const measured = await collectScanUsage(
    db,
    state,
    { scanId: req.scanId, threadId, sessionLinks },
    process.env,
    BigInt(Date.parse(time)) * 1000n,
    completed ? String(scan.completed_at) : undefined,
    completion?.finalized ? String(completion.turnId) : undefined,
  );
  const fields = mergeScanUsageFields(stored, { usage: measured }, receipt);
  if (completion) {
    const { usage } = fields;
    usage.completion = completion;
    if (!completion.finalized) {
      if (usage.coverage === "complete") usage.coverage = "partial";
      usage.warnings = [
        ...new Set([
          ...(isArray(usage.warnings) ? usage.warnings : []),
          "turn_in_progress",
        ]),
      ].sort();
    }
  }
  return encodeScanCost(fields);
}

async function sealScanLocked(
  db: DatabaseSync,
  state: string,
  command: CompletionCommand,
  req: Request,
  scan = completionScan(db, req.scanId),
) {
  const id = req.scanId;
  const dir = String(scan.scan_dir);
  const prepare = command === "prepare-scan-completion";
  const exhausted = command === "complete-budget-exhausted-scan";
  if (exhausted && committedBudgetStop(scan)) {
    requireClaim(
      scanOwner(db, id),
      req.claimToken,
      "Scan completion is owned by another continuation.",
    );
    return completionContext(
      db,
      id,
      storedCompletionWarnings(scan.completion_warnings_json),
    );
  }
  authorize(db, req);
  const completed = scan.status === "complete";
  const run = completed ? undefined : requireDiscovery(db, scan);
  const time = timestamp();
  const draft = readCompletionDraft(scan);
  const pending = pendingBudgetStop(scan);
  if (prepare && pending)
    throw new Error("This scan already stopped at its cost limit.");
  const { bytes, manifest, versions } = draft;
  if (bytes && !manifest)
    throw new SealedContractError("scan-manifest.json: expected an object.");
  const body = manifest?.scan;
  if (manifest && !isRecord(body))
    throw new SealedContractError("manifest.scan: expected an object.");
  const sealed = isRecord(body) && manifestIsSealed(body);
  if (run && !pending && !sealed && !matchesPendingDraft(scan, bytes))
    throw new SealedContractError("The prepared Deep Scan draft changed.");
  if (completed) {
    verifyManifestBinding(scan, manifest);
    if (!sealed)
      throw new SealedContractError(
        "Expected a sealed manifest for the completed scan.",
      );
  }
  const warnings = storedCompletionWarnings(scan.completion_warnings_json);
  const warn = (message: string | null | undefined) => {
    if (message && !warnings.includes(message)) warnings.push(message);
  };
  let cost: string | null = null;
  const links: SessionLinks = new Map();
  const receipt = parseScanCost(req.costJson);
  const budget =
    exhausted && !pending
      ? budgetDraft(scan, run, receipt.cost, req.message, manifest)
      : undefined;
  // A saved stop owns both the evidence and the outcome on every retry.
  const stop = pending ?? budget;
  if (stop) warn(stop.warning);
  if (!completed) warn(await targetWarning(db, scan));
  if (!stop && !completed && scan.recipe_json !== null) {
    const missing = [];
    if (!bytes) missing.push("scan-manifest.json");
    if (!versions.get("findings.json")) missing.push("findings.json");
    if (missing.length)
      throw new SealedContractError(
        "Scan agent did not create required draft artifacts: " +
          missing.join(", ") +
          ". Check that the scan agent can run shell commands and write to the scan directory before retrying.",
      );
  }
  if (!manifest && !stop)
    throw new SealedContractError(
      "scan-manifest.json: expected a file inside the scan directory.",
    );
  const binding: CompletionBinding = {
    ...workbenchCompletionBinding(scan, time, pending?.manifest ?? manifest),
    ...(stop && { status: "failed" }),
  };
  const findingScope = completed ? undefined : requestedFindingScope(scan);
  const fresh = !!manifest && !completed && !sealed && scan.mode !== "deep";
  const workers = fresh ? savedWorkers(db, id) : [];
  let captured:
    | Pick<
        NonNullable<ReturnType<typeof captureParent>>,
        "documents" | "publishCheckpoint"
      >
    | undefined =
    fresh && !workers.length ? captureParent(scan, manifest) : undefined;
  if (fresh && !captured && scan.launch_kind === "import")
    throw new SealedContractError(
      "Could not verify the retained import source.",
    );
  if (fresh && !captured && !budget)
    captured = await captureSavedResults(dir, id, binding, workers, warnings, {
      scanMode: String(scan.mode),
      findingScope,
    });
  const draftDocuments = stop?.documents ?? captured?.documents;
  const selected = draftDocuments?.[0].scan ?? body;
  if (!completed && isRecord(selected) && selected.complete === false)
    throw new RecoverableContractError(
      "The latest saved scan draft is incomplete; continue the scan before completing it.",
    );
  function fail(error: unknown) {
    draft.verify();
    const failure = authorizeStop(db, {
      scanId: id,
      claimToken: req.claimToken,
      costJson: req.costJson,
      message: error instanceof Error ? error.message : String(error),
    });
    return recordStopLocked(db, state, failure);
  }
  let prepared;
  try {
    prepared = await prepareScanFinalization(dir, {
      expectedCoverageMode: binding.coverageMode,
      ...(!completed
        ? {
            completionBinding: binding,
            findingScope,
            recoverUnsealed: scan.mode !== "deep",
            requireDependencyChainReview: !!scan.include_dependencies && !stop,
            allowMissingWriteups: true,
            draftDocuments,
            verifyOwners:
              !stop &&
              scan.mode === "standard" &&
              scan.launch_kind !== "import" &&
              (scanRecipe(scan)?.ownerSuggestions ?? req.ownerSuggestions) ===
                true
                ? (findings, warnings) =>
                    verifyOwners(db, scan, findings, warnings)
                : undefined,
          }
        : {}),
    });
  } catch (error) {
    // A repairable finding error leaves discovery available for correction.
    if (
      !sealed &&
      !pending &&
      scan.mode === "deep" &&
      error instanceof SealedContractError &&
      !(error instanceof RecoverableContractError)
    )
      await fail(error);
    throw error;
  }
  if (!prepared)
    throw new SealedContractError(
      "Could not prepare the saved scan documents.",
    );
  if (bytes) {
    const digest = hash("sha256", bytes);
    const read = prepared.inputDigests.get("scan-manifest.json");
    if (read !== undefined && digest !== read)
      throw new Error("Scan manifest changed during preparation.");
    prepared.inputDigests.set("scan-manifest.json", digest);
  }
  if (budget)
    for (const [name, digest] of budget.inputDigests)
      prepared.inputDigests.set(name, digest);
  verifyManifestBinding(scan, prepared.manifest);
  const { coverageRef: external, artifacts } = prepared.manifest.scan;
  const { surfaces } = prepared.coverage;
  const draftDigest = prepared.inputDigests.get("scan-manifest.json");
  const hasOwners =
    !completed &&
    prepared.findings.findings.some(({ extensions }) => {
      const hint = extensions?.["ownerSuggestion"];
      return isRecord(hint) && ("suggestions" in hint || "revision" in hint);
    });
  // Separate coverage already binds the deferred work. Inline publication
  // has to keep it alongside the selected checkpoint.
  let selection: Record<string, unknown> | undefined;
  if (!prepared.wasSealed) {
    if (!external)
      selection = {
        deferred: prepared.coverage.deferred,
        unlinkedFollowUp: unlinkedFollowUp(prepared.coverage),
      };
    else if (run) selection = {};
    if (hasOwners) (selection ??= {}).ownerSuggestions = true;
  } else if (run && !stop) {
    selection = verifiedReviewUpdate(scan, "sha256:" + draftDigest);
    if (external && scan.finalized_review_json === null) {
      verifyLegacySurfaceCount(
        run.terminal_reviewed_surface_count,
        surfaces.length,
      );
      selection = {};
    }
  }
  if (
    prepared.wasSealed &&
    scan.seal_manifest_digest == null &&
    !bytes?.equals(canonicalManifestBytes(prepared.manifest))
  ) {
    const error = new RecoverableContractError(
      "Sealed scan-manifest.json does not match the canonical manifest. Restore the original sealed file or save a new scan draft before retrying.",
    );
    if (prepare && !completed && scan.mode === "standard") {
      // Signal a retry only if the rejected seal and its inputs still match
      // the files that passed validation.
      await bindFinalizationInputs(prepared, versions);
      draft.verify();
      throw Object.assign(error, { exitCode: 75 });
    }
    throw error;
  }
  if (!completed && prepared.wasSealed) {
    // An artifact digest alone cannot prove who supplied the owners. Bind both
    // their presence and the exact seal to the workbench's saved decision.
    const saved = asRecord(JSON.parse(String(scan.finalized_review_json)));
    if (
      hasOwners !== (saved?.ownerSuggestions === true) ||
      (hasOwners && saved?.manifestDigest !== "sha256:" + draftDigest)
    )
      throw new RecoverableContractError(
        "The prepared owner suggestions could not be verified. Restore the original seal or save a new scan draft.",
      );
  }
  for (const message of prepared.warnings) warn(message);
  // Attribute missing source to a citation only if both target checks agree.
  const references = targetWarnings(warnings).length
    ? []
    : await findingSourceWarnings(scan, findingScope, prepared);
  if (!completed) warn(await targetWarning(db, scan));
  if (!targetWarnings(warnings).length)
    for (const message of references) warn(message);
  if (
    !scanContext(db, id) ||
    (!prepare &&
      !completed &&
      !canPreviewFindings(db, id, prepared.findings)) ||
    (!prepare &&
      remediationReason(db, { ...scan, status: "complete" }) === undefined)
  )
    throw new Error(
      "Could not validate the saved scan context before completion.",
    );
  if (pending) cost = pending.cost;
  else if (
    !prepare &&
    (!completed || (scan.recipe_json !== null && req.costJson !== undefined))
  ) {
    cost = await measuredCost(db, state, scan, req, receipt, time, links);
  }
  const current = () => {
    authorize(db, req);
    const row = completionScan(db, id);
    if (
      row.status !== scan.status ||
      row.scan_dir !== dir ||
      row.seal_manifest_digest !== scan.seal_manifest_digest
    )
      throw new Error("Scan changed during completion.");
    if (!completed) requireDiscovery(db, row);
  };
  // Recheck ownership before publishing the prepared artifacts.
  current();
  draft.verify();
  if (captured) await captured.publishCheckpoint();
  function saveSurfaceCount() {
    db.prepare(
      "UPDATE deep_scan_runs SET terminal_reviewed_surface_count=? WHERE scan_id=?",
    ).run(surfaces.length, id);
  }
  if (!completed)
    transaction(db, "BEGIN IMMEDIATE", () => {
      current();
      db.prepare("UPDATE scans SET completion_warnings_json=? WHERE id=?").run(
        JSON.stringify(warnings),
        id,
      );
      if (
        run &&
        (prepared.wasSealed
          ? external || prepared.manifest.scan.reviewState?.surfaces
          : stop)
      )
        saveSurfaceCount();
    });
  function beforeSeal(bytes: Buffer) {
    if ((!run && !hasOwners) || !selection || stop) return;
    const digestOf = (path: string) =>
      artifacts.find((row) => row.path === path)?.sha256;
    const head =
      !run || external ? null : readCompletionFile(dir, "checkpoint-head.json");
    if (run && !external) {
      const chosen = head && completionDocument(head);
      // Old records omit the field. Null must never admit a later head.
      selection.checkpoint = chosen?.checkpoint ?? null;
      selection.inputCheckpoint = chosen?.inputCheckpoint;
    }
    transaction(db, "BEGIN IMMEDIATE", () => {
      current();
      if (run) saveSurfaceCount();
      db.prepare("UPDATE scans SET finalized_review_json=? WHERE id=?").run(
        JSON.stringify({
          manifestDigest: "sha256:" + hash("sha256", bytes),
          ...selection,
          pendingDraft: run
            ? {
                manifest: draftDigest,
                findings: digestOf("findings.json"),
                head: head && hash("sha256", head),
                coverage: external ? digestOf(external) : undefined,
              }
            : undefined,
        }),
        id,
      );
    });
  }
  let checkpoint = pending?.checkpoint;
  const beforeBudgetStop = stop
    ? (bytes: Buffer, name: string) => {
        if (pending) {
          if (pending.seal !== bytes.toString() || pending.checkpoint !== name)
            throw new Error(
              "The pending cost-stop manifest changed after preparation.",
            );
          return;
        }
        const record = budgetStopRecord(
          dir,
          bytes,
          name,
          prepared.findings,
          cost!,
          stop.warning,
        );
        transaction(db, "BEGIN IMMEDIATE", () => {
          current();
          draft.verify();
          db.prepare("UPDATE scans SET finalized_review_json=? WHERE id=?").run(
            JSON.stringify({ budgetStop: record }),
            id,
          );
        });
        // A retry reuses this cost receipt without measuring the sessions again.
        saveScanSessions(db, id, links);
        checkpoint = name;
      }
    : undefined;
  try {
    await writePreparedScanFinalization(
      { ...prepared, beforeSeal, beforeBudgetStop },
      undefined,
      warnings,
      versions,
    );
  } catch (error) {
    if (
      !stop &&
      !completed &&
      run?.manifest_path !== join(dir, "scan-manifest.json")
    )
      await fail(error);
    throw error;
  }
  const digest = publishedManifestDigest(dir, prepared.manifest);
  const count = scopeCount(db, id, dir);
  const retained = checkpoint
    ? budgetStopSources(dir, id, checkpoint, versions)
    : undefined;
  const review = checkpoint
    ? JSON.stringify({
        manifestDigest: digest,
        deferred: pending?.review.deferred ?? prepared.coverage.deferred,
        checkpoint,
        costStopCheckpoint: checkpoint,
      })
    : selection
      ? JSON.stringify({ ...selection, manifestDigest: digest })
      : null;
  transaction(db, "BEGIN IMMEDIATE", () => {
    current();
    const encoded = JSON.stringify(warnings);
    if (completed) {
      if (
        scan.seal_manifest_digest !== null &&
        scan.seal_manifest_digest !== digest
      )
        throw new Error("The sealed scan manifest changed after completion.");
      db.prepare(
        `UPDATE scans SET seal_manifest_digest=?, cost_json=COALESCE(?,cost_json),
       completion_warnings_json=? WHERE id=?`,
      ).run(digest, cost, encoded, id);
    } else if (prepare) {
      db.prepare(
        `UPDATE scans SET completion_warnings_json=?,finalized_review_json=COALESCE(?,finalized_review_json)
       WHERE id=?`,
      ).run(encoded, review, id);
      if (count !== null)
        db.prepare(
          "UPDATE scan_progress SET scope_file_count=?,updated_at=? WHERE scan_id=?",
        ).run(count, time, id);
    } else {
      const when = prepared.manifest.scan.completedAt;
      const total = indexScan(db, id, dir, prepared, when);
      if (!stop)
        recordSealedFindingUpdates(db, scan, prepared, "final", warnings);
      db.prepare(
        `UPDATE scan_progress SET reportable_findings_count=?,phase_items_total=?,phase_items_completed=?,
        phase_progress_unit='report_artifacts',scope_file_count=COALESCE(?,scope_file_count),updated_at=? WHERE scan_id=?`,
      ).run(
        prepared.findings.findings.filter(isReportable).length,
        total,
        total,
        count,
        when,
        id,
      );
      if (retained)
        db.prepare(
          "UPDATE scans SET retained_source_digests_json=?,retained_checkpoint_heads_json=? WHERE id=?",
        ).run(retained.sources, retained.heads, id);
      db.prepare(
        `UPDATE scans SET status=?,failure_message=?,phase='reporting',completed_at=?,updated_at=?,log_completed_at=?,
        seal_manifest_digest=?,cost_json=?,completion_warnings_json=?,finalized_review_json=COALESCE(?,finalized_review_json),
        completed_scope_file_count=? WHERE id=?`,
      ).run(
        stop ? "failed" : "complete",
        stop?.warning ?? null,
        when,
        when,
        timestamp(),
        digest,
        cost,
        JSON.stringify(warnings),
        review,
        count,
        id,
      );
    }
    draft.verify();
  });
  if (!stop) saveScanSessions(db, id, links);
  return completionContext(db, id, warnings);
}

async function completionContext(
  db: DatabaseSync,
  id: string,
  warnings: string[],
) {
  const read = transaction(db, "BEGIN", () => scanContext(db, id));
  const result = await read?.();
  if (!result)
    throw new Error(
      "Scan artifacts were saved, but this scan context could not be loaded.",
    );
  return { ...result, targetWarnings: targetWarnings(warnings) };
}

export function isCompletionCommand(
  command: string,
): command is CompletionCommand {
  return Object.hasOwn(schemas, command);
}

export function completionCommand(
  database: DatabaseSync,
  state: string,
  command: CompletionCommand,
  payload: unknown,
) {
  const req = schemas[command].parse(payload);
  req.scanId = requireUuid(req.scanId, "scan-id");
  return withScanCompletionLock(state, req.scanId, () =>
    sealScanLocked(database, state, command, req),
  );
}

export async function stopScan(
  db: DatabaseSync,
  state: string,
  command: "cancel-scan" | "fail-scan",
  payload: unknown,
) {
  const request = parseStopRequest(command, payload);
  return withScanCompletionLock(state, request.scanId, async () => {
    const stop = authorizeStop(db, request);
    const scan = completionScan(db, request.scanId);
    // Once pinned, only the saved checkpoint and original failure can be
    // published. A late worker failure must never start ordinary retention.
    if (budgetStop(scan)) {
      if (!("message" in request))
        throw new Error("This scan already stopped at its cost limit.");
      const { scanId, claimToken, modelThreadId } = request;
      return sealScanLocked(
        db,
        state,
        "complete-scan",
        { scanId, claimToken, modelThreadId },
        scan,
      );
    }
    if ("message" in request && committedBudgetStop(scan))
      return stoppedContext(db, request.scanId);
    return recordStopLocked(db, state, stop);
  });
}
