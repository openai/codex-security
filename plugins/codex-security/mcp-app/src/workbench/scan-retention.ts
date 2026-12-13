import { hash } from "node:crypto";
import { parseContractJson } from "../contract-json";
import { canPreviewFindings } from "./finding-page";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { isRecord } from "../record";
import {
  prepareScanFinalization,
  writePreparedScanFinalization,
} from "../scan-finalization";
import {
  completionScan,
  expectedCoverageMode,
  indexScan,
  publishedManifestDigest,
  readCompletionFile,
  readCompletionArtifact,
  requestedFindingScope,
  verifyManifestBinding,
  workbenchCompletionBinding,
  type CompletionScan,
} from "./completion-binding";
import {
  captureParent,
  checkpointSnapshot,
  completionDocument,
  parentReview,
} from "./completion-parent";
import { timestamp } from "./deep-workers";
import {
  frozenParent,
  retainedEvidence,
  retainedTarget,
  publicationWarning,
} from "./frozen-parent";
import { stripScanText } from "./scan-text";
import { publishStoppedOutputs } from "./stopped-outputs";
import { transaction } from "./transaction";
import { scanContext } from "./scan-context";
import { captureSavedResults } from "./retained-coverage";
import { savedWorkers } from "./worker-observation";
import {
  captureWorkers,
  extendWorkerSelection,
  unchangedSelection,
} from "./retained-workers";

export async function stoppedContext(db: DatabaseSync, scanId: string) {
  const render = transaction(db, "BEGIN", () => scanContext(db, scanId));
  return render?.();
}

type Fields = Record<string, unknown>;
type Parent = Pick<
  NonNullable<ReturnType<typeof captureParent>>,
  "documents" | "publishCheckpoint"
> & { order?: Buffer; modelSource?: string; warnings?: string[] };

// An interrupted publication may already have frozen the source set. Do
// not let mutable file-authored drafts outrank that selection on retry.
function frozenDraft(
  scan: CompletionScan,
  binding: ReturnType<typeof workbenchCompletionBinding>,
): Parent | undefined {
  const frozen = frozenParent(scan);
  if (!frozen) return;
  const { canonical, sources, heads } = frozen;
  const { findings, reviewState, scope, threatModel, complete } = canonical;
  if (!Array.isArray(findings) || !isRecord(reviewState)) return;
  const body: Fields = {
    target: retainedTarget(binding),
    scope: { ...(isRecord(scope) ? scope : {}), ...binding.scope },
    preservedSources: sources,
    preservedCheckpointHeads: heads,
    ...(isRecord(threatModel) ? { threatModel } : {}),
    ...(complete === undefined ? {} : { complete }),
  };
  return {
    documents: [{ scan: body }, { findings }, parentReview(reviewState)],
    async publishCheckpoint() {
      if (!frozenParent(scan))
        throw new Error("Frozen stopped-scan checkpoint set is incomplete.");
    },
  };
}

// A stop must pin its evidence before writing snapshots. A failed write can
// be retried only with the same head, down to its original observation time.
// Never read newly added checkpoints into the canceled scan.
function pendingSnapshots(
  dir: string,
  order: string,
  sources: Fields,
  heads: Fields,
) {
  const writes = new Map<string, Buffer>();
  const digest = hash("sha256", order);
  const name = "source-order/" + digest + ".json";
  if (sources[name] !== digest)
    throw new Error("Invalid pending source order.");
  if (!readCompletionFile(dir, name)) writes.set(name, Buffer.from(order));
  for (const [owner, path] of Object.entries(heads)) {
    if (typeof path !== "string" || readCompletionFile(dir, path)) continue;
    const prefix = owner === "." ? "" : owner + "/";
    const file = readCompletionArtifact(dir, prefix + "checkpoint-head.json");
    const head = file && parseContractJson(file.data);
    if (!file || !isRecord(head))
      throw new Error("Frozen stopped-scan checkpoint set is incomplete.");
    const snapshot = checkpointSnapshot(prefix + "checkpoint-heads", {
      checkpoint: head.checkpoint,
      inputCheckpoint: head.inputCheckpoint,
      observedAtNs: String(file.modified),
    });
    if (sources[path] !== snapshot.digest || path !== snapshot.name)
      throw new Error("Frozen stopped-scan checkpoint set is incomplete.");
    writes.set(path, snapshot.bytes);
  }
  return writes;
}

function sourceState(body: Fields, workerModel?: string) {
  const sources = body.preservedSources as Fields;
  const threatModelSource =
    workerModel ??
    Object.keys(sources).find((path) => path.startsWith("checkpoints/"));
  return JSON.stringify(
    isRecord(body.threatModel) ? { sources, threatModelSource } : sources,
  );
}

export function markStopped(review: Fields, outcome: string, message: unknown) {
  const deferred = Array.isArray(review.deferred) ? review.deferred : [];
  const reason = stripScanText(
    `Scan ${outcome}; saved findings and pending review were preserved. ${message ?? ""}`,
  );
  const item = { id: "scan-stopped", reason };
  if (!deferred.some((row) => isDeepStrictEqual(row, item)))
    review.deferred = [...deferred, item];
}

export async function prepareRetention(
  db: DatabaseSync,
  id: string,
  options: {
    outcome: "failed" | "canceled" | "interrupted";
    completedAt: string;
    message?: string;
    recover?: boolean;
    pluginRoot?: string;
  },
) {
  const scan = completionScan(db, id),
    dir = String(scan.scan_dir);
  if (scan.mode !== "standard" && scan.mode !== "deep" && scan.mode !== "diff")
    return;
  // A stopped diff must be bounded by the paths captured at registration,
  // even if its checkout has since changed.
  const findingScope = requestedFindingScope(scan);
  if (scan.mode === "diff" && !("has" in findingScope)) return;
  const workers = savedWorkers(db, id);
  const hasWorkers = workers.length > 0;
  const retained = retainedEvidence(scan);
  const unchanged = () => unchangedSelection(db, scan, !options.recover);
  const bytes = readCompletionFile(dir, "scan-manifest.json");
  const savedManifest = bytes ? completionDocument(bytes) : undefined;
  const missingParent = bytes && !isRecord(savedManifest?.scan);
  if (missingParent && !hasWorkers) return;
  const manifest = missingParent ? undefined : savedManifest;
  const hasSeal = scan.seal_manifest_digest !== null;
  const { completedAt, recover } = options;
  const outcome =
    options.outcome === "failed" &&
    db
      .prepare(
        "SELECT 1 FROM deep_scan_runs WHERE scan_id=? AND status='interrupted'",
      )
      .get(id)
      ? "interrupted"
      : options.outcome;
  const binding = {
    ...workbenchCompletionBinding(
      scan,
      completedAt,
      hasSeal ? manifest : undefined,
      options.pluginRoot,
    ),
    status: outcome,
  };
  let parent: Parent | undefined;
  let extension: ReturnType<typeof extendWorkerSelection>;
  if (hasSeal) {
    if (!isRecord(manifest?.scan) || manifest.scan.status !== outcome) return;
    if (retained?.replayingRecovery || !unchanged()) {
      if (!retained || (!recover && !retained.replayingRecovery) || !hasWorkers)
        return;
      // Workers may extend the selection only after the previous
      // publication has passed the same sealed artifact checks as a replay.
      const existing = await prepareScanFinalization(dir, {
        pluginRoot: options.pluginRoot,
        expectedCoverageMode: expectedCoverageMode(scan),
      });
      if (
        !existing?.wasSealed ||
        publishedManifestDigest(dir, existing.manifest) !==
          scan.seal_manifest_digest
      )
        return;
      verifyManifestBinding(scan, existing.manifest);
      extension = extendWorkerSelection(scan, workers, retained);
      if (!extension) return;
    }
  } else {
    if (
      isRecord(manifest?.scan) &&
      manifest.scan.artifacts != null &&
      (!Array.isArray(manifest.scan.artifacts) ||
        manifest.scan.artifacts.length)
    )
      return;
    if (hasWorkers && !retained) {
      parent = captureWorkers(db, scan, binding, manifest);
    } else if (retained && !hasWorkers) parent = frozenDraft(scan, binding);
    else if (
      manifest &&
      !recover &&
      scan.retained_checkpoint_heads_json === null
    )
      parent = captureParent(scan, manifest, true);
  }
  if (!parent && (!hasSeal || extension)) {
    if (
      (!retained && scan.retained_checkpoint_heads_json !== null) ||
      scan.launch_kind === "import"
    )
      return;
    const warnings: string[] = [],
      selectedModelSource: string[] = [];
    const result = await captureSavedResults(
      dir,
      id,
      { ...binding, target: retainedTarget(binding) },
      workers,
      warnings,
      {
        scanMode: String(scan.mode),
        findingScope,
        selectedModelSource,
        ignoreInvalidParent: !!missingParent,
        ...(extension ?? retained),
        pendingSnapshots: retained?.pendingOrder
          ? pendingSnapshots(
              dir,
              retained.pendingOrder,
              retained.frozenSourceDigests,
              retained.checkpointHeads,
            )
          : extension?.pendingSnapshots,
      },
    );
    const selected = result.documents[0].scan;
    if (
      !isRecord(selected) ||
      !isRecord(selected.preservedSources) ||
      Object.keys(selected.preservedSources).length <= 1
    )
      return;
    parent = {
      ...result,
      warnings,
      modelSource: extension
        ? selectedModelSource[0]
        : (retained?.modelSource ?? selectedModelSource[0]),
      async publishCheckpoint() {
        extension?.verify?.();
        await result.publishCheckpoint();
      },
    };
  }
  if (parent)
    markStopped(
      parent.documents[2],
      outcome,
      options.message ?? scan.failure_message,
    );
  const prepared = await prepareScanFinalization(dir, {
    pluginRoot: options.pluginRoot,
    expectedCoverageMode: expectedCoverageMode(scan),
    findingScope: parent || scan.mode === "diff" ? findingScope : undefined,
    ...(parent
      ? {
          completionBinding: binding,
          recoverUnsealed: true,
          draftDocuments: parent.documents,
        }
      : {}),
  });
  if (!prepared || prepared.wasSealed !== !parent) return;
  if (
    scan.mode === "diff" &&
    parent &&
    Array.isArray(parent.documents[1].findings) &&
    parent.documents[1].findings.length !== prepared.findings.findings.length
  )
    return;
  if (!canPreviewFindings(db, id, prepared.findings)) return;
  verifyManifestBinding(scan, prepared.manifest);
  const body = prepared.manifest.scan as unknown as Fields;
  if (
    !isRecord(body.preservedSources) ||
    !isRecord(body.preservedCheckpointHeads)
  )
    return;
  const sources =
    parent && (hasSeal || retained?.pendingOrder)
      ? sourceState(body, parent.modelSource)
      : (scan.retained_source_digests_json ??
        sourceState(body, parent?.modelSource));
  const heads = JSON.stringify(body.preservedCheckpointHeads);
  const stored = JSON.parse(String(scan.completion_warnings_json)) as string[];
  const warnings = stored.filter(
    (warning) => !warning.startsWith(publicationWarning),
  );
  if (missingParent)
    warnings.push(
      "Saved parent manifest has no scan object. Recovered available worker evidence.",
    );
  warnings.push(...(parent?.warnings ?? []), ...prepared.warnings);

  return async () => {
    await publishStoppedOutputs(
      prepared,
      async () => {
        if (parent) {
          const order =
            hasWorkers && !hasSeal && !recover
              ? (parent.order?.toString() ?? retained?.pendingOrder)
              : undefined;
          if (!order) await parent.publishCheckpoint();
          const frozen = order
            ? JSON.stringify({
                sources: body.preservedSources,
                threatModelSource: parent.modelSource,
                pendingOrder: order,
              })
            : sources;
          const selected =
            recover || retained?.replayingRecovery
              ? JSON.stringify({
                  heads: body.preservedCheckpointHeads,
                  recoveryBaseDigest: scan.seal_manifest_digest,
                  legacyParent: false,
                })
              : heads;
          const updated = db
            .prepare(
              `UPDATE scans SET retained_source_digests_json=?,retained_checkpoint_heads_json=?
          WHERE id=? AND status='failed' AND retained_source_digests_json IS ?`,
            )
            .run(frozen, selected, id, scan.retained_source_digests_json);
          if (!updated.changes)
            throw new Error("Stopped scan sources changed after selection.");
          if (order) await parent.publishCheckpoint();
        } else if (!unchanged())
          throw new Error(
            "Stopped scan sources changed after terminal publication.",
          );
      },
      async () => {
        await writePreparedScanFinalization(prepared, undefined, warnings);
        const digest = publishedManifestDigest(dir, prepared.manifest);
        if (!parent && digest !== scan.seal_manifest_digest)
          throw new Error(
            "The sealed scan manifest changed while it was being published.",
          );
        transaction(db, "BEGIN IMMEDIATE", () => {
          const now = timestamp();
          if (parent || !isDeepStrictEqual(stored, warnings)) {
            indexScan(db, id, dir, prepared, completedAt, true);
            const write = db
              .prepare(
                `UPDATE scans SET seal_manifest_digest=?,retained_source_digests_json=?,retained_checkpoint_heads_json=?,
            completion_warnings_json=?,updated_at=? WHERE id=? AND status='failed'`,
              )
              .run(
                digest,
                sources,
                heads,
                JSON.stringify([...new Set(warnings)]),
                now,
                id,
              );
            if (!write.changes)
              throw new Error(
                "Only a stopped scan can preserve terminal results.",
              );
            db.prepare(
              "UPDATE scan_progress SET reportable_findings_count=?,updated_at=? WHERE scan_id=?",
            ).run(prepared.findings.findings.length, now, id);
          }
          db.prepare(
            "UPDATE deep_scan_runs SET publication_error_message=NULL,updated_at=? WHERE scan_id=? AND publication_error_message IS NOT NULL",
          ).run(now, id);
        });
      },
    );
  };
}

export async function publishAfterStop(
  db: DatabaseSync,
  id: string,
  publish: () => Promise<void>,
) {
  try {
    await publish();
  } catch (error) {
    const scan = completionScan(db, id);
    const warnings = new Set<string>(
      JSON.parse(String(scan.completion_warnings_json)),
    );
    warnings.add(publicationWarning + " " + (error as Error).message);
    db.prepare("UPDATE scans SET completion_warnings_json=? WHERE id=?").run(
      JSON.stringify([...warnings]),
      id,
    );
  }
}
