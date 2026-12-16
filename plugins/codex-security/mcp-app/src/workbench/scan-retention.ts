import { hash } from "node:crypto";
import { contractJson, parseContractJson } from "../contract-json";
import { canPreviewFindings } from "./finding-page";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { isRecord } from "../record";
import {
  manifestIsSealed,
  prepareScanFinalization,
  type PreparedScanFinalization,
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
  frozenInputs,
  frozenParent,
  retainedEvidence,
  retainedTarget,
  publicationWarning,
} from "./frozen-parent";
import { stripScanText } from "./scan-text";
import { publishStoppedOutputs } from "./stopped-outputs";
import { transaction } from "./transaction";
import { scanContext } from "./scan-context";
import { finalizedReview } from "./scan-manifest";
import { captureSavedResults, observeDrafts } from "./retained-coverage";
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

// Deep completion can seal a projected checkpoint with a separate submitted
// input. Replay only the pair selected by the recorded head, never a later draft.
function deepCompletionInputs(
  existing: PreparedScanFinalization,
  review: Fields,
) {
  const {
    scanDir: dir,
    manifest: { scan },
  } = existing;
  const observed = observeDrafts(dir, scan.id, [{ path: "", reducer: false }]);
  const head = observed.heads["."];
  const bytes = head && observed.writes.get(head);
  const selected = bytes && parseContractJson(bytes);
  if (
    !head ||
    !isRecord(selected) ||
    typeof selected.checkpoint !== "string" ||
    (review.checkpoint !== undefined &&
      (review.checkpoint !== selected.checkpoint ||
        review.inputCheckpoint !== selected.inputCheckpoint)) ||
    (review.checkpoint === undefined &&
      Object.keys(observed.sources).length !== 2)
  )
    return;
  const canonical = "checkpoints/" + selected.checkpoint;
  const admitted = new Set([head, canonical]);
  function checkpoint(name: string) {
    const path = "checkpoints/" + name;
    const file = readCompletionFile(dir, path);
    if (!file || name !== hash("sha256", file) + ".json") return;
    const row = parseContractJson(file);
    if (
      !isRecord(row) ||
      row.scanId !== scan.id ||
      observed.sources[path]?.digest !== hash("sha256", contractJson(row)) ||
      (row.complete !== undefined && row.complete !== true)
    )
      return;
    admitted.add(path);
    return row;
  }
  if (
    typeof selected.inputCheckpoint === "string" &&
    !checkpoint(selected.inputCheckpoint)
  )
    return;
  const parent = checkpoint(selected.checkpoint);
  if (
    !parent ||
    (review.checkpoint === undefined && parent.complete !== true) ||
    !isDeepStrictEqual(parent.scope, scan.scope) ||
    !isDeepStrictEqual(parent.threatModel, scan.threatModel) ||
    !isRecord(parent.reviewState) ||
    !isDeepStrictEqual(parent.reviewState.deferred, review.deferred)
  )
    return;
  for (const path of Object.keys(observed.sources))
    if (!admitted.has(path)) delete observed.sources[path];
  const order = observed.snapshot("source-order", {
    scanId: scan.id,
    sources: observed.sources,
    parentContext: {
      canonical,
      canonicalObservedAtNs: observed.sources[canonical].observedAtNs,
      head,
    },
  });
  const preservedSources = Object.fromEntries(
    Object.entries(observed.sources).map(([path, entry]) => [
      path,
      entry.digest,
    ]),
  );
  preservedSources[order.name] = order.digest;
  return {
    ...frozenInputs(preservedSources, observed.heads),
    pendingSnapshots: observed.writes,
  };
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
  const sealed =
    isRecord(manifest?.scan) && manifestIsSealed(manifest.scan)
      ? manifest.scan
      : undefined;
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
      sealed ? manifest : undefined,
      options.pluginRoot,
    ),
    status: outcome,
  };
  let parent: Parent | undefined;
  let extension: ReturnType<typeof extendWorkerSelection>;
  let completionInputs: ReturnType<typeof frozenInputs> | undefined;
  let completionSnapshots: ReadonlyMap<string, Buffer> | undefined;
  let sealedFiles: Map<string, string> | undefined;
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
  } else if (sealed) {
    const { preservedSources, preservedCheckpointHeads } = sealed;
    // A disk seal alone is not a trusted publication. Validate it, then
    // replay the selected checkpoints before indexing any findings.
    const completed = sealed.status === "completed";
    if (!completed && (sealed.status !== outcome || !retained)) return;
    const existing = await prepareScanFinalization(dir, {
      pluginRoot: options.pluginRoot,
      expectedCoverageMode: binding.coverageMode,
      completionBinding: { ...binding, status: sealed.status },
      findingScope,
    });
    if (!existing?.wasSealed) return;
    verifyManifestBinding(scan, existing.manifest);
    const digest = publishedManifestDigest(dir, existing.manifest);
    const review = completed
      ? finalizedReview({ ...scan, seal_manifest_digest: digest })
      : undefined;
    if (completed && scan.finalized_review_json !== null && !review) return;
    sealedFiles = existing.inputDigests;
    if (
      scan.mode === "deep" &&
      review &&
      preservedSources === undefined &&
      preservedCheckpointHeads === undefined
    ) {
      if (!retained) {
        const inputs = deepCompletionInputs(existing, review);
        if (!inputs) return;
        completionInputs = inputs;
        completionSnapshots = inputs.pendingSnapshots;
      }
    } else if (retained) {
      if (
        !isDeepStrictEqual(preservedSources, retained.frozenSourceDigests) ||
        !isDeepStrictEqual(preservedCheckpointHeads, retained.checkpointHeads)
      )
        return;
    } else
      completionInputs = frozenInputs(
        preservedSources,
        preservedCheckpointHeads,
      );
    if (retained && !hasWorkers) parent = frozenDraft(scan, binding);
  } else {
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
        ...(extension ?? retained ?? completionInputs),
        pendingSnapshots: retained?.pendingOrder
          ? pendingSnapshots(
              dir,
              retained.pendingOrder,
              retained.frozenSourceDigests,
              retained.checkpointHeads,
            )
          : (extension?.pendingSnapshots ?? completionSnapshots),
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
  // Keep every input of the previous seal bound until publication.
  if (sealedFiles)
    for (const [name, digest] of sealedFiles) {
      if (
        prepared.inputDigests.has(name) &&
        prepared.inputDigests.get(name) !== digest
      )
        throw new Error("Sealed scan input changed during recovery.");
      prepared.inputDigests.set(name, digest);
    }
  if (
    sealedFiles &&
    sealedFiles.get("findings.json") !==
      prepared.manifest.scan.artifacts.find(
        (row) => row.path === "findings.json",
      )?.sha256
  )
    throw new Error("Sealed findings changed after checkpoint selection.");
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
