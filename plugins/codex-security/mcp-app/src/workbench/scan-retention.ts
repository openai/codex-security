import { storedCompletionWarnings } from "./scan-summary";
import { committedBudgetStop } from "./completion-stop";
import { hash } from "node:crypto";
import { basename } from "node:path";
import {
  canonicalManifestBytes,
  contractJson,
  parseContractJson,
} from "../contract-json";
import { canPreviewFindings } from "./finding-page";
import { recordSealedFindingUpdates } from "./finding-updates";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { asRecord, isRecord } from "../record";
import {
  checkpointReviewState,
  prepareScanFinalization,
  type PreparedScanFinalization,
  writePreparedScanFinalization,
} from "../scan-finalization";
import { isReportable } from "../scan-report";
import { manifestIsSealed } from "../sealed-contract";
import {
  completionScan,
  indexScan,
  publishedManifestDigest,
  readCompletionFile,
  readCompletionArtifact,
  requestedFindingScope,
  verifyManifestBinding,
  workbenchCompletionBinding,
  type CompletionBinding,
  type CompletionScan,
} from "./completion-binding";
import {
  captureParent,
  checkpointFiles,
  checkpointSnapshot,
  matchesPendingDraft,
  readCompletionDraft,
  parentReview,
  sourceOrder,
} from "./completion-parent";
import { timestamp } from "./deep-workers";
import {
  type CheckpointSelection,
  frozenInputs,
  frozenParent,
  retainedEvidence,
  retainedTarget,
  publicationWarning,
} from "./frozen-parent";
import { publishStoppedOutputs } from "./stopped-outputs";
import { transaction } from "./transaction";
import { scanContext } from "./scan-context";
import { finalizedReview } from "./scan-manifest";
import {
  addStoppedReview,
  captureSavedResults,
  observeDrafts,
} from "./retained-coverage";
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
  binding: CompletionBinding,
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

// A legacy seal has the complete aggregate but no checkpoint head. Replay
// just its verified documents, never a later live draft or worker result.
function externalDeepInputs(
  existing: PreparedScanFinalization,
  modified: bigint,
) {
  const {
    manifest: { scan },
    findings,
    coverage,
  } = existing;
  const files = checkpointFiles();
  const canonicalObservedAtNs = String(modified);
  const canonical = files.snapshot(
    "checkpoints",
    {
      scanId: scan.id,
      complete: true,
      scope: scan.scope,
      findings: findings.findings,
      reviewState: checkpointReviewState(coverage),
      threatModel: scan.threatModel,
    },
    canonicalObservedAtNs,
  );
  files.recordHead("", { checkpoint: basename(canonical) }, modified);
  const order = sourceOrder(scan.id, files.sources, {
    canonical,
    canonicalObservedAtNs,
  });
  files.writes.set(order.name, order.bytes);
  return {
    ...frozenInputs(order.preservedSources, {}),
    pendingSnapshots: files.writes,
  };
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
  const order = sourceOrder(scan.id, observed.sources, {
    canonical,
    canonicalObservedAtNs: observed.sources[canonical].observedAtNs,
    head,
  });
  observed.writes.set(order.name, order.bytes);
  return {
    ...frozenInputs(order.preservedSources, observed.heads),
    pendingSnapshots: observed.writes,
  };
}

function verifySealedFindings(
  prepared: PreparedScanFinalization,
  sealed: PreparedScanFinalization,
  completed: boolean,
  deep: boolean,
) {
  const digest = sealed.inputDigests.get("findings.json");
  const receipt = prepared.manifest.scan.artifacts.find(
    (row) => row.path === "findings.json",
  );
  if (digest === receipt?.sha256) return;
  // Replaying checkpoints can serialize 8.0 as 8 and normalizes details such
  // as an empty list. Keep the original spellings only if the normalized
  // findings are identical and the sealed bytes did not change.
  const bytes =
    (completed || deep) &&
    readCompletionFile(prepared.scanDir, "findings.json");
  const original = bytes && parseContractJson(bytes);
  if (
    !bytes ||
    !receipt ||
    !isDeepStrictEqual(
      completed ? sealed.findings : original,
      prepared.findings,
    ) ||
    hash("sha256", bytes) !== digest ||
    !bytes.equals(canonicalManifestBytes(original))
  )
    throw new Error("Sealed findings changed after checkpoint selection.");
  Object.assign(prepared.findings, original);
  receipt.sha256 = digest;
}

export async function prepareRetention(
  db: DatabaseSync,
  id: string,
  options: {
    outcome: "failed" | "canceled" | "interrupted";
    completedAt: string;
    message?: string;
    recover?: boolean;
    replayCancellation?: boolean;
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
  const draft = readCompletionDraft(scan);
  const { bytes, manifest: savedManifest } = draft;
  const missingParent = bytes && !isRecord(savedManifest?.scan);
  if (missingParent && !hasWorkers) return;
  const manifest = missingParent ? undefined : savedManifest;
  const hasSeal = scan.seal_manifest_digest !== null;
  const sealed =
    isRecord(manifest?.scan) && manifestIsSealed(manifest.scan)
      ? manifest.scan
      : undefined;
  // A stop can replace the completed manifest before either database
  // transaction commits. Older selections have only the finalized review.
  const completedReport =
    !!sealed &&
    (retained
      ? !!retained.completedFindingsDigest ||
        scan.finalized_review_json !== null
      : sealed.status === "completed");
  const { completedAt, recover } = options;
  if (
    scan.mode === "deep" &&
    !sealed &&
    !retained &&
    !matchesPendingDraft(scan, bytes)
  )
    return;
  // If cancellation could not freeze the sources, only an already prepared
  // Deep aggregate can prove which results were selected before the stop.
  const preparedDeep =
    scan.mode === "deep" &&
    scan.finalized_review_json !== null &&
    sealed?.status === "completed" &&
    sealed.preservedSources === undefined &&
    sealed.preservedCheckpointHeads === undefined;
  const externalAggregate =
    preparedDeep && sealed.coverageRef === "coverage.json";
  if (options.replayCancellation && !hasSeal && !retained && !preparedDeep)
    return;
  const outcome =
    options.outcome === "failed" &&
    db
      .prepare(
        "SELECT 1 FROM deep_scan_runs WHERE scan_id=? AND status='interrupted'",
      )
      .get(id)
      ? "interrupted"
      : options.outcome;
  const binding: CompletionBinding = {
    ...workbenchCompletionBinding(
      scan,
      completedAt,
      sealed ? manifest : undefined,
    ),
    status: outcome,
  };
  let parent: Parent | undefined;
  let extension: ReturnType<typeof extendWorkerSelection>;
  let completionInputs: CheckpointSelection | undefined;
  let sealedReport: PreparedScanFinalization | undefined;
  if (hasSeal) {
    if (!isRecord(manifest?.scan) || manifest.scan.status !== outcome) return;
    if (retained?.replayingRecovery || !unchanged()) {
      if (!retained || (!recover && !retained.replayingRecovery) || !hasWorkers)
        return;
      // Workers may extend the selection only after the previous
      // publication has passed the same sealed artifact checks as a replay.
      const existing = await prepareScanFinalization(dir, {
        expectedCoverageMode: binding.coverageMode,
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
      expectedCoverageMode: binding.coverageMode,
      completionBinding: completed
        ? { ...binding, status: "completed" }
        : binding,
      findingScope,
    });
    if (!existing?.wasSealed) return;
    verifyManifestBinding(scan, existing.manifest);
    const digest = publishedManifestDigest(dir, existing.manifest);
    const review = completed ? finalizedReview(scan, digest) : undefined;
    if (completed && scan.finalized_review_json !== null && !review) return;
    if (
      retained?.completedFindingsDigest &&
      existing.inputDigests.get("findings.json") !==
        retained.completedFindingsDigest
    )
      throw new Error("Sealed findings changed after checkpoint selection.");
    sealedReport = existing;
    if (preparedDeep && review) {
      if (!retained) {
        // Inline retries must never infer a selection from a later live head.
        if (
          options.replayCancellation &&
          !externalAggregate &&
          typeof review.checkpoint !== "string"
        )
          return;
        const coverage = draft.versions.get("coverage.json");
        if (
          review.legacySurfaceCount !== undefined &&
          review.legacySurfaceCount !== existing.coverage.surfaces.length
        )
          return;
        const inputs = externalAggregate
          ? coverage && externalDeepInputs(existing, coverage.mtimeNs)
          : deepCompletionInputs(existing, review);
        if (!inputs) return;
        completionInputs = inputs;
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
      (!recover ||
        (scan.mode === "diff" &&
          !draft.versions.get("checkpoint-head.json"))) &&
      scan.retained_checkpoint_heads_json === null
    )
      parent = captureParent(scan, manifest);
  }
  if (!parent && (!hasSeal || extension)) {
    if (
      (!retained && scan.retained_checkpoint_heads_json !== null) ||
      scan.launch_kind === "import"
    )
      return;
    const warnings: string[] = [];
    const selection: CheckpointSelection | undefined =
      extension ?? retained ?? completionInputs;
    const result = await captureSavedResults(
      dir,
      id,
      { ...binding, target: retainedTarget(binding) },
      workers,
      warnings,
      {
        scanMode: String(scan.mode),
        findingScope,
        completed: completedReport,
        ignoreInvalidParent: !!missingParent,
        ...selection,
        pendingSnapshots: retained?.pendingOrder
          ? pendingSnapshots(
              dir,
              retained.pendingOrder,
              retained.frozenSourceDigests,
              retained.checkpointHeads,
            )
          : selection?.pendingSnapshots,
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
        ? result.modelSource
        : (retained?.modelSource ?? result.modelSource),
      async publishCheckpoint() {
        extension?.verify?.();
        await result.publishCheckpoint();
      },
    };
  }
  if (parent) {
    // Checkpoints omit lead review. Once selected, the saved review takes
    // precedence over an uncommitted manifest on disk.
    const leadReview = retained
      ? retained.leadReview
      : asRecord(sealedReport?.manifest.scan.extensions)?.leadReview;
    const body = parent.documents[0].scan;
    if (scan.mode === "standard" && isRecord(leadReview) && isRecord(body))
      body.extensions = { ...asRecord(body.extensions), leadReview };
    addStoppedReview(
      parent.documents[2],
      outcome,
      options.message ?? scan.failure_message,
    );
  }
  const prepared = await prepareScanFinalization(dir, {
    expectedCoverageMode: binding.coverageMode,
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
  // Keep every input of the previous seal bound until publication.
  if (sealedReport) {
    for (const [name, digest] of sealedReport.inputDigests) {
      if (
        prepared.inputDigests.has(name) &&
        prepared.inputDigests.get(name) !== digest
      )
        throw new Error("Sealed scan input changed during recovery.");
      prepared.inputDigests.set(name, digest);
    }
    verifySealedFindings(
      prepared,
      sealedReport,
      completedReport,
      scan.mode === "deep",
    );
  }
  if (!canPreviewFindings(db, id, prepared.findings)) return;
  verifyManifestBinding(scan, prepared.manifest);
  const body: Fields =
    !parent && retained && committedBudgetStop(scan)
      ? {
          preservedSources: retained.frozenSourceDigests,
          preservedCheckpointHeads: retained.checkpointHeads,
        }
      : prepared.manifest.scan;
  if (
    !isRecord(body.preservedSources) ||
    !isRecord(body.preservedCheckpointHeads)
  )
    return;
  let sources = scan.retained_source_digests_json;
  if (sources === null || (parent && (hasSeal || retained?.pendingOrder))) {
    const metadata: Fields = {};
    if (isRecord(body.threatModel))
      metadata.threatModelSource =
        parent?.modelSource ??
        Object.keys(body.preservedSources).find((path) =>
          path.startsWith("checkpoints/"),
        );
    if (externalAggregate) metadata.sealedAggregate = true;
    const leadReview = asRecord(body.extensions)?.leadReview;
    if (scan.mode === "standard" && isRecord(leadReview))
      metadata.leadReview = leadReview;
    if (sealed?.status === "completed")
      metadata.completedFindingsDigest =
        sealedReport?.inputDigests.get("findings.json");
    sources = JSON.stringify(
      Object.keys(metadata).length
        ? { sources: body.preservedSources, ...metadata }
        : body.preservedSources,
    );
  }
  const heads = JSON.stringify(body.preservedCheckpointHeads);
  const stored = storedCompletionWarnings(scan.completion_warnings_json);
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
      draft.verify,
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
      async (root, versions) => {
        await writePreparedScanFinalization(
          prepared,
          undefined,
          warnings,
          versions,
        );
        // Index the normalized details, as for a completed CLI or SDK scan.
        if (sealedReport) prepared.findings = sealedReport.findings;
        const digest = publishedManifestDigest(dir, prepared.manifest);
        if (!parent && digest !== scan.seal_manifest_digest)
          throw new Error(
            "The sealed scan manifest changed while it was being published.",
          );
        transaction(db, "BEGIN IMMEDIATE", () => {
          const now = timestamp();
          if (parent || !isDeepStrictEqual(stored, warnings)) {
            indexScan(db, id, dir, prepared, completedAt, true);
            if (scan.mode !== "deep")
              recordSealedFindingUpdates(db, scan, prepared, "retained");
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
            const reportable = prepared.findings.findings.filter(isReportable);
            db.prepare(
              "UPDATE scan_progress SET reportable_findings_count=?,updated_at=? WHERE scan_id=?",
            ).run(reportable.length, now, id);
          }
          db.prepare(
            "UPDATE deep_scan_runs SET publication_error_message=NULL,updated_at=? WHERE scan_id=? AND publication_error_message IS NOT NULL",
          ).run(now, id);
          root.verifyOutputs();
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
      storedCompletionWarnings(scan.completion_warnings_json),
    );
    warnings.add(publicationWarning + " " + (error as Error).message);
    db.prepare("UPDATE scans SET completion_warnings_json=? WHERE id=?").run(
      JSON.stringify([...warnings]),
      id,
    );
  }
}
