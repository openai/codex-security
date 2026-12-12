import { hash } from "node:crypto";
import { contractJson, parseContractJson } from "../contract-json";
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
import { captureParent, completionDocument } from "./completion-parent";
import { timestamp } from "./deep-workers";
import {
  frozenParent,
  publishedSelection,
  retainedTarget,
  publicationWarning,
} from "./frozen-parent";
import { stripScanText } from "./scan-text";
import { publishStoppedOutputs } from "./stopped-outputs";
import { transaction } from "./transaction";
import { scanContext } from "./scan-context";
import { captureSavedResults, frozenSelection } from "./retained-coverage";
import { savedWorkers } from "./worker-observation";
import {
  captureWorkers,
  recoverWorkerCheckpoints,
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
  if (!frozen || Object.keys(frozen.sources).length !== 3) return;
  const { canonical, sources, heads } = frozen;
  const { findings, reviewState, scope, threatModel, complete } =
    canonical.value;
  if (!Array.isArray(findings) || !isRecord(reviewState)) return;
  const body: Fields = {
    target: retainedTarget(binding),
    scope: { ...(isRecord(scope) ? scope : {}), ...binding.scope },
    preservedSources: sources,
    preservedCheckpointHeads: heads,
    ...(isRecord(threatModel) ? { threatModel } : {}),
    ...(complete === undefined ? {} : { complete }),
  };
  const review: Fields = { openQuestions: [], ...reviewState };
  if (Array.isArray(review.surfaces))
    review.surfaces = review.surfaces.map((row) => ({
      receiptRefs: [],
      ...row,
    }));
  delete review.completeness;
  return {
    documents: [{ scan: body }, { findings }, review],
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
    const bytes = Buffer.from(
      contractJson({
        checkpoint: head.checkpoint,
        inputCheckpoint: head.inputCheckpoint,
        observedAtNs: String(file.modified),
      }),
    );
    const id = hash("sha256", bytes);
    if (
      sources[path] !== id ||
      path !== prefix + "checkpoint-heads/" + id + ".json"
    )
      throw new Error("Frozen stopped-scan checkpoint set is incomplete.");
    writes.set(path, bytes);
  }
  return writes;
}

function retainedEvidence(scan: CompletionScan) {
  if (scan.retained_source_digests_json === null) return;
  const state: unknown = JSON.parse(String(scan.retained_source_digests_json));
  const selected: unknown = JSON.parse(
    String(scan.retained_checkpoint_heads_json),
  );
  if (!isRecord(state) || (selected !== null && !isRecord(selected)))
    throw new Error("Malformed stopped scan state.");
  const sources = isRecord(state.sources) ? state.sources : state;
  if (!Object.values(sources).every((value) => typeof value === "string"))
    throw new Error("Invalid saved source digest.");
  if (
    isRecord(selected?.heads) &&
    selected.recoveryBaseDigest !== scan.seal_manifest_digest
  )
    throw new Error("Stopped scan changed after selection.");
  const heads = isRecord(selected?.heads) ? selected.heads : (selected ?? {});
  if (
    !Object.values(heads).every(
      (value) => value === null || typeof value === "string",
    )
  )
    throw new Error("Invalid saved checkpoint head.");
  if (
    state.threatModelSource !== undefined &&
    (typeof state.threatModelSource !== "string" ||
      !Object.hasOwn(sources, state.threatModelSource))
  )
    throw new Error("Missing saved threat model source.");
  return {
    frozenSourceDigests: sources as Record<string, string>,
    checkpointHeads: heads as Record<string, string | null>,
    replayingRecovery: isRecord(selected?.heads),
    modelSource: state.threatModelSource,
    pendingOrder:
      typeof state.pendingOrder === "string" ? state.pendingOrder : undefined,
  };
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
  const workers = db
    .prepare("SELECT 1 FROM deep_scan_workers WHERE scan_id=?")
    .get(id);
  const retained = retainedEvidence(scan);
  const unchanged = () => {
    if (!options.recover && retained) {
      const published = publishedSelection(scan);
      if (
        published &&
        isDeepStrictEqual(
          published.preservedSources,
          retained.frozenSourceDigests,
        ) &&
        isDeepStrictEqual(
          published.preservedCheckpointHeads,
          retained.checkpointHeads,
        )
      ) {
        frozenSelection(
          dir,
          id,
          retained.frozenSourceDigests,
          retained.checkpointHeads,
        );
        return true;
      }
    }
    return unchangedSelection(db, scan);
  };
  const bytes = readCompletionFile(dir, "scan-manifest.json");
  const savedManifest = bytes ? completionDocument(bytes) : undefined;
  const missingParent = bytes && !isRecord(savedManifest?.scan);
  if (missingParent && !workers) return;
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
  if (hasSeal) {
    if (!isRecord(manifest?.scan) || manifest.scan.status !== outcome) return;
    if (retained?.replayingRecovery || !unchanged()) {
      if ((!recover && !retained?.replayingRecovery) || !workers) return;
      // A fresh worker can extend the selection only after the previous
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
      if (!retained?.replayingRecovery)
        parent = captureWorkers(db, scan, binding, undefined, {
          recovering: true,
        });
      if (!parent && retained)
        parent = await recoverWorkerCheckpoints(db, scan, binding, retained);
      if (!parent) return;
    }
  } else {
    if (
      isRecord(manifest?.scan) &&
      manifest.scan.artifacts != null &&
      (!Array.isArray(manifest.scan.artifacts) ||
        manifest.scan.artifacts.length)
    )
      return;
    if (workers && !retained) {
      parent = captureWorkers(db, scan, binding, manifest);
    } else if (retained && !workers) parent = frozenDraft(scan, binding);
    else if (
      manifest &&
      !recover &&
      scan.retained_checkpoint_heads_json === null
    )
      parent = captureParent(scan, manifest, true);
    if (
      !parent &&
      (retained || scan.retained_checkpoint_heads_json === null) &&
      scan.launch_kind !== "import"
    ) {
      const warnings: string[] = [],
        selectedModelSource: string[] = [];
      const result = await captureSavedResults(
        dir,
        id,
        { ...binding, target: retainedTarget(binding) },
        savedWorkers(db, id),
        warnings,
        {
          reason: "",
          stopped: false,
          scanMode: String(scan.mode),
          selectedModelSource,
          projectWorkerCoverage: true,
          ignoreInvalidParent: !!missingParent,
          ...retained,
          pendingSnapshots: retained?.pendingOrder
            ? pendingSnapshots(
                dir,
                retained.pendingOrder,
                retained.frozenSourceDigests,
                retained.checkpointHeads,
              )
            : undefined,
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
        modelSource: retained?.modelSource ?? selectedModelSource[0],
      };
    }
    if (!parent) return;
  }
  if (parent) {
    const review = parent.documents[2];
    const deferred = Array.isArray(review.deferred) ? review.deferred : [];
    const reason = stripScanText(
      `Scan ${outcome}; saved findings and pending review were preserved. ${options.message ?? scan.failure_message ?? ""}`,
    );
    const item = { id: "scan-stopped", reason };
    if (!deferred.some((row) => isDeepStrictEqual(row, item)))
      review.deferred = [...deferred, item];
  }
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
            workers && !hasSeal && !recover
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
