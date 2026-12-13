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
  requestedFindingScope,
  verifyManifestBinding,
  workbenchCompletionBinding,
  type CompletionScan,
} from "./completion-binding";
import { captureParent, completionDocument } from "./completion-parent";
import { timestamp } from "./deep-workers";
import {
  frozenParent,
  unchangedParent,
  publicationWarning,
} from "./frozen-parent";
import { stripScanText } from "./scan-text";
import { publishStoppedOutputs } from "./stopped-outputs";
import { transaction } from "./transaction";
import { scanContext } from "./scan-context";
import { captureWorkers, unchangedWorkers } from "./retained-workers";

export async function stoppedContext(db: DatabaseSync, scanId: string) {
  const render = transaction(db, "BEGIN", () => scanContext(db, scanId));
  return render?.();
}

type Fields = Record<string, unknown>;
type Parent = Pick<
  NonNullable<ReturnType<typeof captureParent>>,
  "documents" | "publishCheckpoint"
> & { modelSource?: string };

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
  const target = binding.target;
  const kind =
    binding.allowedTargetKinds[0] === "git_worktree" &&
    !("snapshotDigest" in target) &&
    binding.allowedTargetKinds.includes("git_revision")
      ? "git_revision"
      : binding.allowedTargetKinds[0];
  const body: Fields = {
    target: { kind, ...target },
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
  const unchanged = () =>
    workers ? unchangedWorkers(db, scan) : unchangedParent(scan);
  const bytes = readCompletionFile(dir, "scan-manifest.json");
  const manifest = bytes ? completionDocument(bytes) : undefined;
  if (bytes && !isRecord(manifest?.scan)) return;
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
    if (!unchanged()) {
      if (!recover || !workers) return;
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
      parent = captureWorkers(db, scan, binding, undefined, {
        recovering: true,
      });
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
    if (workers) {
      if (recover && manifest) return;
      parent = captureWorkers(db, scan, binding, manifest);
    } else if (scan.retained_source_digests_json !== null)
      parent = frozenDraft(scan, binding);
    else if (
      manifest &&
      !recover &&
      scan.retained_checkpoint_heads_json === null
    )
      parent = captureParent(scan, manifest, true);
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
    hasSeal && parent
      ? sourceState(body, parent.modelSource)
      : (scan.retained_source_digests_json ??
        sourceState(body, parent?.modelSource));
  const heads = JSON.stringify(body.preservedCheckpointHeads);
  const stored = JSON.parse(String(scan.completion_warnings_json)) as string[];
  const warnings = stored.filter(
    (warning) => !warning.startsWith(publicationWarning),
  );
  warnings.push(...prepared.warnings);

  return async () => {
    await publishStoppedOutputs(
      prepared,
      async () => {
        if (parent) {
          await parent.publishCheckpoint();
          // Keep the selected inputs even when subsequent projection or
          // indexing fails. Python can finish a pending recovery after a crash.
          const selected = recover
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
            .run(sources, selected, id, scan.retained_source_digests_json);
          if (!updated.changes)
            throw new Error("Stopped scan sources changed after selection.");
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
