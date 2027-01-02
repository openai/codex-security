import { committedBudgetStop } from "./completion-stop";
import { hash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { contractJson } from "../contract-json";
import { isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import {
  readCompletionFile,
  readCompletionArtifact,
  type CompletionScan,
  type CompletionBinding,
} from "./completion-binding";
import { completionDocument, simpleParent } from "./completion-parent";

export const publicationWarning =
  "Saved scan evidence remains on disk; result publication needs follow-up:";

export type CheckpointSelection = {
  frozenSourceDigests: Record<string, string>;
  checkpointHeads: Record<string, string | null>;
  pendingSnapshots?: ReadonlyMap<string, Buffer>;
};

function isRecordOf<T>(
  input: unknown,
  valid: (value: unknown) => value is T,
): input is Record<string, T> {
  return isRecord(input) && Object.values(input).every(valid);
}

export function frozenInputs(
  sources: unknown,
  heads: unknown,
): CheckpointSelection {
  if (!isRecordOf(sources, (value) => typeof value === "string"))
    throw new Error("Invalid saved source digest.");
  if (
    !isRecordOf(heads, (value) => value === null || typeof value === "string")
  )
    throw new Error("Invalid saved checkpoint head.");
  return { frozenSourceDigests: sources, checkpointHeads: heads };
}

export function retainedEvidence(scan: CompletionScan) {
  if (scan.retained_source_digests_json === null) return;
  const state: unknown = JSON.parse(String(scan.retained_source_digests_json));
  const selected: unknown = JSON.parse(
    String(scan.retained_checkpoint_heads_json),
  );
  if (!isRecord(state) || (selected !== null && !isRecord(selected)))
    throw new Error("Malformed stopped scan state.");
  const sources = isRecord(state.sources) ? state.sources : state;
  if (
    isRecord(selected?.heads) &&
    selected.recoveryBaseDigest !== scan.seal_manifest_digest
  )
    throw new Error("Stopped scan changed after selection.");
  const heads = isRecord(selected?.heads) ? selected.heads : (selected ?? {});
  if (
    state.threatModelSource !== undefined &&
    (typeof state.threatModelSource !== "string" ||
      !Object.hasOwn(sources, state.threatModelSource))
  )
    throw new Error("Missing saved threat model source.");
  return {
    ...frozenInputs(sources, heads),
    sealedAggregate: state.sealedAggregate === true,
    leadReview: isRecord(state.leadReview) ? state.leadReview : undefined,
    completedFindingsDigest:
      typeof state.completedFindingsDigest === "string"
        ? state.completedFindingsDigest
        : undefined,
    replayingRecovery: isRecord(selected?.heads),
    modelSource: state.threatModelSource,
    pendingOrder:
      typeof state.pendingOrder === "string" ? state.pendingOrder : undefined,
  };
}

// A compact parent-only retry has exactly one checkpoint, head and order.
// Multi-source selections are replayed by captureSavedResults instead.
export function frozenParent(scan: CompletionScan) {
  const retained = retainedEvidence(scan);
  if (
    !retained ||
    (retained.replayingRecovery && scan.mode !== "diff") ||
    retained.pendingOrder
  )
    return;
  const {
    frozenSourceDigests: sources,
    checkpointHeads: heads,
    modelSource,
  } = retained;
  if (Object.keys(sources).length !== 3) return;
  const dir = String(scan.scan_dir);
  const root = openScanReadRoot(dir, true);
  try {
    function load(folder: string) {
      const entries = root.readDirectory(folder);
      if (entries.length !== 1) return;
      const name = entries[0].name.toString(),
        path = folder + "/" + name;
      const digest = sources[path];
      if (!/^[a-f0-9]{64}\.json$/u.test(name) || !digest) return;
      const bytes = readCompletionFile(dir, path);
      const value = bytes && completionDocument(bytes);
      if (!bytes || !value || hash("sha256", contractJson(value)) !== digest)
        return;
      if (
        name !== digest + ".json" &&
        (folder !== "checkpoints" || name !== hash("sha256", bytes) + ".json")
      )
        return;
      return { value, name, path, digest };
    }
    const canonical = load("checkpoints"),
      head = load("checkpoint-heads"),
      order = load("source-order");
    if (
      !canonical ||
      !head ||
      !order ||
      (modelSource && modelSource !== canonical.path)
    )
      return;
    const { parentContext, sources: times } = order.value;
    const { checkpoint, inputCheckpoint, observedAtNs } = head.value;
    const selected = Object.hasOwn(heads, ".");
    const selection =
      inputCheckpoint === undefined
        ? { checkpoint }
        : { checkpoint, inputCheckpoint };
    const validTime = (value: unknown) =>
      typeof value === "string" && /^-?[0-9]+$/u.test(value);
    if (
      checkpoint !== canonical.name ||
      (inputCheckpoint !== undefined &&
        (scan.mode !== "deep" || inputCheckpoint !== checkpoint)) ||
      !validTime(observedAtNs) ||
      !isDeepStrictEqual(head.value, { ...selection, observedAtNs }) ||
      !isDeepStrictEqual(heads, selected ? { ".": head.path } : {}) ||
      order.value.scanId !== scan.id ||
      !isRecord(parentContext) ||
      !validTime(parentContext.canonicalObservedAtNs) ||
      (!selected && parentContext.canonicalObservedAtNs !== observedAtNs) ||
      !isDeepStrictEqual(parentContext, {
        canonical: canonical.path,
        canonicalObservedAtNs: parentContext.canonicalObservedAtNs,
        ...(selected ? { head: head.path } : {}),
      }) ||
      !isRecord(times) ||
      Object.keys(times).length !== 2 ||
      !isDeepStrictEqual(times[head.path], {
        digest: head.digest,
        observedAtNs,
      })
    )
      return;
    const seen = times[canonical.path];
    const { scanId, findings, reviewState } = canonical.value;
    if (
      !isRecord(seen) ||
      !validTime(seen.observedAtNs) ||
      seen.digest !== canonical.digest ||
      scanId !== scan.id ||
      !Array.isArray(findings) ||
      !isRecord(reviewState) ||
      !simpleParent(scan, findings, reviewState)
    )
      return;
    const live = readCompletionArtifact(dir, "checkpoint-head.json");
    if (
      selected
        ? !live ||
          String(live.modified) !== observedAtNs ||
          !isDeepStrictEqual(completionDocument(live.data), selection)
        : !!live
    )
      return;
    root.verify();
    return { canonical: canonical.value, sources, heads };
  } finally {
    root.close();
  }
}

export function publishedSelection(scan: CompletionScan) {
  if (
    !scan.seal_manifest_digest ||
    !scan.retained_source_digests_json ||
    !scan.retained_checkpoint_heads_json
  )
    return;
  const dir = String(scan.scan_dir);
  const bytes = readCompletionFile(dir, "scan-manifest.json");
  if (!bytes || "sha256:" + hash("sha256", bytes) !== scan.seal_manifest_digest)
    return;
  const body = completionDocument(bytes)?.scan;
  if (isRecord(body) && body.id === scan.id && committedBudgetStop(scan)) {
    const retained = retainedEvidence(scan);
    return {
      ...body,
      preservedSources: retained?.frozenSourceDigests,
      preservedCheckpointHeads: retained?.checkpointHeads,
    };
  }
  if (
    !isRecord(body) ||
    body.id !== scan.id ||
    !isRecord(body.preservedSources)
  )
    return;
  return body;
}

export function retainedTarget(binding: CompletionBinding) {
  const target = binding.target;
  const kind =
    binding.allowedTargetKinds[0] === "git_worktree" &&
    !("snapshotDigest" in target) &&
    binding.allowedTargetKinds.includes("git_revision")
      ? "git_revision"
      : binding.allowedTargetKinds[0];
  return { kind, ...target };
}
