import { hash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { contractJson } from "../contract-json";
import { isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import {
  readCompletionFile,
  type CompletionScan,
  type workbenchCompletionBinding,
} from "./completion-binding";
import { completionDocument, simpleParent } from "./completion-parent";
import type { Observations, WorkerDraft } from "./worker-observation";

export const publicationWarning =
  "Saved scan evidence remains on disk; result publication needs follow-up:";

type Fields = Record<string, unknown>;

// The native reader admits one immutable parent observation. Older layouts,
// multiple observations and any new evidence require chronology reconciliation.
export function frozenParent(
  scan: CompletionScan,
  body?: Fields,
  workers?: Observations,
  model?: WorkerDraft["model"],
) {
  if (
    !scan.retained_source_digests_json ||
    !scan.retained_checkpoint_heads_json
  )
    return;
  const retained: unknown = JSON.parse(
    String(scan.retained_source_digests_json),
  );
  const heads: unknown = JSON.parse(
    String(scan.retained_checkpoint_heads_json),
  );
  if (!isRecord(retained) || !isRecord(heads) || "heads" in heads) return;
  const wrapped = isRecord(retained.sources);
  const sources = wrapped ? retained.sources : retained;
  const workerCount = Object.keys(workers?.sources ?? {}).length;
  if (
    !isRecord(sources) ||
    Object.keys(sources).length - workerCount < 3 ||
    (wrapped &&
      Object.keys(retained).some(
        (name) => !["sources", "threatModelSource"].includes(name),
      ))
  )
    return;
  if (
    body &&
    (!isDeepStrictEqual(body.preservedSources, sources) ||
      !isDeepStrictEqual(body.preservedCheckpointHeads, heads))
  )
    return;
  const dir = String(scan.scan_dir),
    root = openScanReadRoot(dir, true);
  try {
    function load(directory: string, limit: number) {
      const files = root.readDirectory(directory);
      if (!files.length || files.length > limit) return;
      const entries = [];
      for (const file of files) {
        const name = file.name.toString();
        if (!/^[a-f0-9]{64}[.]json$/u.test(name)) return;
        const path = directory + "/" + name;
        const digest = (sources as Fields)[path];
        if (typeof digest !== "string") return;
        const bytes = readCompletionFile(dir, path);
        const value = bytes && completionDocument(bytes);
        if (!value || hash("sha256", contractJson(value)) !== digest) return;
        // Raw typed inputs can name the original JSON bytes instead.
        if (
          name !== digest + ".json" &&
          (directory !== "checkpoints" ||
            name !== hash("sha256", bytes!) + ".json")
        )
          return;
        entries.push({ value, name, digest, path });
      }
      return entries;
    }
    const checkpoints = load(
        "checkpoints",
        Object.keys(sources).length - workerCount - 2,
      ),
      head = load("checkpoint-heads", 1)?.[0],
      order = load("source-order", 1)?.[0];
    if (
      !checkpoints ||
      !head ||
      !order ||
      checkpoints.length + 2 + workerCount !== Object.keys(sources).length
    )
      return;
    const { parentContext, sources: times } = order.value;
    if (
      order.value.scanId !== scan.id ||
      !isRecord(parentContext) ||
      !isRecord(times)
    )
      return;
    const canonical = checkpoints.find(
      (item) => item.path === parentContext.canonical,
    );
    if (!canonical) return;
    if (
      wrapped &&
      retained.threatModelSource !== canonical.path &&
      (canonical.value.threatModel != null ||
        !model ||
        retained.threatModelSource !== model.source ||
        !workers?.sources[model.source] ||
        !isDeepStrictEqual(body?.threatModel, model.value))
    )
      return;
    const { checkpoint, inputCheckpoint, observedAtNs } = head.value;
    const selection =
      inputCheckpoint === undefined
        ? { checkpoint }
        : { checkpoint, inputCheckpoint };
    if (
      inputCheckpoint === undefined
        ? checkpoints.length > 3
        : scan.mode !== "deep" ||
          !checkpoints.some((item) => item.name === inputCheckpoint)
    )
      return;
    const validTime = (value: unknown) =>
      typeof value === "string" && /^-?[0-9]+$/u.test(value);
    if (
      !validTime(observedAtNs) ||
      !validTime(parentContext.canonicalObservedAtNs) ||
      !isDeepStrictEqual(head.value, { ...selection, observedAtNs }) ||
      !checkpoints.some((item) => item.name === checkpoint)
    )
      return;
    const selected = Object.hasOwn(heads, ".");
    if (
      !isDeepStrictEqual(heads, {
        ...workers?.heads,
        ...(selected ? { ".": head.path } : {}),
      }) ||
      !isDeepStrictEqual(parentContext, {
        canonical: canonical.path,
        canonicalObservedAtNs: parentContext.canonicalObservedAtNs,
        ...(selected ? { head: head.path } : {}),
      })
    )
      return;
    if (
      !selected &&
      (checkpoints.length !== 1 ||
        parentContext.canonicalObservedAtNs !== observedAtNs)
    )
      return;
    if (
      Object.keys(times).length !== checkpoints.length + 1 + workerCount ||
      Object.entries(workers?.sources ?? {}).some(
        ([name, item]) =>
          sources[name] !== item.digest ||
          !isDeepStrictEqual(times[name], item),
      ) ||
      !isDeepStrictEqual(times[head.path], {
        digest: head.digest,
        observedAtNs,
      })
    )
      return;
    for (const item of checkpoints) {
      const seen = times[item.path];
      if (
        !isRecord(seen) ||
        !validTime(seen.observedAtNs) ||
        seen.digest !== item.digest ||
        item.value.scanId !== scan.id ||
        !Array.isArray(item.value.findings) ||
        !isRecord(item.value.reviewState) ||
        !simpleParent(item.value.findings, item.value.reviewState)
      )
        return;
    }
    const live = root.openFile("checkpoint-head.json");
    if (live) {
      try {
        if (!selected || String(live.stat().mtimeNs) !== observedAtNs) return;
        const bytes = readCompletionFile(dir, "checkpoint-head.json");
        if (!bytes || !isDeepStrictEqual(completionDocument(bytes), selection))
          return;
      } finally {
        live.close();
      }
    } else if (selected) return;
    root.verify();
    return { canonical, sources, heads };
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
  if (
    !isRecord(body) ||
    body.id !== scan.id ||
    !isRecord(body.preservedSources)
  )
    return;
  return body;
}

export function unchangedParent(scan: CompletionScan) {
  const body = publishedSelection(scan);
  return !!body && !!frozenParent(scan, body);
}

export function retainedTarget(
  binding: ReturnType<typeof workbenchCompletionBinding>,
) {
  const target = binding.target;
  const kind =
    binding.allowedTargetKinds[0] === "git_worktree" &&
    !("snapshotDigest" in target) &&
    binding.allowedTargetKinds.includes("git_revision")
      ? "git_revision"
      : binding.allowedTargetKinds[0];
  return { kind, ...target };
}
