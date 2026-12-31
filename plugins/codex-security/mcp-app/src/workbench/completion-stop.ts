import { hash } from "node:crypto";
import { canonicalManifestBytes, contractJson } from "../contract-json";
import type { FindingsDocument } from "../models";
import { asRecord, isRecord } from "../record";
import { draftReviewState } from "../sealed-contract";
import { openScanReadRoot, type FileVersions } from "../scan-read-root";
import {
  readCompletionArtifact,
  readCompletionFile,
  type CompletionScan,
} from "./completion-binding";
import {
  checkpointFiles,
  completionDocument,
  sourceOrder,
} from "./completion-parent";
import { trustedRoot } from "./finding-artifacts";

const outputs = [
  "scan-manifest.json",
  "findings.json",
  "coverage.json",
  "checkpoint-head.json",
];

function digest(dir: string, path: string) {
  const bytes = readCompletionFile(dir, path);
  return bytes && hash("sha256", bytes);
}

// The scan row owns the stop, even if the process exits partway through
// replacing a draft. Only the immutable checkpoint has been staged so far.
export function budgetStopRecord(
  dir: string,
  seal: Buffer,
  checkpoint: string,
  findings: FindingsDocument,
  cost: string,
  warning: string,
  maxCostUsd?: number,
) {
  const { findings: _, ...envelope } = findings;
  return {
    original: Object.fromEntries(
      outputs.map((name) => [name, digest(dir, name)]),
    ),
    seal: seal.toString(),
    checkpoint,
    envelope,
    cost,
    warning,
    maxCostUsd,
  };
}

export function budgetStop(scan: CompletionScan) {
  if (scan.mode !== "deep" || !scan.finalized_review_json) return;
  const review = asRecord(JSON.parse(String(scan.finalized_review_json)));
  if (review?.budgetStop)
    return review.budgetStop as ReturnType<typeof budgetStopRecord>;
}

export function pendingBudgetStop(scan: CompletionScan) {
  const stop = scan.status === "running" && budgetStop(scan);
  if (!stop) return;
  const dir = String(scan.scan_dir);
  const seal = Buffer.from(stop.seal);
  const manifest = completionDocument(seal);
  const body = manifest?.scan;
  const checkpoint = readCompletionFile(dir, "checkpoints/" + stop.checkpoint);
  const saved = checkpoint && completionDocument(checkpoint);
  if (
    !isRecord(body) ||
    body.id !== scan.id ||
    body.status !== "failed" ||
    !checkpoint ||
    hash("sha256", checkpoint) + ".json" !== stop.checkpoint ||
    !saved ||
    saved.scanId !== scan.id ||
    !isRecord(saved.reviewState)
  )
    throw new Error(
      "The pending cost-stop checkpoint changed after preparation.",
    );
  const findings = { ...stop.envelope, findings: saved.findings };
  const expected: Record<string, string | null> = {
    "scan-manifest.json": hash("sha256", seal),
    "findings.json": hash("sha256", canonicalManifestBytes(findings)),
    "coverage.json": null,
    "checkpoint-head.json": hash(
      "sha256",
      canonicalManifestBytes({ checkpoint: stop.checkpoint }),
    ),
  };
  const sealed = digest(dir, outputs[0]) === expected[outputs[0]];
  for (const name of outputs) {
    const current = digest(dir, name);
    if (
      current !== expected[name] &&
      (sealed || current !== stop.original[name])
    )
      throw new Error(
        "The pending cost-stop " + name + " changed after preparation.",
      );
  }
  // Validate the pinned selection through normal finalization. Its canonical
  // seal must match byte for byte before any remaining output can be written.
  const { artifacts: _, ...unsealed } = body;
  const draft = { ...unsealed, reviewState: saved.reviewState };
  return {
    ...stop,
    manifest,
    review: saved.reviewState,
    documents: sealed
      ? undefined
      : ([
          { ...manifest, scan: draft },
          findings,
          draftReviewState(draft),
        ] as const),
  };
}

// Keep the selected aggregate separate from earlier or later worker drafts.
// Save the same immutable head and ordering evidence used by stopped scans.
export function budgetStopSources(
  dir: string,
  id: string,
  checkpoint: string,
  versions: FileVersions,
) {
  const root = openScanReadRoot(dir, true, versions);
  try {
    if (!trustedRoot(dir, root))
      throw new Error("Expected a trusted scan directory.");
    const path = "checkpoints/" + checkpoint;
    const selected = readCompletionArtifact(dir, path);
    const head = readCompletionArtifact(dir, "checkpoint-head.json");
    if (
      !selected ||
      hash("sha256", selected.data) + ".json" !== checkpoint ||
      !head?.data.equals(canonicalManifestBytes({ checkpoint }))
    )
      throw new Error("The cost-stop checkpoint changed after preparation.");
    versions.set(path, selected.stat);
    versions.set("checkpoint-head.json", head.stat);
    const files = checkpointFiles();
    const reference = files.recordHead("", { checkpoint }, head.modified);
    const observedAtNs = String(selected.modified);
    files.sources[path] = {
      digest: hash("sha256", contractJson(completionDocument(selected.data))),
      observedAtNs,
    };
    const order = sourceOrder(id, files.sources, {
      canonical: path,
      canonicalObservedAtNs: observedAtNs,
      head: reference,
    });
    files.writes.set(order.name, order.bytes);
    for (const [name, bytes] of files.writes) {
      versions.set(name, root.outputVersion(name));
      root.publishFile(name, bytes, true);
    }
    root.verifyOutputs();
    return {
      sources: JSON.stringify(order.preservedSources),
      heads: JSON.stringify({ ".": reference }),
    };
  } finally {
    root.close();
  }
}

export function committedBudgetStop(scan: CompletionScan) {
  return (
    scan.status === "failed" &&
    scan.mode === "deep" &&
    typeof asRecord(JSON.parse(String(scan.finalized_review_json)))
      ?.costStopCheckpoint === "string"
  );
}
