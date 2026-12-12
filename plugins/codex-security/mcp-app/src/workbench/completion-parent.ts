import { isDeepStrictEqual } from "node:util";
import { hash } from "node:crypto";
import { importTargetName } from "../contract-values";
import { basename } from "node:path";
import { contractJson, parseContractJson } from "../contract-json";
import type { ScanManifest } from "../models";
import { asRecord, isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import { trackingReviewState } from "../sealed-contract";
import {
  completionRecipe,
  readCompletionFile,
  type CompletionScan,
} from "./completion-binding";
import { trustedRoot } from "./finding-artifacts";
import { matchesParentCheckpoints } from "./parent-checkpoints";
import { scanContract } from "./scan-contract";
import type { Observations } from "./worker-observation";

type Document = Record<string, unknown>;

// Preserve decimal tokens in checkpoint digests, including integral floats.
export function completionDocument(bytes: Buffer): Document | undefined {
  const value = parseContractJson(bytes);
  return isRecord(value) ? value : undefined;
}

// Initial publication, replay and interrupted writes must derive identical
// content-addressed names from the same canonical JSON bytes.
export function checkpointSnapshot(folder: string, value: unknown) {
  const bytes = Buffer.from(contractJson(value));
  const digest = hash("sha256", bytes);
  return { name: folder + "/" + digest + ".json", digest, bytes };
}

// An accepted head takes precedence over a partially published canonical set.
// Require canonical files written after the accepted head.
function observation(dir: string, input: string, allowHead: boolean) {
  const root = openScanReadRoot(dir, true);
  try {
    if (!trustedRoot(dir, root)) return;
    function mtime(name: string) {
      const file = root.openFile(name);
      if (!file) return;
      try {
        return file.stat().mtimeNs;
      } finally {
        file.close();
      }
    }
    const head = mtime("checkpoint-head.json");
    if (head !== undefined && !allowHead) return;
    const checkpoints = new Map<string, bigint>();
    for (const directory of [
      "checkpoints",
      "checkpoint-heads",
      "source-order",
    ]) {
      try {
        for (const entry of root.readDirectory(directory)) {
          const name = entry.name.toString();
          if (
            directory !== "checkpoints" ||
            head === undefined ||
            !/^[a-f0-9]{64}\.json$/u.test(name)
          )
            return;
          const path = "checkpoints/" + name,
            time = mtime(path);
          if (time === undefined)
            throw new Error(
              "Saved checkpoint changed after the accepted head.",
            );
          checkpoints.set(path, time);
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
    }
    let modified = mtime(input);
    if (modified === undefined || modified < 0n) return;
    if (head !== undefined) {
      for (const name of ["findings.json", "scan-manifest.json"]) {
        const time = mtime(name);
        if (time === undefined) return;
        if (time < modified) modified = time;
      }
      if (modified <= head) return;
    }
    return { modified, head, checkpoints };
  } finally {
    root.close();
  }
}

/** Capture the canonical parent without inferring any receipt ownership. */
export function captureParent(
  scan: CompletionScan,
  manifest: Document,
  allowHead = false,
  workers?: Observations,
  validatedReduction = false,
  allowPendingProgress = false,
) {
  const dir = String(scan.scan_dir),
    body = manifest.scan;
  if (
    !isRecord(body) ||
    "preservedSources" in body ||
    "preservedCheckpointHeads" in body ||
    (body.artifacts != null &&
      !(Array.isArray(body.artifacts) && !body.artifacts.length))
  )
    return;
  const legacy =
    "coverageRef" in body || (!("review" in body) && !("reviewState" in body));
  const input = legacy ? "coverage.json" : "scan-manifest.json";
  const snapshot = observation(dir, input, allowHead);
  if (!snapshot) return;
  const { modified, head, checkpoints } = snapshot;
  const inputs = new Map<string, Buffer>();
  function read(name: string) {
    const bytes = readCompletionFile(dir, name);
    if (!bytes) return;
    inputs.set(name, bytes);
    return completionDocument(bytes);
  }
  if (
    contractJson(read("scan-manifest.json") ?? null) !== contractJson(manifest)
  )
    return;
  const findings = read("findings.json")?.findings;
  if (!Array.isArray(findings)) return;
  const scope = isRecord(body.scope) ? body.scope : {};
  const coverage: Document | undefined = legacy
    ? read(input)
    : trackingReviewState({
        ...body,
        id: body.id ?? null,
        scope: { includePaths: [], excludePaths: [], ...scope },
      } as unknown as ScanManifest["scan"]);
  if (!coverage) return;
  // A fresh SDK import has exactly one possible receipt: its retained
  // source. Bind the bytes to the content-addressed registration before
  // admitting that receipt. All competing worker evidence still needs replay.
  let importSource: string | undefined;
  if (scan.launch_kind === "import" && head === undefined) {
    const imported = asRecord(asRecord(body.extensions)?.import);
    const format = asRecord(completionRecipe(scan)?.import)?.format;
    if (
      (format !== "csv" && format !== "json") ||
      format !== imported?.format ||
      imported.findingCount !== findings.length ||
      imported.sourceRef !== `artifacts/import/source.${format}`
    )
      return;
    importSource = String(imported.sourceRef);
    const retained = readCompletionFile(dir, importSource);
    if (
      !retained ||
      basename(String(scan.target_path)) !== importTargetName(format, retained)
    )
      throw new Error("The retained import source has changed.");
    inputs.set(importSource, retained);
  }
  // A deadline can retain a reducer that has already passed the full contract checks.
  if (!validatedReduction && !simpleParent(findings, coverage, importSource))
    return;
  const scanId = String(scan.id),
    observedAtNs = String(modified);
  const saved = new Map<string, Buffer>();
  const preservedSources: Record<string, string> = {};
  function record(directory: string, value: unknown) {
    const { name, digest, bytes } = checkpointSnapshot(directory, value);
    saved.set(name, bytes);
    preservedSources[name] = digest;
    return name;
  }
  const current = {
    scanId,
    findings,
    reviewState: coverage,
    scope: body.scope,
    complete: body.complete,
    threatModel: body.threatModel,
  };
  const canonical = record("checkpoints", current);
  let checkpoint = preservedSources[canonical] + ".json";
  let inputCheckpoint: string | undefined;
  let pendingProgress = false;
  if (head !== undefined) {
    const accepted = read("checkpoint-head.json");
    if (
      !accepted ||
      typeof accepted.checkpoint !== "string" ||
      Object.keys(accepted).some(
        (key) => key !== "checkpoint" && key !== "inputCheckpoint",
      ) ||
      ("inputCheckpoint" in accepted &&
        (scan.mode !== "deep" ||
          typeof accepted.inputCheckpoint !== "string")) ||
      (!("inputCheckpoint" in accepted) && checkpoints.size > 2)
    )
      return;
    checkpoint = accepted.checkpoint;
    inputCheckpoint = accepted.inputCheckpoint as string | undefined;
    const entries = new Map<string, Document>();
    for (const [path, modified] of checkpoints) {
      const payload = read(path);
      const name = path.slice("checkpoints/".length);
      if (!payload || name !== hash("sha256", inputs.get(path)!) + ".json")
        return;
      const digest = hash("sha256", contractJson(payload));
      if ((inputCheckpoint || name === checkpoint) && name !== digest + ".json")
        return;
      // Typed progress can arrive between accepting a Deep aggregate and
      // finishing it. Only a partial input linked to this exact head can
      // follow it without changing which aggregate the coordinator selected.
      if (
        allowPendingProgress &&
        inputCheckpoint &&
        payload.scanId === scanId &&
        payload.complete === false &&
        isDeepStrictEqual(payload.publication, {
          previousCheckpoint: checkpoint,
          previousInputCheckpoint: inputCheckpoint,
        })
      )
        pendingProgress = true;
      else {
        if (modified > head)
          throw new Error("Saved checkpoint changed after the accepted head.");
        entries.set(name, payload);
      }
      preservedSources[path] = digest;
      saved.delete(path);
    }
    if (!matchesParentCheckpoints(entries, accepted, current, body.reviewState))
      return;
  }
  const reference = record("checkpoint-heads", {
    checkpoint,
    inputCheckpoint,
    observedAtNs: String(head ?? modified),
  });
  const order = record("source-order", {
    scanId,
    parentContext: {
      canonical,
      canonicalObservedAtNs: observedAtNs,
      head: head === undefined ? undefined : reference,
    },
    sources: {
      ...workers?.sources,
      ...Object.fromEntries(
        Object.entries(preservedSources).map(([name, digest]) => [
          name,
          {
            digest,
            observedAtNs: String(
              checkpoints.get(name) ??
                (name === reference ? head : undefined) ??
                modified,
            ),
          },
        ]),
      ),
    },
  });
  for (const [key, value] of Object.entries(workers?.sources ?? {}))
    preservedSources[key] = value.digest;
  const registered = scanContract(scan).scope;
  const merged: Document = {
    ...body,
    preservedSources,
    preservedCheckpointHeads: {
      ...workers?.heads,
      ...(head === undefined ? {} : { ".": reference }),
    },
  };
  if (isRecord(body.scope))
    merged.scope = {
      ...body.scope,
      includePaths: registered.requiredIncludePaths ?? [scan.scope],
      excludePaths: registered.requiredExcludePaths,
    };
  for (const key of ["sealedAt", "artifacts", "coverageRef"])
    delete merged[key];
  const documents: [Document, Document, Document] = [
    { ...manifest, scan: merged },
    { findings },
    parentReview(coverage),
  ];
  function verify() {
    if (
      !isDeepStrictEqual(observation(dir, input, allowHead), snapshot) ||
      [...inputs].some(
        ([name, bytes]) => !readCompletionFile(dir, name)?.equals(bytes),
      )
    )
      throw new Error("Saved parent draft changed during preparation.");
  }
  return {
    documents,
    order: saved.get(order),
    pendingProgress,
    verify,
    async publishCheckpoint() {
      verify();
      const root = openScanReadRoot(dir, true);
      try {
        if (!trustedRoot(dir, root))
          throw new Error("Scan directory changed during preparation.");
        for (const [path, bytes] of saved)
          root.publishFile(
            path,
            bytes,
            true,
            path === canonical ? modified : undefined,
          );
      } finally {
        root.close();
      }
    },
  };
}

export function parentReview(coverage: Document) {
  const review: Document = { openQuestions: [], ...coverage };
  if (Array.isArray(review.surfaces))
    review.surfaces = review.surfaces.map((row) => ({
      receiptRefs: [],
      ...row,
    }));
  delete review.completeness;

  return review;
}

export function simpleParent(
  findings: unknown[],
  coverage: Document,
  importSource?: string,
) {
  const identities = new Set<string>();
  for (const finding of findings) {
    if (
      !isRecord(finding) ||
      "candidateId" in finding ||
      (!importSource &&
        isRecord(finding.extensions) &&
        ["candidateId", "reportId", "ledgerRowId"].some((key) =>
          Object.hasOwn(finding.extensions as Document, key),
        )) ||
      (isRecord(finding.provenance) &&
        Object.keys(finding.provenance).some((key) => key !== "source"))
    )
      return false;
    const key = contractJson([
      finding.ruleId ?? null,
      finding.identity ?? finding,
    ]);
    if (identities.has(key)) return false;
    identities.add(key);
  }
  for (const key of ["surfaces", "deferred"]) {
    const rows = coverage[key] ?? [];
    if (!Array.isArray(rows)) return false;
    const ids = new Set<string>();
    for (const row of rows) {
      if (
        !isRecord(row) ||
        Object.keys(row).some((field) =>
          /candidate|provenance/iu.test(field),
        ) ||
        (Array.isArray(row.receiptRefs) &&
          row.receiptRefs.length &&
          !(
            importSource &&
            key === "surfaces" &&
            rows.length === 1 &&
            row.id === "import" &&
            isDeepStrictEqual(row.receiptRefs, [importSource])
          ))
      )
        return false;
      if (typeof row.id === "string") {
        if (ids.has(row.id)) return false;
        ids.add(row.id);
      }
    }
  }
  return true;
}
