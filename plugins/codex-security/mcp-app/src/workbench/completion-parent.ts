import { isDeepStrictEqual } from "node:util";
import { hash } from "node:crypto";
import { importTargetName } from "../contract-values";
import { basename } from "node:path";
import { contractJson } from "../contract-json";
import { parseJsonNumbers } from "../helpers/json";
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
import { scanContract } from "./scan-contract";
import type { Observations } from "./worker-observation";

type Document = Record<string, unknown>;

// A checkpoint commits to the exact Python JSON number representation.
export function completionDocument(bytes: Buffer): Document | undefined {
  let supported = true;
  const document = parseJsonNumbers(
    new TextDecoder("utf-8", { fatal: true }).decode(bytes),
    (value, token) => {
      if (
        typeof value !== "number" ||
        !Number.isFinite(value) ||
        (Number.isInteger(value) &&
          (!Number.isSafeInteger(value) || !/^-?\d+$/u.test(token)))
      )
        supported = false;
      return value;
    },
  );
  return supported && isRecord(document) ? document : undefined;
}

// An accepted head takes precedence over a partially published canonical set.
// Only admit one, complete publication; any competing checkpoints need replay.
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
            checkpoints.size === 2 ||
            !/^[a-f0-9]{64}\.json$/u.test(name)
          )
            return;
          const path = "checkpoints/" + name,
            time = mtime(path);
          if (time === undefined || time > head) return;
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
  if (!simpleParent(findings, coverage, importSource)) return;
  const scanId = String(scan.id),
    observedAtNs = String(modified);
  const saved = new Map<string, Buffer>();
  const preservedSources: Record<string, string> = {};
  function record(directory: string, value: unknown) {
    const bytes = Buffer.from(contractJson(value)),
      digest = hash("sha256", bytes);
    const name = directory + "/" + digest + ".json";
    saved.set(name, bytes);
    preservedSources[name] = digest;
    return name;
  }
  const canonical = record("checkpoints", {
    scanId,
    findings,
    reviewState: coverage,
    scope: body.scope,
    complete: body.complete,
    threatModel: body.threatModel,
  });
  let checkpoint = preservedSources[canonical] + ".json";
  if (head !== undefined) {
    const accepted = read("checkpoint-head.json");
    if (
      !accepted ||
      typeof accepted.checkpoint !== "string" ||
      Object.keys(accepted).length !== 1 ||
      !checkpoints.has("checkpoints/" + accepted.checkpoint)
    )
      return;
    checkpoint = accepted.checkpoint;
    for (const path of checkpoints.keys()) {
      const payload = read(path);
      if (
        !payload ||
        path !== "checkpoints/" + hash("sha256", inputs.get(path)!) + ".json"
      )
        return;
      // The projected checkpoint can retain an inventory strategy dropped
      // from inline metadata. The optional raw input predates projection.
      const selected = path === "checkpoints/" + checkpoint;
      if (
        !isRecord(payload.reviewState) ||
        payload.scanId !== scanId ||
        Object.keys(payload).some(
          (k) =>
            ![
              "scanId",
              "findings",
              "reviewState",
              "scope",
              "complete",
              "threatModel",
            ].includes(k),
        ) ||
        (selected
          ? payload.complete !== body.complete
          : payload.complete !== (body.complete !== false)) ||
        !isDeepStrictEqual(payload.findings, findings) ||
        !isDeepStrictEqual(payload.threatModel, body.threatModel) ||
        ((selected || payload.scope !== undefined) &&
          !isDeepStrictEqual(payload.scope, body.scope))
      )
        return;
      const expected = selected
        ? {
            ...coverage,
            inventoryStrategy: payload.reviewState.inventoryStrategy,
          }
        : body.reviewState;
      if (!isDeepStrictEqual(payload.reviewState, expected)) return;
      const digest = hash("sha256", contractJson(payload));
      if (selected && checkpoint !== digest + ".json") return;
      preservedSources[path] = digest;
      saved.delete(path);
    }
  }
  const reference = record("checkpoint-heads", {
    checkpoint,
    observedAtNs: String(head ?? modified),
  });
  record("source-order", {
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
  const review: Document = { openQuestions: [], ...coverage };
  if (Array.isArray(review.surfaces))
    review.surfaces = review.surfaces.map((row) => ({
      receiptRefs: [],
      ...row,
    }));
  delete review.completeness;
  const documents: [Document, Document, Document] = [
    { ...manifest, scan: merged },
    { findings },
    review,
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
      (isRecord(finding.extensions) &&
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
