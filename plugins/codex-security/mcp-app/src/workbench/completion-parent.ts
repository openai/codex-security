import { isDeepStrictEqual } from "node:util";
import { hash } from "node:crypto";
import { importTargetName } from "../contract-values";
import { basename, join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { contractJson, parseContractJson } from "../contract-json";
import type { ScanManifest } from "../models";
import { asRecord, isRecord } from "../record";
import { openScanReadRoot, type FileVersions } from "../scan-read-root";
import { manifestIsSealed, trackingReviewState } from "../sealed-contract";
import {
  readCompletionArtifact,
  readCompletionFile,
  type CompletionScan,
} from "./completion-binding";
import { trustedRoot } from "./finding-artifacts";
import { matchesParentCheckpoints } from "./parent-checkpoints";
import { scanContract, scanRecipe } from "./scan-contract";
import type { Observations } from "./worker-observation";

type Document = Record<string, unknown>;

// Preserve decimal tokens in checkpoint digests, including integral floats.
export function completionDocument(bytes: Buffer): Document | undefined {
  const value = parseContractJson(bytes);
  return isRecord(value) ? value : undefined;
}

export function matchesPendingDraft(
  scan: CompletionScan,
  bytes: Buffer | undefined | null,
) {
  const dir = String(scan.scan_dir);
  if (scan.seal_manifest_digest !== null) return;
  if (scan.finalized_review_json === null) return true;
  // The checkpoint selection may have committed just before the seal write.
  // Budget recovery can create the first manifest, so a missing draft
  // digest must match an absent file. Both projected files are required.
  const review: unknown = JSON.parse(String(scan.finalized_review_json));
  if (!isRecord(review) || !isRecord(review.pendingDraft)) return;
  const pending = review.pendingDraft;
  const external = typeof pending.coverage === "string";
  const reviewFile = readCompletionFile(
    dir,
    external ? "coverage.json" : "checkpoint-head.json",
  );
  const findings = readCompletionFile(dir, "findings.json");
  if (
    pending.manifest === (bytes ? hash("sha256", bytes) : undefined) &&
    reviewFile &&
    (external ? pending.coverage : pending.head) ===
      hash("sha256", reviewFile) &&
    findings &&
    pending.findings === hash("sha256", findings)
  )
    return true;
}

// Older workbenches recorded the selected aggregate and its surface count,
// but no digest for separate coverage. Snapshot it on the first verified
// resume or on stop. Retention still verifies the whole seal, scope and count.
export function legacyDeepReview(
  db: DatabaseSync,
  id: string,
  dir: string,
  verified?: { digest: string; surfaces: number },
) {
  const name = "scan-manifest.json";
  const row = db
    .prepare(
      `SELECT r.terminal_reviewed_surface_count AS count
       FROM deep_scan_runs r JOIN scans s ON r.scan_id=s.id
       WHERE s.id=? AND s.finalized_review_json IS NULL AND r.status='succeeded'
       AND r.manifest_path=? AND r.terminal_reviewed_surface_count IS NOT NULL`,
    )
    .get(id, join(dir, name));
  if (!row) return;
  const record = (manifestDigest: string) =>
    JSON.stringify({ manifestDigest, legacySurfaceCount: row.count });
  if (verified) {
    if (row.count !== verified.surfaces)
      throw new Error("Prepared Deep Scan surface count changed.");
    return record(verified.digest);
  }
  try {
    const bytes = readCompletionFile(dir, name);
    const body = bytes && completionDocument(bytes)?.scan;
    if (
      !bytes ||
      !isRecord(body) ||
      body.status !== "completed" ||
      body.coverageRef !== "coverage.json" ||
      body.id !== id
    )
      return;
    return record("sha256:" + hash("sha256", bytes));
  } catch {
    // An unreadable aggregate must not prevent cancellation.
    return;
  }
}

// Initial publication, replay and interrupted writes must derive identical
// content-addressed names from the same canonical JSON bytes.
export function checkpointSnapshot(folder: string, value: unknown) {
  const bytes = Buffer.from(contractJson(value));
  const digest = hash("sha256", bytes);
  return { name: folder + "/" + digest + ".json", digest, bytes };
}

export function checkpointFiles() {
  const sources: Observations["sources"] = {};
  const writes = new Map<string, Buffer>();
  function snapshot(folder: string, value: Document, observedAtNs: string) {
    const { name, digest, bytes } = checkpointSnapshot(folder, value);
    writes.set(name, bytes);
    // A canonical draft can reselect an earlier checkpoint with its own clock.
    sources[name] ??= { digest, observedAtNs };
    return name;
  }
  function recordHead(prefix: string, head: Document, modified: bigint) {
    const { checkpoint, inputCheckpoint } = head;
    const observedAtNs = String(modified);
    return snapshot(
      prefix + "checkpoint-heads",
      { checkpoint, inputCheckpoint, observedAtNs },
      observedAtNs,
    );
  }
  return { sources, writes, snapshot, recordHead };
}

export function sourceOrder(
  scanId: CompletionScan["id"],
  sources: Observations["sources"],
  parentContext?: Document,
  workers?: Observations["sources"],
) {
  const order = checkpointSnapshot("source-order", {
    scanId,
    sources: workers ? { ...workers, ...sources } : sources,
    parentContext,
  });
  // Only the digest list includes the order itself. Keep the parent first
  // and worker sources last in the stored selection.
  const preservedSources = Object.fromEntries(
    Object.entries({ ...sources, [order.name]: order, ...workers }).map(
      ([name, source]) => [name, source.digest],
    ),
  );
  return { name: order.name, bytes: order.bytes, preservedSources };
}

// An accepted head takes precedence over a partially published canonical set.
// Require canonical files written after the accepted head.
function observation(dir: string, input: string) {
  const root = openScanReadRoot(dir, true);
  try {
    if (!trustedRoot(dir, root)) return;
    const mtime = (name: string) => root.statFile(name)?.mtimeNs;
    const head = mtime("checkpoint-head.json");
    const checkpoints = new Map<string, bigint>();
    for (const directory of [
      "checkpoints",
      "checkpoint-heads",
      "source-order",
    ]) {
      for (const entry of root.readOptionalDirectory(directory)) {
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
          throw new Error("Saved checkpoint changed after the accepted head.");
        checkpoints.set(path, time);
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

export function usesExternalCoverage(scan: Document) {
  return "coverageRef" in scan || !("review" in scan || "reviewState" in scan);
}

export function verifyCompletionFiles(
  dir: string,
  identity: { dev: bigint; ino: bigint },
  versions: FileVersions,
) {
  const current = openScanReadRoot(dir, true, versions);
  try {
    if (!trustedRoot(dir, current, identity))
      throw new Error("Scan directory changed during preparation.");
    current.verifyOutputs();
  } finally {
    current.close();
  }
}

// Bind an attempt to the actual draft, including files absent during budget
// recovery. A retry takes its own snapshot, even when replaying a frozen order.
export function readCompletionDraft(scan: CompletionScan) {
  const dir = String(scan.scan_dir);
  const versions: FileVersions = new Map();
  const root = openScanReadRoot(dir, true);
  try {
    const identity = root.verify();
    const file = readCompletionArtifact(dir, "scan-manifest.json");
    const bytes = file?.data;
    if (
      scan.status === "complete" &&
      scan.seal_manifest_digest != null &&
      (!bytes ||
        scan.seal_manifest_digest !== "sha256:" + hash("sha256", bytes))
    )
      throw new Error("The sealed scan manifest changed after completion.");
    const manifest = bytes && completionDocument(bytes);
    versions.set("scan-manifest.json", file?.stat);
    versions.set("findings.json", root.statFile("findings.json"));
    if (!isRecord(manifest?.scan) || !manifestIsSealed(manifest.scan)) {
      // Inline publication removes stale coverage and may install a head.
      for (const name of ["coverage.json", "checkpoint-head.json"])
        versions.set(name, root.outputVersion(name));
    } else if (usesExternalCoverage(manifest.scan))
      versions.set("coverage.json", root.statFile("coverage.json"));
    return {
      bytes,
      manifest,
      versions,
      verify: () => verifyCompletionFiles(dir, identity, versions),
    };
  } finally {
    root.close();
  }
}

export function isUnpublishedParent(scan: unknown): scan is Document {
  return (
    isRecord(scan) &&
    !("preservedSources" in scan) &&
    !("preservedCheckpointHeads" in scan) &&
    !manifestIsSealed(scan)
  );
}

/** Capture the canonical parent without inferring any receipt ownership. */
export function captureParent(
  scan: CompletionScan,
  manifest: Document,
  workers?: Observations,
  validatedReduction = false,
  allowPendingProgress = false,
) {
  const dir = String(scan.scan_dir),
    body = manifest.scan;
  if (!isUnpublishedParent(body)) return;
  const legacy = usesExternalCoverage(body);
  const input = legacy ? "coverage.json" : "scan-manifest.json";
  const observed = observation(dir, input);
  if (!observed) return;
  const { modified, head, checkpoints } = observed;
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
  const document = read("findings.json");
  const findings = document?.findings;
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
  if (
    scan.mode === "diff" &&
    scan.status === "failed" &&
    [
      body.id,
      document?.scanId,
      legacy ? coverage.scanId : asRecord(body.reviewState)?.scanId,
    ].some((id) => id !== undefined && id !== scan.id)
  )
    return;
  // A fresh SDK import has exactly one possible receipt: its retained
  // source. Bind the bytes to the content-addressed registration before
  // admitting that receipt. All competing worker evidence still needs replay.
  let importSource: string | undefined;
  if (scan.launch_kind === "import" && head === undefined) {
    const imported = asRecord(asRecord(body.extensions)?.import);
    const format = asRecord(scanRecipe(scan)?.import)?.format;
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
  if (
    !validatedReduction &&
    !simpleParent(scan, findings, coverage, importSource)
  )
    return;
  const scanId = String(scan.id),
    observedAtNs = String(modified);
  const { sources, writes, snapshot, recordHead } = checkpointFiles();
  const current = {
    scanId,
    findings,
    reviewState: coverage,
    scope: body.scope,
    complete: body.complete,
    threatModel: body.threatModel,
  };
  const canonical = snapshot("checkpoints", current, observedAtNs);
  let reference: string | undefined;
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
    const { checkpoint, inputCheckpoint } = accepted;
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
      sources[path] = { digest, observedAtNs: String(modified) };
      writes.delete(path);
    }
    if (!matchesParentCheckpoints(entries, accepted, current, body.reviewState))
      return;
    reference = recordHead("", accepted, head);
  } else recordHead("", { checkpoint: basename(canonical) }, modified);
  const order = sourceOrder(
    scanId,
    sources,
    { canonical, canonicalObservedAtNs: observedAtNs, head: reference },
    workers?.sources,
  );
  writes.set(order.name, order.bytes);
  const registered = scanContract(scan).scope;
  const merged: Document = {
    ...body,
    preservedSources: order.preservedSources,
    preservedCheckpointHeads: {
      ...workers?.heads,
      ...(reference && { ".": reference }),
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
      !isDeepStrictEqual(observation(dir, input), observed) ||
      [...inputs].some(
        ([name, bytes]) => !readCompletionFile(dir, name)?.equals(bytes),
      )
    )
      throw new Error("Saved parent draft changed during preparation.");
  }
  return {
    documents,
    order: order.bytes,
    pendingProgress,
    verify,
    async publishCheckpoint(versions?: FileVersions) {
      verify();
      const root = openScanReadRoot(dir, true, versions);
      try {
        if (!trustedRoot(dir, root))
          throw new Error("Scan directory changed during preparation.");
        for (const [path, bytes] of writes) {
          if (versions && !versions.has(path)) versions.set(path, undefined);
          root.publishFile(
            path,
            bytes,
            true,
            path === canonical ? modified : undefined,
          );
        }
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
  scan: CompletionScan,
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
    // Stopped diffs validate and scope each row before reconciling authored
    // identities. Replaying the whole draft here can reject valid siblings.
    if (
      scan.status === "failed" &&
      scan.mode === "diff" &&
      isRecord(finding.identity)
    )
      continue;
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
