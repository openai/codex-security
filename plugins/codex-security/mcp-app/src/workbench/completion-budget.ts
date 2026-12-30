import type { SQLOutputValue } from "node:sqlite";
import { isUtf8 } from "node:buffer";
import { hash } from "node:crypto";
import { parseJson, requireFiniteNumbers } from "../helpers/json";
import { assertUniqueJsonKeys } from "../json-keys";
import { join } from "node:path";
import { findingCandidateId } from "../artifact-scan-draft";
import { normalizedScanRelativePath } from "../contract-values";
import { nonblank } from "../finding-evidence";
import { asRecord, isRecord } from "../record";
import { checkpointReviewState } from "../scan-finalization";
import { stripScanText } from "./scan-text";
import { manifestIsSealed, draftReviewState } from "../sealed-contract";
import {
  expectedCoverageMode,
  completionTarget,
  readCompletionFile,
  type CompletionScan,
} from "./completion-binding";
import { completionDocument, usesExternalCoverage } from "./completion-parent";
import { scanContract, scanRecipe } from "./scan-contract";

type Discovery = Record<
  "status" | "terminal_reason" | "manifest_path",
  SQLOutputValue
>;
type Row = Record<string, unknown>;
const deferredReason =
  "Validation was deferred because the scan reached its cost limit";

function locationPath(loc: unknown) {
  if (!isRecord(loc))
    throw new Error(
      "Canonical Deep Scan candidate location must be an object.",
    );
  const path = loc.path;
  if (typeof path !== "string" || normalizedScanRelativePath(path) !== path)
    throw new Error(
      "Canonical Deep Scan candidate location must be repository-relative.",
    );
  return path;
}

function candidates(dir: string, inputDigests: Map<string, string>) {
  const read = (file: string) => {
    const bytes = readCompletionFile(dir, "artifacts/02_discovery/" + file);
    if (!bytes)
      throw new Error(
        "Canonical Deep Scan candidate ledger is missing " + file + ".",
      );
    inputDigests.set("artifacts/02_discovery/" + file, hash("sha256", bytes));
    if (!isUtf8(bytes)) throw new Error(file + " must contain valid UTF-8.");
    return bytes.toString("utf8");
  };
  const inventory = new Set(
    read("in_scope_files.txt")
      .split(/\r?\n/u)
      .filter(Boolean)
      .map((path) => path.replace(/^(?:\.\/)+/u, "")),
  );
  const ids = new Set<string>();
  return read("candidate_ledger.jsonl")
    .split(/\r\n?|\n/u)
    .flatMap((line, index) => {
      if (!stripScanText(line)) return [];
      let row: unknown;
      try {
        row = parseJson(line);
        assertUniqueJsonKeys(line);
        requireFiniteNumbers(row);
      } catch (cause) {
        throw new Error(
          `candidate_ledger.jsonl line ${index + 1}: ${cause instanceof Error ? cause.message : String(cause)}`,
          { cause },
        );
      }
      if (!isRecord(row))
        throw new Error(
          "Canonical Deep Scan candidate ledger rows must be objects.",
        );
      const { candidate_id: id, locations, evidence, summary } = row;
      if (
        !nonblank(id) ||
        id === "." ||
        id === ".." ||
        /[\\/]/u.test(id) ||
        ids.has(id) ||
        !nonblank(evidence) ||
        !nonblank(summary) ||
        !Array.isArray(locations) ||
        !locations.length
      )
        throw new Error(
          "Canonical Deep Scan candidate ledger contains an invalid candidate.",
        );
      ids.add(id);
      const paths = [...new Set(locations.map(locationPath))];
      if (!paths.some((path) => inventory.has(path)))
        throw new Error(
          "Canonical Deep Scan candidate must include a location in its in-scope inventory.",
        );
      const validation = asRecord(row.validation)?.disposition;
      // Older ledgers can retain an attack path after revalidation.
      const disposition =
        validation === "not_applicable"
          ? "not_applicable"
          : validation === "suppressed" ||
              (validation === "reportable" &&
                asRecord(row.attack_path)?.decision === "ignore")
            ? "rejected"
            : "needs_follow_up";
      return { id, paths, evidence, summary, disposition };
    });
}

/** Preserve terminal discovery in memory. Publish only after contract validation. */
export function budgetDraft(
  scan: CompletionScan,
  run: Discovery | undefined,
  measured: Row | undefined,
  message: string | undefined,
  manifest: Row | undefined,
  stopLimit?: number,
) {
  if (!measured)
    throw new Error(
      "Budget-exhausted scan completion requires the measured scan cost.",
    );
  if (
    scan.status !== "running" ||
    scan.mode !== "deep" ||
    typeof scan.recipe_json !== "string" ||
    !scan.recipe_json ||
    typeof scan.scan_dir !== "string"
  )
    throw new Error(
      "Only a running CLI Deep Scan can complete after its cost limit.",
    );
  const recipe = scanRecipe(scan);
  if (recipe?.mode !== "deep")
    throw new Error(
      "Budget-exhausted scan completion requires a Deep Scan launch recipe.",
    );
  // A temporary reservation can stop a run earlier. It never authorizes
  // spending or changes the launch recipe or its request digest.
  const approved = recipe.maxCostUsd;
  if (
    stopLimit !== undefined &&
    approved !== undefined &&
    ((typeof approved !== "number" && typeof approved !== "bigint") ||
      stopLimit > approved)
  )
    throw new Error("A budget stop cannot increase the approved cost limit.");
  const maxCostUsd = stopLimit ?? approved;
  const price = measured.estimatedUsd;
  if (
    (typeof maxCostUsd !== "number" && typeof maxCostUsd !== "bigint") ||
    typeof price !== "number" ||
    !Number.isFinite(price) ||
    price <= maxCostUsd
  )
    throw new Error("Deep Scan has not exceeded its configured cost limit.");
  if (
    !run ||
    run.status !== "succeeded" ||
    (run.terminal_reason !== "capped" && run.terminal_reason !== "saturated") ||
    typeof run.manifest_path !== "string" ||
    !run.manifest_path
  )
    throw new Error(
      "Budget-exhausted scan completion requires successfully completed Deep Scan discovery.",
    );
  const warning =
    stripScanText(message ?? "") ||
    `Deep Scan reached its cost limit after an estimated $${price}; completed discovery was preserved.`;
  const dir = scan.scan_dir,
    mode = expectedCoverageMode(scan, recipe);
  const inputDigests = new Map<string, string>();
  const ledger =
    run.manifest_path === join(dir, "scan-manifest.json")
      ? []
      : candidates(dir, inputDigests);
  const bytes = readCompletionFile(dir, "findings.json");
  if (Boolean(bytes) !== Boolean(manifest))
    throw new Error(
      "Budget-exhausted scan contains an incomplete canonical scan draft.",
    );
  const findings: Row | undefined = bytes
    ? completionDocument(bytes)
    : { findings: [] };
  if (
    !findings ||
    !Array.isArray(findings.findings) ||
    (manifest && !isRecord(manifest.scan))
  )
    throw new Error(
      "Budget-exhausted scan contains an invalid canonical scan draft.",
    );
  const { target } = scanContract(scan, recipe);
  const body: Row = asRecord(manifest?.scan) ?? {
    target: { kind: target.allowedKinds[0], ...completionTarget(scan, target) },
    scope: { limitations: [warning] },
    mode,
    reviewState: {},
  };
  if (manifestIsSealed(body))
    throw new Error(
      "Budget-exhausted scan cannot replace an already sealed scan draft.",
    );
  const legacy = usesExternalCoverage(body);
  const coverageBytes = legacy
    ? readCompletionFile(dir, "coverage.json")
    : undefined;
  if (legacy && !coverageBytes)
    throw new Error("Budget-exhausted scan is missing coverage.json.");
  if (bytes) inputDigests.set("findings.json", hash("sha256", bytes));
  if (coverageBytes)
    inputDigests.set("coverage.json", hash("sha256", coverageBytes));
  const scope = asRecord(body.scope) ?? {};
  const coverage: Row | undefined = coverageBytes
    ? completionDocument(coverageBytes)
    : draftReviewState({ ...body, scope: body.scope ?? scope });
  if (
    !coverage ||
    !Array.isArray(coverage.surfaces) ||
    !Array.isArray(coverage.deferred) ||
    !Array.isArray(coverage.explicitExclusions)
  )
    throw new Error(
      "Budget-exhausted scan contains invalid canonical coverage.",
    );
  const { surfaces, deferred } = coverage;
  const published = new Set(
    findings.findings.filter(isRecord).map(findingCandidateId),
  );
  const saved = new Set(
    deferred.filter(isRecord).map((item) => item.candidateId ?? item.id),
  );
  const existing = new Set(surfaces.filter(isRecord).map((item) => item.id));
  for (const { id, paths, evidence, summary, disposition } of ledger) {
    if (published.has(id) || saved.has(id)) continue;
    const surface = "candidate-" + id;
    if (!existing.has(surface))
      surfaces.push({
        id: surface,
        label: summary,
        notes: evidence,
        receiptRefs: [],
        disposition,
      });
    if (disposition === "needs_follow_up")
      deferred.push({
        id,
        candidateId: id,
        paths,
        surfaceIds: [surface],
        reason: deferredReason + ": " + summary + ". Evidence: " + evidence,
      });
  }
  const reason = deferredReason + ".";
  const limitations = scope.limitations ?? [];
  if (!Array.isArray(limitations))
    throw new Error(
      "Budget-exhausted scan contains invalid scope limitations.",
    );
  if (!limitations.includes(reason)) limitations.push(reason);
  if (
    !deferred.some(
      (row: unknown) =>
        isRecord(row) &&
        (row.reason === reason ||
          (typeof row.reason === "string" &&
            row.reason.startsWith(deferredReason + ": "))),
    )
  )
    deferred.push({ id: "scan-cost-limit", reason });
  const reviewState = checkpointReviewState(coverage);
  delete body.coverageRef;
  delete body.complete;
  const updated = {
    ...body,
    mode,
    scope: { ...scope, limitations },
    reviewState,
  };
  return {
    warning,
    maxCostUsd: stopLimit,
    inputDigests,
    documents: [
      { ...manifest, scan: updated },
      findings,
      draftReviewState(updated),
    ] as const,
  };
}
