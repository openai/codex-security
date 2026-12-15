import { isUtf8 } from "node:buffer";
import { hash } from "node:crypto";
import { parseJson, requireFiniteNumbers } from "../helpers/json";
import { join } from "node:path";
import { findingCandidateId } from "../artifact-scan-draft";
import { isRecord } from "../record";
import { checkpointReviewState } from "../scan-finalization";
import { stripScanText } from "./scan-text";
import type { CoverageDocument, ScanManifest } from "../models";
import { trackingReviewState } from "../sealed-contract";
import {
  expectedCoverageMode,
  readCompletionFile,
  type CompletionScan,
} from "./completion-binding";
import { completionDocument } from "./completion-parent";
import { scanContract } from "./scan-contract";

type Row = Record<string, unknown>;
const deferredReason =
  "Validation was deferred because the scan reached its cost limit";

// Six significant digits with ties rounded to even. toExponential rounds
// exact ties upward, so handle the cases where the preceding digit is even.
export function estimatedDollars(price: number) {
  const tie = /^(\d\.\d{4}[02468])50+(e[+-]\d+)$/u.exec(
    price.toExponential(100),
  );
  const rounded = Number(tie ? tie[1] + tie[2] : price.toExponential(5));
  return rounded && (rounded < 1e-4 || rounded >= 1e6)
    ? rounded.toExponential().replace(/e([-+])(\d)$/u, "e$10$2")
    : String(rounded);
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
        requireFiniteNumbers(row);
      } catch (cause) {
        throw new Error(
          `candidate_ledger.jsonl line ${index + 1}: ${(cause as Error).message}`,
          { cause },
        );
      }
      if (!isRecord(row))
        throw new Error(
          "Canonical Deep Scan candidate ledger rows must be objects.",
        );
      const { candidate_id: id, locations, evidence, summary } = row;
      if (
        typeof id !== "string" ||
        !stripScanText(id) ||
        id === "." ||
        id === ".." ||
        /[\\/]/u.test(id) ||
        ids.has(id) ||
        typeof evidence !== "string" ||
        !stripScanText(evidence) ||
        typeof summary !== "string" ||
        !stripScanText(summary) ||
        !Array.isArray(locations) ||
        !locations.length
      )
        throw new Error(
          "Canonical Deep Scan candidate ledger contains an invalid candidate.",
        );
      ids.add(id);
      const paths = [
        ...new Set(
          locations.map((loc) => {
            if (!isRecord(loc))
              throw new Error(
                "Canonical Deep Scan candidate location must be an object.",
              );
            const path = loc.path;
            if (
              typeof path !== "string" ||
              /[\\\0]|^[A-Za-z]:/u.test(path) ||
              path
                .split("/")
                .some((part) => !part || part === "." || part === "..")
            )
              throw new Error(
                "Canonical Deep Scan candidate location must be repository-relative.",
              );
            return path;
          }),
        ),
      ];
      if (!paths.some((path) => inventory.has(path)))
        throw new Error(
          "Canonical Deep Scan candidate must include a location in its in-scope inventory.",
        );
      const validation = isRecord(row.validation)
        ? row.validation.disposition
        : undefined;
      const attack = isRecord(row.attack_path)
        ? row.attack_path.decision
        : undefined;
      const disposition =
        validation === "deferred" || attack === "deferred"
          ? "needs_follow_up"
          : validation === "not_applicable"
            ? "not_applicable"
            : validation === "suppressed" || attack === "ignore"
              ? "rejected"
              : "needs_follow_up";
      return { id, paths, evidence, summary, disposition };
    });
}

/** Preserve terminal discovery in memory. Publish only after contract validation. */
export function budgetDraft(
  scan: CompletionScan,
  run: CompletionScan | undefined,
  measured: Row | undefined,
  message: string | undefined,
  manifest: Row | undefined,
) {
  if (!measured)
    throw new Error(
      "Budget-exhausted scan completion requires the measured scan cost.",
    );
  if (scan.status !== "running" || scan.mode !== "deep" || !scan.recipe_json)
    throw new Error(
      "Only a running CLI Deep Scan can complete after its cost limit.",
    );
  const recipe = JSON.parse(String(scan.recipe_json));
  if (recipe.mode !== "deep")
    throw new Error(
      "Budget-exhausted scan completion requires a Deep Scan launch recipe.",
    );
  const price = measured.estimatedUsd;
  if (
    typeof recipe.maxCostUsd !== "number" ||
    typeof price !== "number" ||
    price <= recipe.maxCostUsd
  )
    throw new Error("Deep Scan has not exceeded its configured cost limit.");
  if (
    !run ||
    run.status !== "succeeded" ||
    !["capped", "saturated"].includes(String(run.terminal_reason)) ||
    !run.manifest_path
  )
    throw new Error(
      "Budget-exhausted scan completion requires successfully completed Deep Scan discovery.",
    );
  const warning =
    stripScanText(message ?? "") ||
    `Deep Scan reached its cost limit after an estimated $${estimatedDollars(price)}; completed discovery was preserved.`;
  const dir = String(scan.scan_dir),
    mode = expectedCoverageMode(scan);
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
  const { target } = scanContract(scan);
  const body: Row = isRecord(manifest?.scan)
    ? manifest.scan
    : {
        target: {
          kind: target.allowedKinds[0],
          targetId: target.targetId,
          displayName: target.displayName,
          ...(scan.target_revision !== "unversioned"
            ? { revision: scan.target_revision }
            : {}),
          ...(target.requiredSnapshotDigest
            ? { snapshotDigest: target.requiredSnapshotDigest }
            : {}),
        },
        scope: { limitations: [warning] },
        mode,
        reviewState: {},
      };
  if (
    body.artifacts != null &&
    !(Array.isArray(body.artifacts) && !body.artifacts.length)
  )
    throw new Error(
      "Budget-exhausted scan cannot replace an already sealed scan draft.",
    );
  const legacy =
    "coverageRef" in body || (!("review" in body) && !("reviewState" in body));
  const coverageBytes = legacy
    ? readCompletionFile(dir, "coverage.json")
    : undefined;
  if (legacy && !coverageBytes)
    throw new Error("Budget-exhausted scan is missing coverage.json.");
  if (bytes) inputDigests.set("findings.json", hash("sha256", bytes));
  if (coverageBytes)
    inputDigests.set("coverage.json", hash("sha256", coverageBytes));
  const scope = isRecord(body.scope) ? body.scope : {};
  const coverage: Row | undefined = coverageBytes
    ? completionDocument(coverageBytes)
    : trackingReviewState({
        ...body,
        scope,
      } as unknown as ScanManifest["scan"]);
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
      (row) =>
        row?.reason === reason ||
        String(row?.reason).startsWith(deferredReason + ": "),
    )
  )
    deferred.push({ id: "scan-cost-limit", reason });
  const reviewState = checkpointReviewState(
    coverage as unknown as CoverageDocument,
  );
  delete body.coverageRef;
  const updated = {
    ...body,
    mode,
    scope: { ...scope, limitations },
    reviewState,
  };
  return {
    warning,
    inputDigests,
    documents: [
      { ...manifest, scan: updated },
      findings,
      trackingReviewState(updated as unknown as ScanManifest["scan"]),
    ] as const,
  };
}
