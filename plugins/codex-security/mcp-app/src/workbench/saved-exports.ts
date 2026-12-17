import { hash } from "node:crypto";
import { lstatSync } from "node:fs";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { findingCandidateId } from "../artifact-scan-draft";
import { canonicalManifestBytes, parseContractJson } from "../contract-json";
import { csvCell, findingCsvColumns, row } from "../finding-csv-rows";
import { findingsSarif } from "../findings-sarif";
import { parseJson, requireFiniteNumbers } from "../helpers/json";
import type { FindingsDocument, ScanManifest } from "../models";
import { openScanReadRoot } from "../scan-read-root";
import {
  loadSealedContract,
  matchesSealedOutput,
  readThreatModelExport,
} from "../sealed-contract";
import {
  completionScan,
  expectedCoverageMode,
  readCompletionFile,
  verifyManifestBinding,
} from "./completion-binding";
import { readHistory } from "./database";
import { trustedRoot } from "./finding-artifacts";
import { scanResult, workspaceState } from "./scan-context";
import { finalizedReview } from "./scan-manifest";
import { resolveScanId } from "./scan-thread";

const request = z.strictObject({
  scanId: z.string(),
  artifact: z.enum(["threat-model", "findings"]).default("findings"),
  format: z.enum(["json", "sarif", "csv", "md"]).optional(),
  validateOnly: z.boolean().optional(),
  includeDigest: z.boolean().optional(),
});
const paths = {
  json: "findings.json",
  csv: "exports/findings.csv",
  sarif: "exports/results.sarif",
  md: "exports/threatmodel.md",
};
const defer = { requiresPython: true };

// Workbench CSV includes live triage and indexed primary locations. Standalone
// exports use the sealed findings. Only Deep candidate IDs come from the seal.
function indexedRows(db: DatabaseSync, scanId: string) {
  return db
    .prepare(
      `
    SELECT json_array(o.id,o.finding_id,o.title,o.summary,o.severity,o.confidence,
       COALESCE(t.status,'open'),t.close_reason,t.note,o.remediation,l.relative_path,l.start_line,l.end_line) AS data
    FROM finding_occurrences o LEFT JOIN finding_triage t ON t.occurrence_id=o.id
    LEFT JOIN finding_locations l ON l.id=(SELECT id FROM finding_locations WHERE occurrence_id=o.id
       ORDER BY CASE WHEN role='root_control' THEN 0 ELSE 1 END,sort_order LIMIT 1)
    WHERE o.scan_id=? ORDER BY o.created_at,o.id`,
    )
    .all(scanId)
    .map(
      (item) =>
        parseJson(String(item.data)) as (string | bigint | number | null)[],
    );
}

function indexedCsv(
  rows: ReturnType<typeof indexedRows>,
  deep: boolean,
  document: FindingsDocument,
) {
  const candidates = deep
    ? new Map(
        document.findings.map((finding) => [
          finding.occurrenceId,
          findingCandidateId(finding),
        ]),
      )
    : undefined;
  const lines = [row(findingCsvColumns(deep))];
  for (const values of rows) {
    if (candidates)
      values.splice(2, 0, candidates.get(String(values[0])) ?? null);
    lines.push(
      row(
        values.map((value) =>
          typeof value === "string" ? csvCell(value) : String(value ?? ""),
        ),
      ),
    );
  }
  return Buffer.from(lines.join(""));
}

function publish(
  dir: string,
  format: "csv" | "md" | "sarif",
  contents: Buffer,
  manifest: ScanManifest,
  digest: string,
  identity: { dev: bigint; ino: bigint },
) {
  const name = paths[format];
  const reader = openScanReadRoot(dir, true);
  try {
    const current = reader.verify();
    if (
      current.ino !== identity.ino ||
      current.dev !== identity.dev ||
      !trustedRoot(dir, reader)
    )
      throw new Error("Scan directory changed during export.");
    const bytes = readCompletionFile(dir, "scan-manifest.json");
    if (!bytes || "sha256:" + hash("sha256", bytes) !== digest)
      throw new Error("The saved scan manifest changed during export.");
    const output = lstatSync(join(dir, name), {
      bigint: true,
      throwIfNoEntry: false,
    });
    if (
      manifest.scan.artifacts &&
      matchesSealedOutput(
        { path: dir, reader, profile: "tracking" },
        manifest,
        name,
        output,
      )
    )
      throw new Error(
        format.toUpperCase() +
          " output path cannot overwrite a sealed scan artifact",
      );
    reader.publishFile(name, contents, format === "md");
  } finally {
    reader.close();
  }
}

export async function savedExport(
  path: string,
  payload: unknown,
  pluginRoot?: string,
) {
  if (process.platform !== "linux") return defer;
  const {
    artifact,
    scanId,
    validateOnly,
    includeDigest,
    format = artifact === "threat-model" ? "md" : "csv",
  } = request.parse(payload);
  if (artifact === "threat-model" && format !== "md")
    throw new Error("Threat models can only be exported as Markdown (md).");
  if (artifact === "findings" && format === "md")
    throw new Error("Markdown export requires --artifact threat-model.");
  if (!lstatSync(path, { throwIfNoEntry: false }))
    throw new Error("Codex Security scan not found.");
  const snapshot = await readHistory(path, false, (db) => {
    const id = resolveScanId(db, scanId);
    const scan = completionScan(db, id);
    if (
      artifact === "findings" &&
      scan.status !== "complete" &&
      !(scan.status === "failed" && scan.seal_manifest_digest)
    )
      throw new Error(
        "Findings can be exported after the scan completes or preserves stopped results.",
      );
    if (validateOnly) return { id, scan, context: undefined };
    const owner = db
      .prepare(
        "SELECT json_quote(active_scan_id) AS id FROM workspaces WHERE id=?",
      )
      .get(scan.workspace_id);
    const active = owner && JSON.parse(String(owner.id));
    const saved = scanResult(db, id, undefined, undefined, pluginRoot);
    const selected =
      active === id
        ? saved
        : typeof active === "string"
          ? scanResult(db, active, undefined, undefined, pluginRoot)
          : undefined;
    if (!saved || !selected || selected.scan.workspace_id !== scan.workspace_id)
      return defer;
    return {
      id,
      scan,
      context: {
        saved,
        selected,
        workspace: workspaceState(db, String(scan.workspace_id)),
        rows: format === "csv" ? indexedRows(db, id) : [],
      },
    };
  });
  if ("requiresPython" in snapshot) return defer;
  const { id, scan, context } = snapshot;
  const dir = String(scan.scan_dir);
  const bytes = readCompletionFile(dir, "scan-manifest.json");
  if (!bytes) throw new Error("Missing scan-manifest.json.");
  const digest = "sha256:" + hash("sha256", bytes);
  if (
    scan.seal_manifest_digest !== null &&
    scan.seal_manifest_digest !== digest
  )
    throw new Error("The sealed scan manifest changed after completion.");
  const manifest = parseContractJson(bytes) as ScanManifest;
  verifyManifestBinding(scan, manifest);
  const body = manifest.scan;
  const deferred =
    artifact === "findings" &&
    !("coverageRef" in body) &&
    body.review?.deferredCount == null
      ? finalizedReview(scan)?.deferred
      : undefined;
  const savedCount = Array.isArray(deferred) ? deferred.length : undefined;
  if (validateOnly)
    return {
      scan: {
        scanId: id,
        scanDir: dir,
        ...(savedCount === undefined ? {} : { savedDeferredCount: savedCount }),
        ...(includeDigest ? { manifestDigest: digest } : {}),
      },
    };
  if (!context) return defer;
  const result = async (
    snapshot: NonNullable<ReturnType<typeof scanResult>>,
  ) => {
    const files = await snapshot.loadFiles();
    if (!files) return;
    const { reviewerFeedbackPath, coverage, ...artifacts } = files;
    return { ...snapshot.result, ...artifacts };
  };
  const current = await result(context.saved);
  const results =
    context.saved === context.selected
      ? current
      : await result(context.selected);
  if (!current || !results) return defer;
  const response = {
    scan: current,
    workspace: {
      ...context.workspace,
      userContext: results.userContext,
      results,
    },
  };
  requireFiniteNumbers(response);
  const output = join(dir, paths[format]);
  if (format === "md") {
    const model = await readThreatModelExport(
      dir,
      undefined,
      digest,
      pluginRoot,
    );
    publish(dir, format, model.contents, manifest, digest, model.scanIdentity);
    return { ...response, export: { artifact, format, path: output } };
  }
  // Legacy unpinned or unsealed results first need finalization and a DB pin.
  if (
    !scan.seal_manifest_digest ||
    !body.artifacts?.length ||
    !bytes.equals(canonicalManifestBytes(manifest))
  )
    return defer;
  const { contract, scanIdentity, decimalFields, deferredReasons } =
    await loadSealedContract(dir, {
      pluginRoot,
      expectedScanId: id,
      expectedManifestDigest: digest,
      profile: "findings-export",
      findingsFormat: format,
    });
  if (!scanIdentity || contract.mode !== expectedCoverageMode(scan))
    return defer;
  const count = body.coverageRef
    ? contract.review.deferredCount
    : (body.review?.deferredCount ?? savedCount);
  if (format === "csv")
    publish(
      dir,
      format,
      indexedCsv(context.rows, scan.mode === "deep", contract.findings),
      manifest,
      digest,
      scanIdentity,
    );
  if (format === "sarif") {
    const contents = findingsSarif(
      {
        ...contract,
        deferredReasons,
        decimalFields,
        deferredCount: body.coverageRef ? 0 : body.review?.deferredCount,
      },
      savedCount,
    );
    publish(dir, format, contents, manifest, digest, scanIdentity);
    response.scan.artifacts = {
      ...response.scan.artifacts,
      sarifReport: output,
    };
  }
  return {
    ...response,
    export: {
      format,
      path: output,
      ...(count ? { deferredCount: count } : {}),
    },
  };
}
