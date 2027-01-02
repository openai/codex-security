import { hash } from "node:crypto";
import { lstatSync } from "node:fs";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import * as z from "zod/v4";
import { csvCandidateId } from "../findings-csv";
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
  publishedManifestDigest,
  readCompletionFile,
  verifyManifestBinding,
} from "./completion-binding";
import { readHistory, withWorkbenchDatabase } from "./database";
import { occurrenceFields } from "./findings";
import { transaction } from "./transaction";
import {
  bindFinalizationInputs,
  prepareScanFinalization,
  writePreparedScanFinalization,
} from "../scan-finalization";
import { trustedRoot } from "./finding-artifacts";
import { scanResult, workspaceState } from "./scan-context";
import { finalizedReview } from "./scan-manifest";
import { verifyCompletionFiles } from "./completion-parent";
import { requireScanHistory, resolveScanId } from "./scan-thread";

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
          csvCandidateId(finding),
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
    if (!trustedRoot(dir, reader, identity))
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

function savedManifest(
  db: DatabaseSync,
  scanId: string,
  artifact: "findings" | "threat-model",
) {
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
  return { id, scan, dir, bytes, digest, manifest };
}

async function savedFindings(
  { dir, id, scan }: ReturnType<typeof savedManifest>,
  digest: string,
  findingsFormat: "json" | "csv" | "sarif",
) {
  const sealed = await loadSealedContract(dir, {
    expectedScanId: id,
    expectedManifestDigest: digest,
    profile: "findings-export",
    findingsFormat,
  });
  const { contract, scanIdentity } = sealed;
  if (!scanIdentity || contract.mode !== expectedCoverageMode(scan))
    throw new Error("Saved scan coverage does not match the registered mode.");
  return { ...sealed, scanIdentity };
}

export async function findingForSharing(
  path: string,
  { scanId, occurrenceId }: { scanId: string; occurrenceId: string },
) {
  requireScanHistory(path, scanId);
  const { saved, fields } = await readHistory(path, (db) => {
    const saved = savedManifest(db, scanId, "findings");
    const row = db
      .prepare(
        `SELECT json_array(id, finding_id, title, summary, severity, confidence, remediation) AS fields
         FROM finding_occurrences WHERE scan_id=? AND id=?`,
      )
      .get(saved.id, occurrenceId);
    if (!row) throw new Error("Finding not found in the selected scan.");
    return { saved, fields: JSON.parse(String(row.fields)) };
  });

  // A lookup must never finalize a draft or republish a report during recovery.
  const { contract } = await savedFindings(saved, saved.digest, "json");
  const { documentType, schemaVersion, findings } = contract.findings;
  const selected = findings.find((item) => item.occurrenceId === occurrenceId);
  if (!selected || !isDeepStrictEqual(occurrenceFields(selected), fields))
    throw new Error("The finding does not match the sealed scan.");
  return {
    documentType,
    schemaVersion,
    scanId: saved.id,
    findings: [selected],
  };
}

export async function savedExport(path: string, payload: unknown) {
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
  return withWorkbenchDatabase(path, {}, async (db) => {
    const saved = savedManifest(db, scanId, artifact);
    const { id, scan, dir, bytes } = saved;
    let { digest, manifest } = saved;
    let body = manifest.scan;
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
          ...(savedCount === undefined
            ? {}
            : { savedDeferredCount: savedCount }),
          ...(includeDigest ? { manifestDigest: digest } : {}),
        },
      };
    // Older databases did not pin a manifest digest. Validate the exact
    // registered result before recording the first pin. Never regenerate
    // projections for a scan that already has a seal.
    if (artifact === "findings" && scan.seal_manifest_digest === null) {
      const prepared = await prepareScanFinalization(dir, {
        expectedCoverageMode: expectedCoverageMode(scan),
      });
      if (
        !prepared ||
        "sha256:" + prepared.inputDigests.get("scan-manifest.json") !== digest
      )
        throw new Error("The saved scan manifest changed during export.");
      verifyManifestBinding(scan, prepared.manifest);
      const versions = prepared.wasSealed
        ? await bindFinalizationInputs(prepared)
        : await writePreparedScanFinalization(prepared);
      manifest = prepared.manifest;
      body = manifest.scan;
      digest = publishedManifestDigest(dir, manifest);
      transaction(db, "BEGIN IMMEDIATE", () => {
        const current = completionScan(db, id);
        if (
          current.scan_dir !== dir ||
          current.status !== scan.status ||
          (current.seal_manifest_digest !== null &&
            current.seal_manifest_digest !== digest)
        )
          throw new Error("The sealed scan manifest changed after completion.");
        verifyManifestBinding(current, manifest);
        db.prepare(
          "UPDATE scans SET seal_manifest_digest=? WHERE id=? AND seal_manifest_digest IS NULL",
        ).run(digest, id);
        verifyCompletionFiles(dir, prepared.identity, versions);
      });
    } else if (
      artifact === "findings" &&
      !bytes.equals(canonicalManifestBytes(manifest))
    ) {
      throw new Error(
        "The sealed scan manifest changed while it was being published.",
      );
    }
    const context = transaction(db, "BEGIN", () => {
      const owner = db
        .prepare(
          "SELECT json_quote(active_scan_id) AS id FROM workspaces WHERE id=?",
        )
        .get(scan.workspace_id);
      const active: unknown = owner && JSON.parse(String(owner.id));
      const saved = scanResult(db, id);
      const selected =
        active === id
          ? saved
          : typeof active === "string"
            ? scanResult(db, active)
            : undefined;
      if (
        !saved ||
        !selected ||
        selected.scan.workspace_id !== scan.workspace_id
      )
        throw new Error("Could not read the saved scan and workspace.");
      return {
        saved,
        selected,
        workspace: workspaceState(db, String(scan.workspace_id)),
        rows: format === "csv" ? indexedRows(db, id) : [],
      };
    });
    const current = (await context.saved.load()).results;
    const results =
      context.saved === context.selected
        ? current
        : (await context.selected.load()).results;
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
      const model = await readThreatModelExport(dir, undefined, digest);
      publish(
        dir,
        format,
        model.contents,
        manifest,
        digest,
        model.scanIdentity,
      );
      return { ...response, export: { artifact, format, path: output } };
    }
    const sealed = await savedFindings(saved, digest, format);
    const { contract, scanIdentity } = sealed;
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
      const contents = await findingsSarif(sealed, savedCount);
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
  });
}
