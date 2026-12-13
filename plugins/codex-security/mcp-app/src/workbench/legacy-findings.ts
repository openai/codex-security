import { usesScanAdmissions } from "./database";
import { hash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { contractJson } from "../contract-json";
import {
  prepareScanFinalization,
  writePreparedScanFinalization,
} from "../scan-finalization";
import {
  completionScan,
  expectedCoverageMode,
  publishedManifestDigest,
  readCompletionFile,
  verifyManifestBinding,
} from "./completion-binding";
import { verifyCompletionFiles } from "./completion-parent";
import { resolveScanId } from "./scan-thread";

type Access = {
  authorize?: (id: string) => void;
  assignedOccurrence?: string;
  checkTarget?: boolean;
};

// Restore every matching legacy row, even when the requested page is empty.
// An assigned worker only initiates a repair for its own missing details.
export async function backfillLegacyDetails(
  db: DatabaseSync,
  requested: string,
  access: Access = {},
) {
  const version = () => db.prepare("PRAGMA data_version").get()!.data_version;
  const before = version();
  const id =
    access.assignedOccurrence === undefined
      ? resolveScanId(db, requested)
      : requested;
  const legacy = db
    .prepare(
      `
    SELECT json_array(o.id, o.finding_id, o.title, o.summary, o.severity, o.confidence, o.remediation) AS fields
    FROM finding_occurrences o JOIN scans s ON s.id = o.scan_id
    WHERE s.id=? AND s.status='complete' AND o.details_json='{}'
  `,
    )
    .all(id)
    .map((row) => JSON.parse(String(row.fields)) as string[]);
  if (
    !legacy.length ||
    (access.assignedOccurrence !== undefined &&
      !legacy.some((row) => row[0] === access.assignedOccurrence))
  )
    return true;
  access.authorize?.(id);
  if (
    access.checkTarget ||
    db.prepare("SELECT 1 FROM scans WHERE target_id IS NULL LIMIT 1").get() ||
    usesScanAdmissions(db)
  )
    return false;

  const scan = completionScan(db, id);
  const directory = String(scan.scan_dir);
  let prepared, digest;
  try {
    // Read the manifest through a trusted directory before any artifact lookup.
    const bytes = readCompletionFile(directory, "scan-manifest.json");
    if (!bytes) return false;
    digest = "sha256:" + hash("sha256", bytes);
    if (
      scan.seal_manifest_digest !== null &&
      scan.seal_manifest_digest !== digest
    )
      return false;
    prepared = await prepareScanFinalization(directory, {
      expectedCoverageMode: expectedCoverageMode(scan),
    });
    // Never seal or repair unverified input on behalf of a history reader.
    if (!prepared?.wasSealed) return false;
    verifyManifestBinding(scan, prepared.manifest);
    if (publishedManifestDigest(directory, prepared.manifest) !== digest)
      return false;
  } catch {
    return false;
  }

  const findings = new Map(
    prepared.findings.findings.map((f) => [f.occurrenceId, f]),
  );
  const updates = [];
  for (const [
    occurrence,
    findingId,
    title,
    summary,
    severity,
    confidence,
    remediation,
  ] of legacy) {
    const f = findings.get(occurrence);
    if (
      !f ||
      f.findingId !== findingId ||
      f.title !== title ||
      f.summary !== summary ||
      f.severity.level !== severity ||
      f.confidence.level !== confidence ||
      f.remediation !== remediation
    )
      continue;
    updates.push({ occurrence, details: contractJson(f) });
  }

  if (!updates.length) return false;
  db.exec("BEGIN IMMEDIATE");
  let committed = false;
  try {
    // Do not refresh reports or pin history against changed authorization,
    // occurrence fields, directory ownership or manifest bytes.
    if (before !== version()) return false;
    access.authorize?.(id);
    let versions;
    try {
      versions = await writePreparedScanFinalization(prepared);
    } catch (error) {
      // Read-only archives retain their indexed occurrence summaries.
      const cause = error instanceof Error ? error.cause : undefined;
      if (
        typeof (error as NodeJS.ErrnoException)?.errno === "number" ||
        typeof (cause as NodeJS.ErrnoException)?.errno === "number"
      )
        return false;
      throw error;
    }
    if (publishedManifestDigest(directory, prepared.manifest) !== digest)
      throw new Error("The sealed scan manifest changed after completion.");
    const update = db.prepare(
      "UPDATE finding_occurrences SET details_json=? WHERE scan_id=? AND id=? AND details_json='{}'",
    );
    for (const { occurrence, details } of updates)
      update.run(details, id, occurrence);
    db.prepare(
      "UPDATE scans SET seal_manifest_digest=? WHERE id=? AND seal_manifest_digest IS NULL",
    ).run(digest, id);
    verifyCompletionFiles(directory, prepared.identity, versions);
    db.exec("COMMIT");
    committed = true;
    return true;
  } finally {
    // Early returns must release the writer lock even on Node versions
    // without DatabaseSync.isTransaction.
    if (!committed) db.exec("ROLLBACK");
  }
}
