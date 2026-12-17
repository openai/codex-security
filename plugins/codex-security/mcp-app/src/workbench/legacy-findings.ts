import { setTimeout } from "node:timers/promises";
import { sqliteBusy } from "../sqlite";
import { usesScanAdmissions } from "./database";
import { hash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { dataVersion } from "./transaction";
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
import { occurrenceFields } from "./findings";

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
  const before = dataVersion(db);
  const resolve = () =>
    access.assignedOccurrence === undefined
      ? resolveScanId(db, requested)
      : requested;
  const id = resolve();
  const rows = db.prepare(`
    SELECT json_array(o.id, o.finding_id, o.title, o.summary, o.severity, o.confidence, o.remediation) AS fields
    FROM finding_occurrences o JOIN scans s ON s.id = o.scan_id
    WHERE s.id=? AND s.status='complete' AND o.details_json='{}'
    ORDER BY o.id
  `);
  const readLegacy = () =>
    rows.all(id).map((row) => JSON.parse(String(row.fields)) as string[]);
  const legacy = readLegacy();
  if (
    !legacy.length ||
    (access.assignedOccurrence !== undefined &&
      !legacy.some((row) => row[0] === access.assignedOccurrence))
  )
    return true;
  access.authorize?.(id);
  const unsupported = () =>
    access.checkTarget ||
    db.prepare("SELECT 1 FROM scans WHERE target_id IS NULL LIMIT 1").get() ||
    usesScanAdmissions(db);
  if (unsupported()) return false;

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
  for (const fields of legacy) {
    const occurrence = fields[0];
    const f = findings.get(occurrence);
    if (!f || !isDeepStrictEqual(occurrenceFields(f), fields)) continue;
    updates.push({ occurrence, details: contractJson(f) });
  }

  if (!updates.length) return false;
  // Only retry admission. Once the writer lock is held, recheck the saved
  // inputs below and never repeat a report write.
  for (let attempt = 0; ; attempt++) {
    try {
      db.exec("BEGIN IMMEDIATE");
      break;
    } catch (error) {
      if (attempt === 4 || !sqliteBusy(error, true)) throw error;
      await setTimeout(50 * 2 ** attempt);
    }
  }
  let committed = false;
  try {
    // Another scan's progress also changes data_version. Recheck the repair
    // inputs under the writer lock before refreshing reports or pinning history.
    if (
      before !== dataVersion(db) &&
      (resolve() !== id ||
        unsupported() ||
        !isDeepStrictEqual(legacy, readLegacy()) ||
        !isDeepStrictEqual(scan, completionScan(db, id)))
    )
      return false;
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
