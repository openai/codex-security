import { hash } from "node:crypto";
import { lstatSync, realpathSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { pathToFileURL } from "node:url";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { safeRelativePath } from "../contract-values";
import * as filters from "./collection-filters";
import {
  databaseDecoder,
  requireSupportedHistory,
  withReadOnlyDatabase,
  workbenchDatabasePath,
} from "./database";
import { openFindingCount } from "./finding-groups";
import { findingProjection, latestRepositoryScan } from "./finding-index";
import { indexedFindingPage } from "./finding-page";
import { checkoutFailure } from "./scan-target";
import { decodedRows } from "./sqlite-rows";
import { latestActivity, registerScanTime } from "./scan-summary";
import { folderName } from "./scan-text";
import { transaction } from "./transaction";

type ScanIdentity = {
  scanId: string;
  workspaceId: string;
  targetId: string;
  targetPath: string;
  scope: string;
  targetRevision: string;
  generation: string | null;
  device: string | bigint;
  inode: string | bigint;
};

// Only the embedding application supplies this function. Its decision must
// bind the active profile, workspace policy and consent for the exact scan.
// A matching directory or shared Git generation is never a grant.
export type HistoryAccess = {
  profile: string;
  revision: string;
  expiresAt: number;
  // Return the independently verified live generation, or no grant.
  authorize: (
    scan: Readonly<ScanIdentity>,
  ) => { generation: string | null } | undefined;
};

const key = z.string().regex(/^[a-f0-9]{64}$/);
const { targetId: _target, ...findingFilters } = filters.globalFindings;
const requestSchema = z.discriminatedUnion("view", [
  z.strictObject({ view: z.literal("access") }),
  z.strictObject({
    view: z.literal("repositories"),
    repositoryId: key.optional(),
  }),
  z.strictObject({ view: z.literal("scans"), repositoryId: key.optional() }),
  z.strictObject({
    view: z.literal("findings"),
    ...findingFilters,
    repositoryId: key.optional(),
  }),
  z.strictObject({
    view: z.literal("occurrences"),
    scanId: z.uuid(),
    ...filters.findings,
  }),
  z.strictObject({ view: z.literal("report"), handle: key }),
]);
type Request = z.infer<typeof requestSchema>;

function requireAccess(value: unknown): asserts value {
  if (!value) throw new Error("Saved history is unavailable.");
}
const digest = (value: string) => hash("sha256", value);

function permitted(access: HistoryAccess, scan: ScanIdentity) {
  const grant = access.authorize(scan);
  return (
    grant !== undefined &&
    grant.generation === scan.generation &&
    checkoutFailure(scan.targetPath, scan.inode, scan.device, null, true) ===
      null
  );
}

function allowedScans(db: DatabaseSync, access: HistoryAccess) {
  const identities = db.prepare(`
    SELECT CAST(s.id AS BLOB) AS scanId, CAST(s.target_id AS BLOB) AS targetId,
      CAST(s.workspace_id AS BLOB) AS workspaceId, CAST(s.target_path AS BLOB) AS targetPath,
      CAST(s.scope AS BLOB) AS scope, CAST(s.target_revision AS BLOB) AS targetRevision,
      CAST(s.repository_generation AS BLOB) AS generation,
      s.target_device AS device, s.target_inode AS inode
    FROM scans s JOIN workspaces w ON w.id=s.workspace_id AND w.target_id=s.target_id
    JOIN security_targets t ON t.id=s.target_id AND t.current_path=s.target_path
    WHERE s.status IN ('complete','failed','canceled') AND s.target_device IS NOT NULL
      AND s.target_inode IS NOT NULL AND instr(s.target_path,char(0))=0
      AND (s.repository_generation IS NOT NULL OR
        (s.target_revision='unversioned' AND t.repository_identity IS NULL))
    ORDER BY s.id`);
  identities.setReadBigInts(true);
  const allowed = new Map<string, ScanIdentity>();
  for (const row of decodedRows(identities, databaseDecoder(db))) {
    const source = Object.freeze(row as ScanIdentity);
    if (permitted(access, source)) allowed.set(source.scanId, source);
  }
  return allowed;
}

function project(
  db: DatabaseSync,
  allowed: Map<string, ScanIdentity>,
  request: Request,
  revision: string,
) {
  const repositoryId = "repositoryId" in request && request.repositoryId;
  const sources = [...allowed.values()].filter(
    (row) => !repositoryId || digest(row.targetId) === repositoryId,
  );
  requireAccess(!repositoryId || sources.length);
  const ids = sources.map((s) => s.scanId);
  const handle = (id: string, occurrence: string) =>
    digest(JSON.stringify([revision, id, occurrence]));
  const decoder = databaseDecoder(db);

  if (request.view === "findings") {
    const page = findingProjection(request).read(db, decoder, {
      allowedScanIds: ids,
    });
    return {
      ...page,
      findings: page.findings.map(
        ({
          targetPath,
          targetId,
          scope: _scope,
          locationPath,
          occurrenceId,
          ...finding
        }) => ({
          ...finding,
          repositoryId: digest(targetId),
          repositoryName: folderName(targetPath),
          locationPath: locationPath
            ? safeRelativePath(locationPath, "finding location")
            : undefined,
          occurrenceId,
          reportHandle: handle(finding.scanId, occurrenceId),
        }),
      ),
    };
  }
  if (request.view === "scans" || request.view === "repositories") {
    registerScanTime(db, decoder);
    const query = db.prepare(`
      SELECT s.id AS scanId, s.target_id AS targetId, s.mode, s.completion_sequence,
        CASE WHEN s.canceled_at IS NOT NULL THEN 'canceled' ELSE s.status END AS status,
        s.started_at AS startedAt, s.updated_at AS updatedAt, p.updated_at AS progressAt,
        (SELECT count(*) FROM finding_occurrences WHERE scan_id=s.id) AS findingCount
      FROM scans s LEFT JOIN scan_progress p ON p.scan_id=s.id
      WHERE s.id IN (SELECT value FROM json_each(?))
      ORDER BY scan_time(CAST(s.started_at AS BLOB)) DESC, s.id DESC`);
    query.setReadBigInts(true);
    const scans = query.all(JSON.stringify(ids));
    const updated = (scan: (typeof scans)[number]) =>
      latestActivity(String(scan.updatedAt), String(scan.progressAt));
    const name = (scan: (typeof scans)[number]) =>
      folderName(allowed.get(String(scan.scanId))!.targetPath);
    if (request.view === "scans")
      return scans.map((scan) => ({
        scanId: String(scan.scanId),
        startedAt: scan.startedAt,
        updatedAt: updated(scan),
        status: scan.status,
        mode: scan.mode,
        findingCount: Number(scan.findingCount),
        repositoryId: digest(String(scan.targetId)),
        repositoryName: name(scan),
      }));
    return [...Map.groupBy(scans, (s) => String(s.targetId))].map(
      ([id, rows]) => ({
        id: digest(id),
        name: name(rows[0]),
        scanCount: rows.length,
        latestScan: { updatedAt: updated(rows.reduce(latestRepositoryScan)) },
        openFindingsCount: openFindingCount(db, {
          allowedScanIds: rows.map((row) => String(row.scanId)),
        }),
      }),
    );
  }

  // Use indexed text and scan-relative locations only. Never call the
  // artifact renderer, source resolution, or the legacy backfill path.
  const sites =
    db.prepare(`SELECT relative_path AS path,start_line AS startLine,
    coalesce(end_line,start_line) AS endLine FROM finding_locations
    WHERE occurrence_id=? ORDER BY sort_order`);
  const locations = (occurrenceId: string) =>
    sites.all(occurrenceId).map((row) => ({
      ...row,
      path: safeRelativePath(String(row.path), "finding location"),
    }));
  if (request.view === "occurrences") {
    requireAccess(allowed.has(request.scanId));
    const status = db.prepare(
      "SELECT status FROM finding_triage WHERE occurrence_id=?",
    );
    const { rows, ...page } = indexedFindingPage(db, request.scanId, request);
    return {
      ...page,
      findings: rows.map((o) => ({
        id: o.id,
        findingId: o.finding_id,
        title: o.title,
        summary: o.summary,
        severity: o.severity,
        status: status.get(o.id)?.status ?? "open",
        location: locations(o.id)[0],
        reportHandle: handle(request.scanId, o.id),
      })),
    };
  }
  requireAccess(request.view === "report");
  db.function("report_handle", (scan, occurrence) =>
    handle(String(scan), String(occurrence)),
  );
  const detail = db
    .prepare(
      `
    SELECT id,summary,remediation,json_extract(details_json,'$.rootCause.summary') AS rootCause
    FROM finding_occurrences WHERE scan_id IN (SELECT value FROM json_each(?))
      AND report_handle(scan_id,id)=?`,
    )
    .get(JSON.stringify(ids), request.handle);
  requireAccess(detail);
  const { id, ...report } = detail;
  return { ...report, locations: locations(String(id)) };
}

// Even a read-only SQLite connection can create -wal and -shm. Only open
// a closed journal, and discard the result if a writer raced this read.
function closedJournal(file: string) {
  const stat = lstatSync(file, { bigint: true });
  requireAccess(
    stat.isFile() && stat.nlink === 1n && realpathSync(file) === file,
  );
  for (const suffix of ["-journal", "-wal", "-shm"])
    requireAccess(!lstatSync(file + suffix, { throwIfNoEntry: false }));
  return [stat.dev, stat.ino, stat.size, stat.ctimeNs, stat.mtimeNs].join(":");
}

/** In-process host API. Never accept a policy, profile, path or SQL from the app. */
export function readSavedHistory(
  currentAccess: () => HistoryAccess | undefined,
  input: unknown,
) {
  const request = requestSchema.parse(input);
  const home = process.env.CODEX_HOME;
  requireAccess(
    home && isAbsolute(home) && !process.env.CODEX_SECURITY_STATE_DIR,
  );
  function check(
    access: HistoryAccess | undefined,
  ): asserts access is HistoryAccess {
    requireAccess(
      access &&
        access.profile === home &&
        process.env.CODEX_HOME === home &&
        !process.env.CODEX_SECURITY_STATE_DIR &&
        access.revision &&
        typeof access.revision === "string" &&
        Number.isSafeInteger(access.expiresAt) &&
        access.expiresAt > Date.now() &&
        typeof access.authorize === "function",
    );
  }
  const access = currentAccess();
  check(access);
  const { revision: policyRevision, expiresAt } = access;
  const file = workbenchDatabasePath(
    join(home, "state", "plugins", "codex-security"),
  );
  const initial = closedJournal(file);
  const uri = pathToFileURL(file);
  requireAccess(!uri.host);
  uri.search = "mode=ro&immutable=1";
  return withReadOnlyDatabase(uri.href, (db) => {
    db.exec(
      "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY",
    );
    return transaction(db, "BEGIN", () => {
      requireSupportedHistory(db);
      const allowed = allowedScans(db, access);
      const revision = digest(
        JSON.stringify([home, policyRevision, [...allowed.keys()]]),
      );
      const result =
        request.view === "access"
          ? { revision, expiresAt }
          : project(db, allowed, request, revision);
      const after = currentAccess();
      check(after);
      for (const source of allowed.values())
        requireAccess(permitted(after, source));
      requireAccess(closedJournal(file) === initial);
      // The last permission or filesystem check may outlive the decision.
      check(after);
      requireAccess(
        after.revision === policyRevision && after.expiresAt === expiresAt,
      );
      return result;
    });
  });
}
