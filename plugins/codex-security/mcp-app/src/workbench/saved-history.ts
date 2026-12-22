import { hash } from "node:crypto";
import { lstatSync, realpathSync, statSync } from "node:fs";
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
import { findingProjection } from "./finding-index";
import { indexedFindingPage } from "./finding-page";
import { filesystemId, sameDevice } from "./git-generation";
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
  permits: (scan: Readonly<ScanIdentity>) => boolean;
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

function sameCheckout(row: ScanIdentity) {
  try {
    if (
      !isAbsolute(row.targetPath) ||
      realpathSync(row.targetPath) !== row.targetPath
    )
      return false;
    const stat = statSync(row.targetPath, { bigint: true });
    return (
      stat.isDirectory() &&
      sameDevice(row.device, filesystemId(stat.dev)) &&
      row.inode === filesystemId(stat.ino)
    );
  } catch {
    return false;
  }
}

function allowedScans(db: DatabaseSync, access: HistoryAccess) {
  const identities = db.prepare(`
    SELECT s.id AS scanId, s.target_id AS targetId, s.workspace_id AS workspaceId,
      s.target_path AS targetPath, s.scope, s.target_revision AS targetRevision, s.repository_generation AS generation,
      s.target_device AS device, s.target_inode AS inode
    FROM scans s JOIN workspaces w ON w.id=s.workspace_id AND w.target_id=s.target_id
    JOIN security_targets t ON t.id=s.target_id AND t.current_path=s.target_path
    WHERE s.status IN ('complete','failed','canceled') AND s.target_device IS NOT NULL
      AND s.target_inode IS NOT NULL AND instr(s.target_path,char(0))=0
    ORDER BY s.id`);
  identities.setReadBigInts(true);
  const allowed = new Map<string, ScanIdentity>();
  for (const row of identities.iterate()) {
    const source = Object.freeze(row as ScanIdentity);
    if (access.permits(source) === true && sameCheckout(source))
      allowed.set(source.scanId, source);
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
  const scope = (allowedScanIds: string[]) => ({
    clause: "1",
    values: [],
    allowedScanIds,
  });
  const handle = (id: string, occurrence: string) =>
    digest(JSON.stringify([revision, id, occurrence]));
  const decoder = databaseDecoder(db);

  if (request.view === "findings") {
    const page = findingProjection(request)(db, decoder, scope(ids));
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
    const scans = db
      .prepare(
        `
      SELECT s.id AS scanId, s.target_id AS targetId, s.mode,
        CASE WHEN s.canceled_at IS NOT NULL THEN 'canceled' ELSE s.status END AS status,
        s.started_at AS startedAt, s.updated_at AS updatedAt,
        (SELECT count(*) FROM finding_occurrences WHERE scan_id=s.id) AS findingCount
      FROM scans s WHERE s.id IN (SELECT value FROM json_each(?))
      ORDER BY s.started_at DESC, s.id`,
      )
      .all(JSON.stringify(ids))
      .map(({ targetId, ...scan }) => ({
        scanId: String(scan.scanId),
        startedAt: scan.startedAt,
        updatedAt: scan.updatedAt,
        status: scan.status,
        mode: scan.mode,
        findingCount: scan.findingCount,
        repositoryId: digest(String(targetId)),
        repositoryName: folderName(
          allowed.get(String(scan.scanId))!.targetPath,
        ),
      }));
    if (request.view === "scans") return scans;
    return [...Map.groupBy(scans, (s) => s.repositoryId)].map(([id, rows]) => ({
      id,
      name: rows[0].repositoryName,
      scanCount: rows.length,
      latestScan: { updatedAt: rows[0].updatedAt },
      openFindingsCount: openFindingCount(
        db,
        scope(rows.map((row) => String(row.scanId))),
      ),
    }));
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
    return indexedFindingPage(request)(
      db,
      request.scanId,
      (_db, scanId, rows) =>
        rows.map((o) => ({
          id: o.id,
          findingId: o.finding_id,
          title: o.title,
          summary: o.summary,
          severity: o.severity,
          status: status.get(o.id)?.status ?? "open",
          location: locations(o.id)[0],
          reportHandle: handle(scanId, o.id),
        })),
    ).findingsPage;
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
  function check() {
    const access = currentAccess();
    requireAccess(
      access &&
        access.profile === home &&
        process.env.CODEX_HOME === home &&
        !process.env.CODEX_SECURITY_STATE_DIR &&
        access.revision &&
        typeof access.revision === "string" &&
        Number.isSafeInteger(access.expiresAt) &&
        access.expiresAt > Date.now() &&
        typeof access.permits === "function",
    );
    return { ...access };
  }
  const access = check();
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
        JSON.stringify([home, access.revision, [...allowed.keys()]]),
      );
      const result =
        request.view === "access"
          ? { revision, expiresAt: access.expiresAt }
          : project(db, allowed, request, revision);
      const after = check();
      requireAccess(
        after.revision === access.revision &&
          after.expiresAt === access.expiresAt,
      );
      for (const source of allowed.values())
        requireAccess(after.permits(source) === true && sameCheckout(source));
      requireAccess(closedJournal(file) === initial);
      return result;
    });
  });
}
