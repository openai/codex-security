import { statSync } from "node:fs";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import * as z from "zod/v4";
import { hasRequiredFindingText } from "../contract-values";
import { resolvedPathText } from "../helpers/helper-files";
import { parseJson } from "../helpers/json";
import { expandHome } from "../helpers/resolve-security-md";
import { loadSealedContract } from "../sealed-contract";
import { receiptSchema, sourceSchema } from "../server/finding-issue-tools";
import {
  withWorkbenchDatabase,
  requireSqliteText,
  withReadOnlyDatabase,
} from "./database";
import { requireScanDirectory } from "./scan-archive";
import { timestamp } from "./deep-workers";
import { iterateRows, tableColumns } from "./sqlite-rows";
import { openScanReadRoot } from "../scan-read-root";
import { verifySeal } from "./save-reviewed-patch";
import { transaction } from "./transaction";

const receipt = receiptSchema.extend({ handoffOnly: z.boolean().optional() });
const request = sourceSchema.extend({
  action: z.enum(["inspect", "prepare", "record"]),
  expectedScanId: z.string().optional(),
  requireHistory: z.boolean().optional(),
  receipts: z.array(receipt).optional(),
});
type Destination = z.infer<typeof sourceSchema>["destination"];
type Source = Awaited<ReturnType<typeof loadSealedContract>>;

function destinationKey(destination: Destination) {
  const { type } = destination;
  if (type === "linear")
    return JSON.stringify([
      type,
      destination.teamId,
      destination.projectId ?? null,
    ]);
  if (type === "jira")
    return JSON.stringify([type, destination.cloudId, destination.projectId]);
  return JSON.stringify([
    type,
    destination.hostname.toLowerCase(),
    destination.repository.toLowerCase(),
  ]);
}

const byFinding = "finding_id IN (SELECT value FROM json_each(?))";

// Older writers used the supplied GitHub spelling. Inspect only the selected
// findings, but check all owners before writing to a case-sensitive key.
function destinationKeys(
  db: DatabaseSync,
  destination: Destination,
  findingIds?: string,
) {
  const key = destinationKey(destination);
  const keys = new Set([key]);
  if ("hostname" in destination) {
    const rows = db.prepare(
      "SELECT DISTINCT destination_key FROM finding_issue_receipts" +
        (findingIds ? ` WHERE ${byFinding}` : ""),
    );
    for (const row of iterateRows(rows, findingIds ? [findingIds] : [])) {
      const saved = String(row.destination_key);
      if (saved.toLowerCase() === key) keys.add(saved);
    }
  }
  return { key, selection: JSON.stringify([...keys]) };
}

function requireHistory(db: DatabaseSync, source: Source) {
  const scanId = source.contract.manifest.scan.id;
  const schema = tableColumns(db, "scans");
  const pin = schema.has("seal_manifest_digest")
    ? "seal_manifest_digest"
    : "NULL";
  const scan =
    schema.size &&
    db
      .prepare(
        `SELECT status = 'complete' AS completed, json_quote(scan_dir) AS directory,
       json_quote(${pin}) AS pin FROM scans WHERE id=?`,
      )
      .get(scanId);
  if (!scan)
    throw new Error(
      "The completed scan is not present in the local Codex Security scan-history database. Use the state directory where the scan was completed.",
    );
  if (!scan.completed)
    throw new Error("Only completed scans can publish findings to Linear.");
  const directory = JSON.parse(String(scan.directory)) as string;
  requireScanDirectory(directory);
  if (directory !== source.scanDirectory)
    throw new Error(
      "The selected scan directory does not match its local Codex Security scan history.",
    );
  const digest = JSON.parse(String(scan.pin)) as string | null;
  if (digest !== null) {
    // Bind both the bytes we parsed and the file present under the database lock.
    if (digest !== "sha256:" + source.fileDigests.get("scan-manifest.json"))
      throw new Error("The sealed scan manifest changed after completion.");
    const root = openScanReadRoot(directory, true);
    try {
      verifySeal(root, digest);
      root.verify();
    } finally {
      root.close();
    }
  }
  // A subset selected for publication cannot authorize a different full scan.
  const expected = new Map(
    source.contract.findings.findings.map((f) => [f.occurrenceId, f.findingId]),
  );
  const mismatch =
    "The completed scan findings do not exactly match local Codex Security scan history.";
  const rows = db.prepare(
    "SELECT json_array(id, finding_id) AS pair FROM finding_occurrences WHERE scan_id=?",
  );
  for (const row of iterateRows(rows, [scanId])) {
    const [id, findingId] = JSON.parse(String(row.pair)) as [string, string];
    if (expected.get(id) !== findingId) throw new Error(mismatch);
    expected.delete(id);
  }
  if (expected.size) throw new Error(mismatch);
}

// SQLite's JSON encoding preserves embedded NULs in tracker IDs and URLs.
function projection(schema: "linear" | "shared" | "handoff") {
  return `json_object('scanId', scan_id, 'findingId', finding_id, 'occurrenceId', occurrence_id,
    'issueIdentifier', external_id, 'operation', ${schema === "linear" ? "'create'" : "operation"},
    'url', external_url, 'handoff', ${schema === "handoff" ? "handoff_only" : "0"},
    'readback', ${schema === "linear" ? "NULL" : "readback_json"}) AS receipt`;
}

function storedReceipt(row: Record<string, SQLOutputValue>) {
  const { url, readback, handoff, ...fields } = JSON.parse(
    String(row.receipt),
  ) as Pick<
    z.infer<typeof receipt>,
    "findingId" | "occurrenceId" | "issueIdentifier" | "operation"
  > & {
    scanId: string;
    url: string | null;
    handoff: number;
    readback: string | null;
  };
  return {
    ...fields,
    ...(url !== null && { url }),
    ...(readback && { readback: parseJson(readback) }),
    ...(handoff && { handoffOnly: true }),
  };
}

function inspect(db: DatabaseSync, destination: Destination, ids: Set<string>) {
  const findingIds = JSON.stringify([...ids]);
  const filter = `AND ${byFinding} ORDER BY id`;
  const schema = tableColumns(db, "finding_issue_receipts");
  if (schema.size)
    return db
      .prepare(
        `SELECT ${projection(schema.has("handoff_only") ? "handoff" : "shared")}
       FROM finding_issue_receipts WHERE destination_key IN (SELECT value FROM json_each(?)) ${filter}`,
      )
      .all(destinationKeys(db, destination, findingIds).selection, findingIds)
      .map(storedReceipt);
  if (
    destination.type === "linear" &&
    tableColumns(db, "finding_publications").size
  )
    return db
      .prepare(
        `SELECT ${projection("linear")} FROM finding_publications
       WHERE destination_type='linear' AND team_id=? AND project_id IS ? ${filter}`,
      )
      .all(destination.teamId, destination.projectId ?? null, findingIds)
      .map(storedReceipt);
  return [];
}

function record(
  db: DatabaseSync,
  scanId: string,
  destination: Destination,
  receipts: z.infer<typeof receipt>[],
) {
  const now = timestamp();
  const { key, selection } = destinationKeys(db, destination);
  const association = db.prepare(`
    SELECT destination_key, finding_id!=? AS conflict,
      occurrence_id=? AND operation=? AS retry
    FROM finding_issue_receipts
    WHERE destination_key IN (SELECT value FROM json_each(?)) AND external_id=?
    ORDER BY conflict DESC, retry DESC, id LIMIT 1`);
  const save = db.prepare(`INSERT INTO finding_issue_receipts
    (scan_id, finding_id, occurrence_id, destination_key, external_id, external_url,
     operation, readback_json, handoff_only, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (occurrence_id, destination_key, external_id, operation)
    DO UPDATE SET external_url = coalesce(external_url, excluded.external_url),
      readback_json = coalesce(excluded.readback_json, readback_json),
      handoff_only = min(handoff_only, excluded.handoff_only),
      updated_at = excluded.updated_at
    RETURNING ${projection("handoff")}`);
  return receipts.map((r) => {
    const existing = association.get(
      r.findingId,
      r.occurrenceId,
      r.operation,
      selection,
      r.issueIdentifier,
    );
    if (existing?.conflict)
      throw new Error(
        "The issue identifier is already associated with another finding in this destination.",
      );
    return storedReceipt(
      save.get(
        scanId,
        r.findingId,
        r.occurrenceId,
        existing?.retry ? existing.destination_key! : key,
        r.issueIdentifier,
        r.url ?? null,
        r.operation,
        r.readback ? JSON.stringify(r.readback) : null,
        r.handoffOnly ? 1 : 0,
        now,
        now,
      )!,
    );
  });
}

export async function findingIssues(path: string, payload: unknown) {
  const parsed = request.safeParse(payload);
  if (!parsed.success) {
    const {
      path: [field, index, member],
      code,
    } = parsed.error.issues[0]!;
    if (field === "destination") {
      if (index === "type")
        throw new Error("Unsupported finding issue destination.");
      if (code === "too_small")
        throw new Error(
          "Finding issue destination fields must be nonempty strings.",
        );
      throw new Error(
        "Finding issues require the exact provider destination fields.",
      );
    }
    if (field === "receipts") {
      if (index === undefined)
        throw new Error("Finding issue receipts must be an array.");
      if (member === "operation")
        throw new Error(
          "A finding issue receipt requires create, update, or reuse.",
        );
      if (member === "readback")
        throw new Error(
          "A finding issue readback requires verified or failed status.",
        );
      if (member === "url")
        throw new Error(
          "A finding issue URL must be a nonempty string when supplied.",
        );
      if (member === undefined)
        throw new Error("Each finding issue receipt must be an object.");
      throw new Error(
        "A finding issue receipt is missing its source or issue identity.",
      );
    }
    if (field === "scanDirectory")
      throw new Error("Finding issues require a sealed scan directory.");
    if (field === "requireHistory")
      throw new Error("requireHistory must be a boolean.");
    if (field === "findingIds")
      throw new Error("Selected finding IDs must belong to the sealed scan.");
    throw new Error(
      "Finding issues require inspect, prepare, or record action.",
    );
  }
  const data = parsed.data;
  const { action, destination } = data;
  const values = Object.values(destination);
  if (!values.every(hasRequiredFindingText))
    throw new Error(
      "Finding issue destination fields must be nonempty strings.",
    );
  requireSqliteText(values);
  let source: Source;
  try {
    const directory = resolvedPathText(
      expandHome(data.scanDirectory, process.env.HOME),
    );
    if (!directory.isWellFormed())
      throw new Error("A Unicode scan directory is required.");
    source = await loadSealedContract(directory, { profile: "tracking" });
  } catch (error) {
    throw new Error(
      `Finding issue source validation failed: ${error instanceof Error ? error.message : error}`,
    );
  }
  const scanId = source.contract.manifest.scan.id;
  if (data.expectedScanId !== undefined && scanId !== data.expectedScanId)
    throw new Error(
      "Scan artifacts do not match the selected scan identifier.",
    );
  const available = new Map(
    source.contract.findings.findings.map((f) => [f.findingId, f.occurrenceId]),
  );
  const ids = new Set(data.findingIds ?? available.keys());
  for (const id of ids)
    if (!available.has(id))
      throw new Error("Selected finding IDs must belong to the sealed scan.");
  if (action === "record") {
    if (!data.receipts)
      throw new Error("Finding issue receipts must be an array.");
    for (const r of data.receipts) {
      if (
        !ids.has(r.findingId) ||
        available.get(r.findingId) !== r.occurrenceId
      )
        throw new Error(
          "A finding issue receipt does not belong to the selected sealed findings.",
        );
      if (!hasRequiredFindingText(r.issueIdentifier))
        throw new Error(
          "A finding issue receipt is missing its source or issue identity.",
        );
      if (r.url !== undefined && !hasRequiredFindingText(r.url))
        throw new Error(
          "A finding issue URL must be a nonempty string when supplied.",
        );
      requireSqliteText([r.issueIdentifier, r.url]);
    }
  }
  const result = {
    scanId,
    destination,
    findingCount: ids.size,
    storeExists: true,
    receipts: [],
  };
  if (action === "inspect" || data.requireHistory) {
    try {
      statSync(path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        if (data.requireHistory)
          throw new Error(
            "Cannot publish findings because the local Codex Security scan-history database does not exist. Use the state directory where this scan was completed.",
          );
        return { ...result, storeExists: false };
      }
      if ((error as NodeJS.ErrnoException).code !== "EACCES") throw error;
    }
  }
  if (action === "inspect") {
    let opened = false;
    try {
      return withReadOnlyDatabase(path, (db) => {
        opened = true;
        return transaction(db, "BEGIN", () => {
          if (data.requireHistory) requireHistory(db, source);
          return { ...result, receipts: inspect(db, destination, ids) };
        });
      });
    } catch (error) {
      // MCP permits a local-state fallback only on SQLITE_CANTOPEN.
      if (
        !opened &&
        error instanceof Error &&
        "errcode" in error &&
        error.errcode === 14
      )
        throw Object.assign(error, { exitCode: 73 });
      throw error;
    }
  }
  return withWorkbenchDatabase(path, {}, (db) => {
    return transaction(db, "BEGIN IMMEDIATE", () => {
      if (data.requireHistory) requireHistory(db, source);
      if (action === "prepare") return result;
      const receipts = record(db, scanId, destination, data.receipts!);
      return { ...result, receipts };
    });
  });
}
