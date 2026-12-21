import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import {
  parseJson,
  parseJsonNumbers,
  requireFiniteNumbers,
  stringifyJson,
} from "../helpers/json";
import { findingSummary } from "../lead-citations";
import type { FindingsDocument } from "../models";
import type {
  EmbeddedFinding as Embedded,
  FindingStoreCommands,
} from "../finding-store";
import { requireSqliteText } from "./database";
import { transaction } from "./transaction";

export interface Finding {
  findingId: string;
  fingerprints: { primary: string };
  ruleId: string;
  identity: { anchor: string; instance?: string };
  [key: string]: unknown;
}

export type EmbeddedFinding = Embedded<Finding>;

export function matchesStoredFindingId(body: unknown, id: string) {
  return (
    body !== null &&
    typeof body === "object" &&
    "findingId" in body &&
    body.findingId === id
  );
}

const insert = `INSERT INTO findings (id, fingerprint, rule_id, identity_anchor, identity_instance,
  details_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`;
export const findingTable = {
  insert,
  selectDetails: "SELECT details_json FROM findings WHERE id = ?",
  upsert: `${insert}
  ON CONFLICT(id) DO UPDATE SET details_json = excluded.details_json, updated_at = excluded.updated_at`,
  linkRepository:
    "INSERT OR IGNORE INTO finding_repositories (repository_id, finding_id) VALUES (?, ?)",
  identity(finding: Finding) {
    return [
      finding.fingerprints.primary,
      finding.ruleId,
      finding.identity.anchor,
      finding.identity.instance ?? null,
    ] as const;
  },
};

class FindingConflict extends Error {}

export function writeFindingState<T>(
  database: DatabaseSync,
  update: () => T,
): T | { error: "finding_conflict" } {
  try {
    return transaction(database, "BEGIN IMMEDIATE", update);
  } catch (error) {
    if (
      error instanceof FindingConflict ||
      (error instanceof Error &&
        "errcode" in error &&
        (Number(error.errcode) & 0xff) === 19)
    ) {
      return { error: "finding_conflict" };
    }
    throw error;
  }
}

// Preserve equivalent index bytes for cached embeddings. Occurrences use fresh JSON.
// The fresh document comes from stringifyJson after the command's finite-number
// check. Keep this comparison private: it is not equality for arbitrary JSON pairs.
function indexedDetails(previous: unknown, fresh: string): string {
  if (typeof previous !== "string" || previous === fresh) return fresh;
  const numberTag = Symbol("finding number");

  function numberToken(value: number | string, source: string) {
    const [, sign, integer, fraction = "", exponent] =
      /^(-?)([0-9]+)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/u.exec(source)!;
    const digits = /[1-9](?:.*[1-9])?/u.exec(integer + fraction);
    if (!digits) return [numberTag];
    // Locate the decimal point relative to the first significant digit. Fresh
    // exponents are at most 324 in magnitude, so old exponents beyond integer
    // precision cannot match, even after shifting by the length of a JS string.
    const point = Number(exponent ?? 0) + integer.length - digits.index;

    // A plain unsafe integer reads back exactly as BigInt. Compare its decimal
    // spelling to the integer actually represented by any equivalent float.
    const readback =
      Number.isInteger(value) && !Number.isSafeInteger(value)
        ? String(BigInt(value))
        : value;
    return [numberTag, sign + digits[0], point, readback];
  }

  return isDeepStrictEqual(
    parseJsonNumbers(previous, numberToken),
    parseJsonNumbers(fresh, numberToken),
  )
    ? previous
    : fresh;
}

export function storeFindings(
  database: DatabaseSync,
  entries: readonly EmbeddedFinding[],
  timestamp: string,
  repositoryId?: string,
): { findingIds: string[] } | { error: "finding_conflict" } {
  return writeFindingState(database, () => {
    requireSqliteText([timestamp, repositoryId]);
    const upsert = database.prepare(
      `${findingTable.upsert}
        WHERE findings.fingerprint = excluded.fingerprint
          AND findings.rule_id = excluded.rule_id
          AND findings.identity_anchor = excluded.identity_anchor
          AND findings.identity_instance IS excluded.identity_instance`,
    );
    const embedding = database.prepare(
      `INSERT INTO finding_embeddings (finding_id, model, vector_json) VALUES (?, ?, ?)
        ON CONFLICT(finding_id) DO UPDATE SET model = excluded.model, vector_json = excluded.vector_json`,
    );
    const repository = database.prepare(findingTable.linkRepository);
    const current = database.prepare(findingTable.selectDetails);
    for (const entry of entries) {
      const finding = entry.finding;
      requireSqliteText([
        finding.findingId,
        ...findingTable.identity(finding),
        entry.embedding.model,
      ]);
      requireFiniteNumbers([finding, entry.embedding.vector]);
      const fresh = stringifyJson(finding, 0);
      const stored = current.get(finding.findingId)?.details_json;
      const details = indexedDetails(stored, fresh);
      const { changes } = upsert.run(
        finding.findingId,
        ...findingTable.identity(finding),
        details,
        timestamp,
        timestamp,
      );
      if (changes === 0)
        throw new FindingConflict(
          "The stored finding identity cannot be replaced.",
        );
      if (repositoryId !== undefined)
        repository.run(repositoryId, finding.findingId);
      embedding.run(
        finding.findingId,
        entry.embedding.model,
        stringifyJson(entry.embedding.vector, 0),
      );
    }
    return { findingIds: entries.map(({ finding }) => finding.findingId) };
  });
}

/** Indexed fields checked against the seal before restoring legacy details. */
export function occurrenceFields(
  finding: FindingsDocument["findings"][number],
) {
  return [
    finding.occurrenceId,
    finding.findingId,
    finding.title,
    findingSummary(finding),
    finding.severity.level,
    finding.confidence.level,
    finding.remediation,
  ] as const;
}

/** Index validated occurrences in the publication or recovery transaction. */
export function indexFindings(
  database: DatabaseSync,
  scanId: string,
  document: FindingsDocument,
  timestamp: string,
) {
  const target = database
    .prepare("SELECT target_id FROM scans WHERE id=?")
    .get(scanId)!.target_id;
  const current = database.prepare(findingTable.selectDetails);
  const upsert = database.prepare(
    findingTable.upsert +
      `,
    fingerprint=excluded.fingerprint, rule_id=excluded.rule_id,
    identity_anchor=excluded.identity_anchor, identity_instance=excluded.identity_instance`,
  );
  const repository = database.prepare(findingTable.linkRepository);
  const occurrence = database.prepare(`
    INSERT INTO finding_occurrences (id,finding_id,title,summary,severity,confidence,remediation,scan_id,details_json,created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?)
    ON CONFLICT(id) DO UPDATE SET finding_id=excluded.finding_id, scan_id=excluded.scan_id,
      title=excluded.title, summary=excluded.summary, severity=excluded.severity,
      confidence=excluded.confidence, remediation=excluded.remediation, details_json=excluded.details_json
  `);
  const clear = database.prepare(
    "DELETE FROM finding_locations WHERE occurrence_id=?",
  );
  const location = database.prepare(`
    INSERT INTO finding_locations (occurrence_id,relative_path,start_line,end_line,role,sort_order)
    VALUES (?,?,?,?,?,?)`);
  for (const finding of document.findings) {
    const { findingId, occurrenceId } = finding;
    const details = stringifyJson(finding, 0);
    const stored = current.get(findingId)?.details_json;
    upsert.run(
      findingId,
      ...findingTable.identity(finding),
      indexedDetails(stored, details),
      timestamp,
      timestamp,
    );
    if (target !== null) repository.run(target, findingId);
    occurrence.run(...occurrenceFields(finding), scanId, details, timestamp);
    clear.run(occurrenceId);
    for (const [index, site] of finding.locations.entries())
      location.run(
        occurrenceId,
        site.path,
        site.startLine,
        site.endLine ?? site.startLine,
        site.role ?? null,
        index,
      );
  }
}

export function listStoredFindings(
  database: DatabaseSync,
  { limit, offset }: FindingStoreCommands["list-stored-findings"]["input"],
) {
  return transaction(database, "BEGIN", () => {
    const prepare = database.prepare.bind(database);
    const total = Number(
      prepare(
        "SELECT COUNT(*) AS total FROM findings WHERE details_json IS NOT NULL",
      ).get()!.total,
    );
    const rows = prepare(
      `SELECT details_json FROM findings WHERE details_json IS NOT NULL
        ORDER BY julianday(upper(created_at)), id LIMIT ? OFFSET ?`,
    ).all(limit, offset);
    const nextOffset = offset + rows.length;
    return {
      findings: rows.map(
        (row) => parseJson(String(row.details_json)) as Finding,
      ),
      limit,
      offset,
      total,
      nextOffset: nextOffset < total ? nextOffset : null,
    };
  });
}
