import {
  storedClaimSchema,
  type Claim,
  type LedgerEntry,
} from "./analyzers/repository/claim-schemas.js";
import { hash } from "node:crypto";
import { closeSync, lstatSync, openSync } from "node:fs";
import { resolve } from "node:path";
import { CodexSecurityError } from "../errors.js";
import { encode } from "./record-hash.js";
import type { PremiseRef } from "./analyzers/repository/review-queue.js";
import type { DatabaseSync, StatementSync } from "node:sqlite";
import { openSqliteDatabase } from "../sqlite.js";
import type { z } from "zod";
import { asRecord, nodeErrorCode } from "../record.js";
import { investigationSchemas } from "./investigation-schemas.js";
import { recordSchemas } from "./record-schemas.js";

const applicationId = 0x43534941; // CSIA (Codex Security Investigation Attempt)
// Version 2 stores source notes as revisioned claims and final reports as v4.
const schemaVersion = 2;
type Row = ReturnType<StatementSync["all"]>[number];
type Records = typeof recordSchemas;
type Kind = keyof Records;
type Investigation = typeof investigationSchemas;
type InvestigationId = keyof Investigation;
type RecordId<K extends Kind> = K extends "plan" ? "active" : string;

type RecordKey =
  | [kind: "investigation", id: InvestigationId]
  | { [K in Kind]: [kind: K, id: RecordId<K>] }[Kind];

// Each write must match a whole key/value pair, even for union-typed keys.
type RecordWrite =
  | {
      [I in InvestigationId]: [
        kind: "investigation",
        id: I,
        value: z.output<Investigation[I]>,
      ];
    }[InvestigationId]
  | {
      [K in Kind]: [kind: K, id: RecordId<K>, value: z.output<Records[K]>];
    }[Kind];

function decode(
  [kind, id]: RecordKey | RecordWrite | [Kind, unknown],
  json: unknown,
) {
  if (typeof id !== "string")
    throw new CodexSecurityError(
      `Invalid investigation record ID for ${kind}.`,
    );
  const schema =
    kind === "investigation"
      ? Object.hasOwn(investigationSchemas, id) && investigationSchemas[id]
      : Object.hasOwn(recordSchemas, kind) && recordSchemas[kind];
  if (!schema || (kind === "plan" && id !== "active"))
    throw new CodexSecurityError(`Unknown investigation record ${kind}/${id}.`);
  if (typeof json !== "string")
    throw new CodexSecurityError(`Invalid investigation record ${kind}/${id}.`);
  let raw: unknown;
  try {
    raw = JSON.parse(json);
  } catch {
    throw new CodexSecurityError(
      `Invalid JSON in investigation record ${kind}/${id}.`,
    );
  }
  const result = schema.safeParse(raw);
  if (!result.success)
    throw new CodexSecurityError(`Invalid investigation record ${kind}/${id}.`);
  // A hosted receipt may wrap evidence after hashing. Bind its saved ID
  // to the row key without recomputing the digest of the wrapper.
  if (
    (kind === "evidence" && asRecord(result.data)?.["sha256"] !== id) ||
    (kind === "dependency-review" && asRecord(result.data)?.["id"] !== id)
  )
    throw new CodexSecurityError(`Mismatched investigation key ${kind}/${id}.`);
  return result.data;
}

type SyncCallback<T> = (() => T) &
  ([Extract<T, PromiseLike<unknown>>] extends [never] ? unknown : never);

export { dependencyRecordHash } from "./record-hash.js";

export interface StoredClaim<T> extends PremiseRef {
  value: T;
}

function requireClaimId(id: string) {
  if (!id.isWellFormed())
    throw new CodexSecurityError("Claim IDs must be valid Unicode.");
}

function readClaim(row: Row): LedgerEntry {
  const { id, revision, hash: digest, value: json } = row;
  if (typeof json !== "string" || hash("sha256", json) !== digest)
    throw new CodexSecurityError("Investigation claim hash mismatch.");
  let value: unknown;
  try {
    value = JSON.parse(json);
  } catch {
    throw new CodexSecurityError("Invalid JSON in investigation claim.");
  }
  // Validate the original, retaining excerpts and opaque evidence exactly as hashed.
  const claim = { id, revision, hash: digest, value };
  if (!storedClaimSchema.validate(claim))
    throw new CodexSecurityError("Invalid investigation claim.");
  return claim;
}

/** Synchronous transactions keep claim revisions and evidence writes atomic across processes. */
export class DependencyAttemptStore {
  private readonly db: DatabaseSync;
  private readonly statements = new Map<string, StatementSync>();
  private depth = 0;

  constructor(path: string, { create = true }: { create?: boolean } = {}) {
    let empty = true;
    if (path !== ":memory:") {
      path = resolve(path);
      if (create) {
        try {
          closeSync(openSync(path, "wx", 0o600));
        } catch (error) {
          if (nodeErrorCode(error) !== "EEXIST") throw error;
        }
      }
      const file = lstatSync(path);
      if (!file.isFile())
        throw new CodexSecurityError(
          "Investigation state must be a regular file.",
        );
      empty = file.size === 0;
    }
    this.db = openSqliteDatabase(path);
    try {
      this.db.exec("PRAGMA busy_timeout = 5000");
      this.transaction(() => {
        const app = this.rows("PRAGMA application_id")[0]?.["application_id"];
        const version = this.rows("PRAGMA user_version")[0]?.["user_version"];
        if (app === applicationId && version === schemaVersion) return;
        if (app === applicationId && version === 1)
          throw new CodexSecurityError(
            "This investigation uses state version 1. Use the original CLI to resume or export it, or start a new investigation with a new --state file.",
          );
        if (
          !create ||
          !empty ||
          app !== 0 ||
          version !== 0 ||
          this.rows("SELECT 1 FROM sqlite_schema LIMIT 1").length
        )
          throw new CodexSecurityError(
            "Unrecognized investigation database or schema version.",
          );
        this.db.exec(`
          CREATE TABLE attempt_identity (slot INTEGER PRIMARY KEY CHECK(slot = 1), value TEXT NOT NULL);
          CREATE TABLE records (kind TEXT NOT NULL, id TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (kind, id));
          CREATE TABLE claims (id TEXT NOT NULL, revision INTEGER NOT NULL, hash TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (id, revision));
          PRAGMA application_id = ${applicationId};
          PRAGMA user_version = ${schemaVersion};
        `);
      });
    } catch (error) {
      this.close();
      throw error;
    }
  }

  private rows(sql: string, ...parameters: (string | number)[]): Row[] {
    let statement = this.statements.get(sql);
    if (!statement) {
      statement = this.db.prepare(sql);
      this.statements.set(sql, statement);
    }
    return statement.all(...parameters);
  }

  private withTransaction<T>(begin: string, fn: () => T): T {
    const nested = this.depth > 0;
    const savepoint = `attempt_${this.depth}`;
    this.db.exec(nested ? `SAVEPOINT ${savepoint}` : begin);
    this.depth++;
    try {
      const result = fn();
      this.db.exec(nested ? `RELEASE ${savepoint}` : "COMMIT");
      return result;
    } catch (error) {
      this.db.exec(
        nested ? `ROLLBACK TO ${savepoint}; RELEASE ${savepoint}` : "ROLLBACK",
      );
      throw error;
    } finally {
      this.depth--;
    }
  }

  transaction<T>(fn: SyncCallback<T>): T {
    return this.withTransaction("BEGIN IMMEDIATE", fn);
  }

  assertWritable(signal?: AbortSignal) {
    signal?.throwIfAborted();
    if (this.has("investigation", "final"))
      throw new CodexSecurityError("This investigation is finalized.");
  }

  // A different connection can finalize while this one prepares evidence.
  write<T>(signal: AbortSignal | undefined, fn: SyncCallback<T>): T {
    return this.withTransaction("BEGIN IMMEDIATE", () => {
      this.assertWritable(signal);
      return fn();
    });
  }

  read<T>(fn: SyncCallback<T>): T {
    return this.depth ? fn() : this.withTransaction("BEGIN", fn);
  }

  bindIdentity({ repo, sha }: { repo: string; sha: string }): void {
    const value = encode({ repo, sha });
    this.transaction(() => {
      const row = this.rows(
        "SELECT value FROM attempt_identity WHERE slot = 1",
      )[0];
      if (!row) this.rows("INSERT INTO attempt_identity VALUES (1, ?)", value);
      else if (row["value"] !== value)
        throw new CodexSecurityError(
          "Database belongs to a different investigation attempt.",
        );
    });
  }

  has(...[kind, id]: RecordKey): boolean {
    return (
      this.rows("SELECT 1 FROM records WHERE kind = ? AND id = ?", kind, id)
        .length > 0
    );
  }

  get<I extends InvestigationId>(
    kind: "investigation",
    id: I,
  ): z.output<Investigation[I]> | undefined;
  get<K extends Kind>(
    ...key: RecordKey & [kind: K, id: string]
  ): z.output<Records[K]> | undefined;
  get(...key: RecordKey) {
    const [kind, id] = key;
    const row = this.rows(
      "SELECT value FROM records WHERE kind = ? AND id = ?",
      kind,
      id,
    )[0];
    if (!row) return undefined;
    return decode(key, row["value"]);
  }

  set(...entry: RecordWrite): void {
    const [kind, id, value] = entry;
    // Validate the serialized shape, but persist the original canonical bytes.
    const json = encode(value);
    decode(entry, json);
    this.rows(
      "INSERT INTO records (kind, id, value) VALUES (?, ?, ?) ON CONFLICT(kind, id) DO UPDATE SET value = excluded.value",
      kind,
      id,
      json,
    );
  }

  size(kind: Kind | "investigation"): number {
    return Number(
      this.rows("SELECT COUNT(*) AS n FROM records WHERE kind = ?", kind)[0]![
        "n"
      ],
    );
  }

  values<K extends Kind>(kind: K): z.output<Records[K]>[];
  values(kind: Kind) {
    return this.rows(
      "SELECT id, value FROM records WHERE kind = ? ORDER BY rowid",
      kind,
    ).map((row) => decode([kind, row["id"]], row["value"]));
  }

  claim(id: string, revision?: number): LedgerEntry | undefined {
    requireClaimId(id);
    const rows =
      revision === undefined
        ? this.rows(
            "SELECT * FROM claims WHERE id = ? ORDER BY revision DESC LIMIT 1",
            id,
          )
        : this.rows(
            "SELECT * FROM claims WHERE id = ? AND revision = ?",
            id,
            revision,
          );
    return rows[0] && readClaim(rows[0]);
  }

  claims(ids?: readonly string[]): LedgerEntry[] {
    ids?.forEach(requireClaimId);
    const filter = ids ? "WHERE id IN (SELECT value FROM json_each(?))" : "";
    return this.rows(
      `SELECT c.* FROM claims c JOIN (
        SELECT id, MAX(revision) AS revision FROM claims ${filter} GROUP BY id
      ) latest USING (id, revision) ORDER BY c.id`,
      ...(ids ? [JSON.stringify(ids)] : []),
    ).map(readClaim);
  }

  recordClaim(
    id: string,
    value: Claim["value"],
    expectedRevision?: number,
  ): Claim;
  recordClaim(
    id: string,
    value: LedgerEntry["value"],
    expectedRevision?: number,
  ): LedgerEntry;
  recordClaim(
    id: string,
    value: LedgerEntry["value"],
    expectedRevision?: number,
  ): LedgerEntry {
    const json = encode(value);
    const digest = hash("sha256", json);
    return this.transaction(() => {
      const current = this.claim(id);
      const revision = current?.revision ?? 0;
      if (expectedRevision !== undefined && expectedRevision !== revision)
        throw new CodexSecurityError(
          `Claim ${id} expected revision ${expectedRevision}, current revision is ${revision}.`,
        );
      if (current?.hash === digest) return current;
      if (current && expectedRevision === undefined)
        throw new CodexSecurityError(
          `Replacing claim ${id} requires its expected revision.`,
        );
      const next = readClaim({
        id,
        revision: revision + 1,
        hash: digest,
        value: json,
      });
      this.rows(
        "INSERT INTO claims VALUES (?, ?, ?, ?)",
        id,
        revision + 1,
        digest,
        json,
      );
      return next;
    });
  }

  close(): void {
    this.statements.clear();
    this.db.close();
  }
}
