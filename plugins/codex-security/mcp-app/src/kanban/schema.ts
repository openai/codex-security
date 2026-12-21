import { DatabaseSync } from "node:sqlite";
import {
  closeSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  rmSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { get } from "./store-sql.ts";

export function validBoardID(id: string) {
  return id.length === 32 && /^[0-9a-f]{32}$/.test(id);
}

export function sqliteDB(path: string) {
  const db = new DatabaseSync(path);
  try {
    db.exec(
      "PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
    );
    return db;
  } catch (e) {
    db.close();
    throw e;
  }
}

export function syncFolder(path: string) {
  // Windows has no equivalent directory-fsync operation.
  if (process.platform === "win32") return;
  const fd = openSync(path, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

const stat = (path: string) => lstatSync(path, { throwIfNoEntry: false });

export function openStoreCatalog(dir: string, recovering: boolean) {
  if (!recovering && stat(join(dir, ".instance-restore-pending")))
    throw new Error(
      "restored instance is fenced: reconcile memberships and run instance-reopen before serving",
    );
  const path = join(dir, "catalog.sqlite");
  if (!stat(path)) {
    if (stat(join(dir, "kanban.sqlite")))
      throw new Error(
        `legacy data directory: stop the server and run kanban migrate --data ${JSON.stringify(dir)}`,
      );
    for (const sub of ["boards", "files"]) {
      const folder = join(dir, sub);
      if (
        stat(folder) &&
        readdirSync(folder, { withFileTypes: true }).some(
          (e) => sub !== "files" || e.name !== ".tmp" || !e.isDirectory(),
        ) &&
        !stat(path) // A concurrent opener may already have published a board.
      )
        throw new Error(
          `${sub} present without catalog: restore catalog.sqlite or import board archives into a fresh directory`,
        );
    }
  }
  mkdirSync(join(dir, "boards"), { recursive: true, mode: 0o700 });
  return openCatalog(path);
}

// Publish a complete catalog in one step. Another opener can safely treat an
// empty or partial file at the final path as damage, even during first use.
function createCatalog(path: string) {
  const dir = dirname(path);
  const stage = mkdtempSync(join(dir, ".kanban-catalog-"));
  try {
    const source = join(stage, "catalog.sqlite");
    const db = sqliteDB(source);
    try {
      db.exec(`BEGIN IMMEDIATE; ${catalogSchema} COMMIT;`);
    } finally {
      db.close();
    }
    try {
      linkSync(source, path);
    } catch (e) {
      // If a concurrent creator won, validate its catalog below as usual.
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    }
    syncFolder(dir);
  } finally {
    rmSync(stage, { recursive: true });
  }
}

// Read one snapshot so a concurrent upgrade can't make a sound store appear
// to have lost access-control tables. Lost permissions cannot be reconstructed.
function catalogCurrent(db: DatabaseSync) {
  const { version, base, access, indexes } = get<{
    version: number;
    base: number;
    access: number;
    indexes: number;
  }>(
    db,
    `
    SELECT (SELECT user_version FROM pragma_user_version) AS version,
      count(*) FILTER (WHERE type='table' AND name IN (
        'registry', 'templates', 'retained_protected_files',
        'request_boards', 'global_outcomes')) AS base,
      count(*) FILTER (WHERE type='table' AND name IN (
        'hosted_instance', 'members', 'worker_grants',
        'worker_claims', 'receipt_actors')) AS access,
      count(*) FILTER (WHERE type='index' AND name IN (
        'global_outcome_board', 'single_owner', 'employee_boards', 'board_grants')) AS indexes
    FROM sqlite_schema
  `,
  )!;
  if (base === 5) {
    if (version === 0 && access === 0) return false;
    if (version === 1 && access === 5) return indexes === 4;
  }
  throw new Error(
    "incomplete catalog: restore catalog.sqlite or import board archives into a fresh directory",
  );
}

export function openCatalog(path: string) {
  if (!stat(path)) createCatalog(path);
  if (!stat(path)?.isFile())
    throw new Error("expected a regular catalog file at " + path);
  const db = sqliteDB(path);
  try {
    const current = catalogCurrent(db);
    db.exec("PRAGMA journal_mode=DELETE");
    if (!current) {
      db.exec("BEGIN IMMEDIATE");
      if (!catalogCurrent(db)) db.exec(catalogSchema);
      db.exec("COMMIT");
    }
    return db;
  } catch (e) {
    db.close();
    throw e;
  }
}

export function openBoardDB(path: string, expectedID = "") {
  const db = sqliteDB(path);
  try {
    if (expectedID) {
      try {
        const row = get<{ id: string; n: number }>(
          db,
          "SELECT min(id) AS id,count(*) AS n FROM boards",
        )!;
        if (row.n !== 1 || row.id !== expectedID)
          throw new Error("board identity does not match catalog");
      } catch (cause) {
        throw new Error(
          `registered board ${expectedID} is unavailable: ${cause}`,
          { cause },
        );
      }
    }
    db.exec(boardSchema);
    for (const [table, column, type] of [
      ["tickets", "confidential", "INTEGER NOT NULL DEFAULT 0"],
      ["dependencies", "deliver_private", "INTEGER NOT NULL DEFAULT 0"],
      ["claims", "checked_in", "INTEGER"],
      ["claims", "progress", "BLOB"],
      ["outcomes", "board", "TEXT"],
    ])
      if (
        !get(
          db,
          "SELECT 1 FROM pragma_table_info(?) WHERE name=?",
          table,
          column,
        )
      )
        db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${type}`);
    db.exec("CREATE INDEX IF NOT EXISTS outcome_board ON outcomes(board)");
    return db;
  } catch (e) {
    db.close();
    throw e;
  }
}

const catalogSchema = `
 CREATE TABLE IF NOT EXISTS registry(id TEXT PRIMARY KEY, body BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS templates(name TEXT PRIMARY KEY,body BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS retained_protected_files(present INTEGER PRIMARY KEY CHECK(present=1));
 CREATE TABLE IF NOT EXISTS request_boards(id TEXT PRIMARY KEY,board TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS global_outcomes(id TEXT PRIMARY KEY,op TEXT NOT NULL,digest BLOB NOT NULL,code INTEGER NOT NULL,body BLOB NOT NULL,board TEXT);
 CREATE INDEX IF NOT EXISTS global_outcome_board ON global_outcomes(board);
 CREATE TABLE IF NOT EXISTS hosted_instance(active INTEGER PRIMARY KEY CHECK(active=1));
 CREATE TABLE IF NOT EXISTS members(board TEXT NOT NULL REFERENCES registry(id) ON DELETE CASCADE, employee TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('owner','editor','reader')), PRIMARY KEY(board,employee));
 CREATE UNIQUE INDEX IF NOT EXISTS single_owner ON members(board) WHERE role='owner';
 CREATE INDEX IF NOT EXISTS employee_boards ON members(employee,board);
 CREATE TABLE IF NOT EXISTS worker_grants(id TEXT PRIMARY KEY, board TEXT NOT NULL REFERENCES registry(id) ON DELETE CASCADE, issuer TEXT NOT NULL, secret_hash BLOB NOT NULL UNIQUE, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
 CREATE INDEX IF NOT EXISTS board_grants ON worker_grants(board);
 CREATE TABLE IF NOT EXISTS worker_claims(board TEXT NOT NULL, claim TEXT NOT NULL, grant_id TEXT NOT NULL REFERENCES worker_grants(id) ON DELETE CASCADE, PRIMARY KEY(board,claim));
 CREATE TABLE IF NOT EXISTS receipt_actors(id TEXT PRIMARY KEY REFERENCES request_boards(id), actor TEXT NOT NULL);
 PRAGMA user_version=1;
`;

const boardSchema = `
  PRAGMA journal_mode = DELETE;
  PRAGMA synchronous = FULL;
  PRAGMA foreign_keys = ON;
  PRAGMA busy_timeout = 5000;
  CREATE TABLE IF NOT EXISTS boards (
    id TEXT PRIMARY KEY, revision INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS definitions (
    board TEXT NOT NULL REFERENCES boards, revision INTEGER NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY(board, revision)
  );
  CREATE TABLE IF NOT EXISTS protected_boards (board TEXT PRIMARY KEY REFERENCES boards);
  CREATE TABLE IF NOT EXISTS tickets (
    id TEXT PRIMARY KEY, board TEXT NOT NULL REFERENCES boards, revision INTEGER NOT NULL,
    stage TEXT NOT NULL, title TEXT NOT NULL, closed INTEGER NOT NULL, hold TEXT NOT NULL,
    failures INTEGER NOT NULL, parent TEXT NOT NULL, confidential INTEGER NOT NULL DEFAULT 0
  );
  CREATE INDEX IF NOT EXISTS ticket_stage ON tickets(board,stage);
  CREATE INDEX IF NOT EXISTS ticket_ready ON tickets(board) WHERE closed=0 AND hold='';
  CREATE INDEX IF NOT EXISTS ticket_ready_stage ON tickets(board,stage) WHERE closed=0 AND hold='';
  CREATE INDEX IF NOT EXISTS ticket_parent ON tickets(parent,id);
  CREATE TABLE IF NOT EXISTS revisions (
    ticket TEXT NOT NULL REFERENCES tickets, revision INTEGER NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY(ticket,revision)
  );
  CREATE TABLE IF NOT EXISTS dependencies (
    ticket TEXT NOT NULL REFERENCES tickets, needs TEXT NOT NULL REFERENCES tickets,
    deliver_private INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(ticket, needs)
  );
  CREATE INDEX IF NOT EXISTS dependents ON dependencies(needs,ticket);
  CREATE TABLE IF NOT EXISTS claims (
    id TEXT PRIMARY KEY, board TEXT NOT NULL, ticket TEXT NOT NULL REFERENCES tickets,
    revision INTEGER NOT NULL, definition INTEGER NOT NULL, worker TEXT NOT NULL,
    started INTEGER NOT NULL, deadline INTEGER NOT NULL, state TEXT NOT NULL,
    filter_ticket TEXT NOT NULL, filter_stage TEXT NOT NULL, checked_in INTEGER, progress BLOB
  );
  CREATE UNIQUE INDEX IF NOT EXISTS current_claim ON claims(ticket) WHERE state='active';
  CREATE INDEX IF NOT EXISTS deadlines ON claims(deadline) WHERE state='active';
  CREATE INDEX IF NOT EXISTS claim_ticket ON claims(ticket);
  CREATE INDEX IF NOT EXISTS board_runs ON claims(board,worker,ticket) WHERE state='active';
  CREATE TABLE IF NOT EXISTS links (
    source TEXT NOT NULL REFERENCES tickets, kind TEXT NOT NULL, target TEXT NOT NULL REFERENCES tickets,
    revision INTEGER NOT NULL, PRIMARY KEY(source,kind,target)
  );
  CREATE INDEX IF NOT EXISTS backlinks ON links(target,source);
  CREATE TABLE IF NOT EXISTS activity (
    id TEXT PRIMARY KEY, ticket TEXT NOT NULL REFERENCES tickets, claim TEXT NOT NULL,
    at INTEGER NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS ticket_activity ON activity(ticket,at);
  CREATE TABLE IF NOT EXISTS changes (
    seq INTEGER PRIMARY KEY, board TEXT NOT NULL, ticket TEXT NOT NULL,
    revision INTEGER NOT NULL, at INTEGER NOT NULL, kind TEXT NOT NULL, created BLOB
  );
  CREATE INDEX IF NOT EXISTS board_changes ON changes(board,seq);
  CREATE INDEX IF NOT EXISTS ticket_changes_at ON changes(ticket,at);
  CREATE INDEX IF NOT EXISTS published_children ON changes(ticket,revision) WHERE kind='finish';
  CREATE TABLE IF NOT EXISTS outcomes (
    id TEXT PRIMARY KEY, op TEXT NOT NULL, digest BLOB NOT NULL, code INTEGER NOT NULL, body BLOB NOT NULL
  );
`;
