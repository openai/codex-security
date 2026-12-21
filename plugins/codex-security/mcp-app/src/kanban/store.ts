import { createHash } from "node:crypto";
import { closeSync, lstatSync, openSync, unlinkSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import * as hosted from "./hosted.ts";
import {
  openBoardDB,
  openStoreCatalog,
  syncFolder,
  validBoardID,
} from "./schema.ts";
import {
  activeRuns,
  claim,
  expire,
  manageClaim,
  recordActivity,
} from "./store-claims.ts";
import { finish } from "./store-finish.ts";
import {
  deleteBoard,
  loadBoard,
  loadTemplate,
  saveBoard,
  saveTemplate,
  writeTicket,
} from "./store-model.ts";
import {
  agentRead,
  changesPage,
  detail,
  find,
  ticketPage,
  stageCounts,
} from "./store-read.ts";
import { parseRequest, type DecodedRequest as Query } from "./store-request.ts";
import {
  all,
  bad,
  conflict,
  decode,
  durable,
  encode,
  get,
  limit,
  missing,
  run,
  strings,
  type Transaction,
} from "./store-sql.ts";
import {
  KanbanError,
  newId,
  type Board,
  type ErrorResponse,
  type OperationResults,
  type Principal,
} from "./types.ts";

type Reply =
  { value: unknown; error?: never } | { value?: never; error: KanbanError };
type ReceiptTable = "main.global_outcomes" | "boarddb.outcomes";
const reused = () =>
  conflict(0, "request ID already used for a different request");
function replay(
  db: DatabaseSync,
  table: ReceiptTable,
  op: string,
  q: Query,
  digest: Buffer,
): Reply | undefined {
  type Row = {
    op: string;
    digest: Uint8Array;
    code: number;
    body: Uint8Array | string;
    board: string | null;
  };
  const r = get<Row>(
    db,
    `SELECT op,digest,code,body,board FROM ${table} WHERE id=?`,
    q.request_id,
  );
  if (!r) return;
  if (op !== r.op || !digest.equals(r.digest)) return { error: reused() };
  // Older instance-level receipts didn't record which board owned a rejection.
  if (
    r.board === null &&
    q.board_id &&
    (r.code || op === "template-save") &&
    get(
      db,
      "SELECT 1 FROM main.global_outcomes WHERE board=? AND op='board-delete' AND code=0",
      q.board_id,
    )
  )
    return { error: missing("board deleted") };
  if (!r.code) return { value: decode(r.body) };
  const e = decode<ErrorResponse>(r.body);
  return {
    error: new KanbanError(e.status, e.message, e.revision, e.claim_state),
  };
}

function apply(
  tx: Transaction,
  op: string,
  q: Query,
  id: string,
  role: string,
  clock: () => number,
): unknown {
  const { db, now, principal } = tx;
  if (principal) {
    if (op === "boards") return hosted.memberBoards(db, principal, q);
    if (role === "reader") {
      if (op === "board")
        return hosted.publicBoard(loadBoard(db, q.board_id, q.revision));
      if (["show", "find", "stage-counts", "active-runs"].includes(op))
        op = "viewer-" + op;
    }
    if (
      [
        "members",
        "member-set",
        "worker-grant",
        "worker-grants",
        "worker-revoke",
      ].includes(op)
    )
      return hosted.manageAccess(db, principal, op, q, now);
  }
  switch (op) {
    case "boards":
      return all<{ body: Uint8Array }>(
        db,
        "SELECT body FROM main.registry ORDER BY rowid LIMIT ? OFFSET ?",
        limit(q.limit),
        q.offset,
      ).map((row) => decode<Board>(row.body));
    case "board":
      return loadBoard(db, q.board_id, q.revision);
    case "board-save":
      return saveBoard(tx, q, id);
    case "board-delete":
      deleteBoard(db, q);
      return {};
    case "templates":
      return strings(db, "SELECT name FROM main.templates ORDER BY name");
    case "template":
      return loadTemplate(db, q.template);
    case "template-save":
      return saveTemplate(tx, q);
    case "board-create": {
      const board = { ...loadTemplate(db, q.template), name: q.name.trim() };
      return saveBoard(
        tx,
        { board, board_id: "", expected: 0, name: "", hasStages: true },
        id,
      );
    }
    case "ticket-page":
      return ticketPage(db, q);
    case "create-batch":
      return q.tickets.map((ticket) =>
        writeTicket(tx, "create", { ...q, ticket }),
      );
    case "create":
    case "edit":
    case "resume":
      return writeTicket(tx, op, q);
    case "stage-counts":
    case "viewer-stage-counts":
      return stageCounts(db, q.board_id, op === "viewer-stage-counts");
    case "find":
    case "viewer-find":
      return find(db, q, op === "viewer-find");
    case "show":
    case "viewer-show":
      return detail(db, q, op === "viewer-show");
    case "agent-show":
    case "agent-find":
      return agentRead(db, op, q);
    case "active-runs":
    case "viewer-active-runs":
      return activeRuns(db, q.board_id, op === "viewer-active-runs");
    case "claim":
      return claim(tx, q);
    case "renew":
    case "stop":
    case "release":
    case "fail":
      return manageClaim(tx, op, q);
    case "activity":
      return recordActivity(tx, q);
    case "finish":
      return finish(tx, q, clock);
    case "changes":
      return changesPage(db, q);
    default:
      throw missing("unknown operation");
  }
}

/** A definitive rejection rolls back the operation, but still commits any
 * lease expirations and the receipt. I/O failures and policy denials cannot
 * reserve a request ID or masquerade as lost replies. */
function publish(
  tx: Transaction,
  op: string,
  q: Query,
  digest: Buffer | undefined,
  id: string,
  creating: boolean,
  role: string,
  clock: () => number,
  rejection?: KanbanError,
): Reply {
  const { db, now, principal } = tx;
  if (id && !creating) {
    expire(db, now);
    if (digest) {
      const receipt = replay(db, "boarddb.outcomes", op, q, digest);
      if (receipt) return receipt;
    }
  }
  db.exec("SAVEPOINT operation");
  let reply: Reply;
  try {
    if (rejection) throw rejection;
    reply = { value: apply(tx, op, q, id, role, clock) };
  } catch (e) {
    if (!(e instanceof KanbanError) || e.status === 403) throw e;
    db.exec("ROLLBACK TO operation");
    reply = { error: e };
  }
  db.exec("RELEASE operation");
  if (digest) {
    const owner = creating && !reply.error ? id : q.board_id;
    const table: ReceiptTable =
      !id ||
      op === "template-save" ||
      op === "board-delete" ||
      (creating && reply.error)
        ? "main.global_outcomes"
        : "boarddb.outcomes";
    run(
      db,
      "INSERT INTO main.request_boards(id,board) VALUES(?,?)",
      q.request_id,
      owner,
    );
    if (principal)
      run(
        db,
        "INSERT INTO main.receipt_actors(id,actor) VALUES(?,?)",
        q.request_id,
        principal.grant_id
          ? "grant:" + principal.grant_id
          : "employee:" + principal.employee_id,
      );
    run(
      db,
      `INSERT INTO ${table}(id,op,digest,code,body,board) VALUES(?,?,?,?,?,?)`,
      q.request_id,
      op,
      digest,
      reply.error?.status ?? 0,
      encode(reply.error ?? reply.value),
      owner,
    );
  }
  return reply;
}

export type AttachmentCheck = (
  tx: Transaction,
  board: string,
  digest: string,
) => boolean;

interface Shard {
  id: string;
  path: string;
  created: boolean;
  attached: boolean;
}

/** One catalog and one database per board. Dispatch is synchronous so no
 * request can observe another request's attached shard or authorization. */
export class Store {
  readonly db: DatabaseSync;
  readonly dir: string;
  private readonly checkAttachment?: AttachmentCheck;
  private readonly hasFile: (digest: string) => boolean;
  private readonly initialized = new Set<string>();
  private withoutToken = false;
  /** Injectable server clock and lease duration in Unix microseconds. */
  now = () => Date.now() * 1000;
  lease = 90_000_000;

  constructor(
    dir: string,
    hasFile: (digest: string) => boolean = () => false,
    recovering = false,
    checkAttachment?: AttachmentCheck,
  ) {
    this.dir = resolve(dir);
    this.db = openStoreCatalog(this.dir, recovering);
    this.hasFile = hasFile;
    this.checkAttachment = checkAttachment;
  }
  close() {
    this.db.close();
  }
  tokenless(): Store {
    const view = Object.create(this) as Store;
    view.withoutToken = true;
    return view;
  }
  hasProtectedDefinitions() {
    return !!get(
      this.db,
      `SELECT 1 FROM retained_protected_files UNION ALL
      SELECT 1 FROM main.templates t,json_each(t.body,'$.stages') st
      WHERE json_extract(st.value,'$.confidential')=1 LIMIT 1`,
    );
  }
  enableHosted() {
    run(this.db, "INSERT OR IGNORE INTO hosted_instance(active) VALUES(1)");
  }
  hasHostedBoards() {
    return !!get(this.db, "SELECT 1 FROM hosted_instance LIMIT 1");
  }
  authenticateGrant(secret: string) {
    return hosted.authenticateGrant(this.db, secret, this.now());
  }
  boardRole(p: Principal, board: string) {
    return hosted.boardRole(this.db, p, board, this.now());
  }

  dispatch<K extends keyof OperationResults>(
    op: K,
    body?: unknown,
  ): OperationResults[K];
  dispatch(op: string, body?: unknown): unknown;
  dispatch(op: string, body: unknown = {}) {
    return this.execute(op, body);
  }
  dispatchAs<K extends keyof OperationResults>(
    p: Principal,
    op: K,
    body?: unknown,
  ): OperationResults[K];
  dispatchAs(p: Principal, op: string, body?: unknown): unknown;
  dispatchAs(p: Principal, op: string, body: unknown = {}) {
    if (!p || !!p.employee_id === !!p.grant_id)
      throw new KanbanError(401, "authentication required");
    return this.execute(op, body, p);
  }

  private execute(op: string, body: unknown, principal?: Principal) {
    const { raw, q } = parseRequest(body);
    const digest = durable(op)
      ? createHash("sha256").update(raw).digest()
      : undefined;
    if (digest && !q.request_id) throw bad("request_id required");
    const db = this.db;
    const shard: Shard = { id: "", path: "", created: false, attached: false };
    // Serialize routing, authorization and replay with membership and registry
    // writes. DELETE journals allow SQLite to commit catalog + shard atomically.
    db.exec("BEGIN IMMEDIATE");
    let reply: Reply;
    try {
      const tx: Transaction = {
        db,
        principal,
        now: this.now(),
        lease: this.lease,
        hasFile: (digest) =>
          this.hasFile(digest) &&
          (this.checkAttachment?.(tx, shard.id, digest) ?? true),
        tokenless: this.withoutToken,
      };
      const role = principal
        ? hosted.authorize(db, principal, op, q, tx.now)
        : "";
      reply = this.route(tx, shard, role, op, q, digest);
      db.exec("COMMIT");
    } catch (error) {
      // Node 22.13 has no isTransaction property. After a failed dispatch,
      // attempt rollback unless SQLite reports it has already rolled back.
      if (db.isTransaction !== false) db.exec("ROLLBACK");
      throw error;
    } finally {
      if (shard.attached) {
        try {
          db.exec("DETACH DATABASE boarddb");
        } catch (e) {
          db.close();
          throw e;
        } // Never reuse a handle still attached to someone else's board.
      }
      // On an ambiguous commit, only unlink after checking the registry.
      if (
        shard.path &&
        (shard.created || op === "board-delete") &&
        !get(db, "SELECT 1 FROM main.registry WHERE id=?", shard.id)
      ) {
        this.initialized.delete(shard.id);
        unlinkSync(shard.path);
        syncFolder(dirname(shard.path));
      }
    }
    if (reply.error) throw reply.error;
    // Match JSON callers and persisted replays, including omitting absent fields.
    return JSON.parse(JSON.stringify(reply.value)) as unknown;
  }

  private route(
    tx: Transaction,
    shard: Shard,
    role: string,
    op: string,
    q: Query,
    digest?: Buffer,
  ): Reply {
    const db = this.db;
    const reject = (e: KanbanError) =>
      digest
        ? publish(tx, op, q, digest, "", false, role, this.now, e)
        : { error: e };
    let id = q.board_id,
      retrying = false;
    let creating = (op === "board-save" || op === "board-create") && !id;
    if (digest) {
      const saved = replay(db, "main.global_outcomes", op, q, digest);
      if (saved) return saved;
      const prev = get<{ board: string }>(
        db,
        "SELECT board FROM main.request_boards WHERE id=?",
        q.request_id,
      );
      if (prev) {
        if (!creating && prev.board !== id) throw reused();
        id = prev.board;
        creating = false;
        retrying = true;
      }
    }
    switch (op) {
      case "boards":
      case "templates":
      case "template":
        id = "";
        break;
      case "board-create":
        if (q.board_id && !retrying)
          return reject(bad("board-create does not take a board ID"));
        break;
      case "board-delete":
        if (!id)
          return reject(
            bad("board ID, expected revision, and exact board name required"),
          );
        break;
      case "template-save":
      case "board-save":
        break;
      default:
        if (!id) return reject(missing("board not found"));
    }
    if (creating) id = newId();
    if (id) {
      if (
        !validBoardID(id) ||
        (!creating && !get(db, "SELECT 1 FROM main.registry WHERE id=?", id))
      )
        return reject(missing("board not found"));
      this.attach(shard, id, creating);
      tx.now = this.now();
    }
    return publish(tx, op, q, digest, id, creating, role, this.now);
  }

  private attach(shard: Shard, id: string, creating: boolean) {
    const path = join(this.dir, "boards", id + ".sqlite");
    shard.id = id;
    if (creating) {
      const fd = openSync(path, "wx", 0o600);
      shard.path = path;
      shard.created = true;
      closeSync(fd);
    } else {
      if (!lstatSync(path, { throwIfNoEntry: false })?.isFile())
        throw new Error("registered board " + id + " is unavailable: " + path);
      shard.path = path;
    }
    if (!this.initialized.has(id)) {
      openBoardDB(path, creating ? "" : id).close();
      if (creating) syncFolder(dirname(path));
      this.initialized.add(id);
    }
    // Bind a native absolute filename. Node 22.13's SQLite does not
    // interpret file: URIs here. Check identity on this exact attachment.
    run(this.db, "ATTACH DATABASE ? AS boarddb", path);
    shard.attached = true;
    if (!creating) {
      const row = get<{ id: string; n: number }>(
        this.db,
        "SELECT min(id) AS id,count(*) AS n FROM boarddb.boards",
      );
      if (row?.n !== 1 || row.id !== id)
        throw new Error("board identity does not match catalog");
    }
  }
}

export const openStore = (
  dir: string,
  hasFile?: (digest: string) => boolean,
  recovering = false,
  checkAttachment?: AttachmentCheck,
) => new Store(dir, hasFile, recovering, checkAttachment);
