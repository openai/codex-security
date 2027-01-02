import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { boardRole } from "./hosted.ts";
import { privateOutput } from "./store-claims.ts";
import { loadTicket } from "./store-model.ts";
import { all, get, run, strings, type Transaction } from "./store-sql.ts";
import type { Store } from "./store.ts";
import type { Principal, Ticket } from "./types.ts";
import { validBoardID } from "./schema.ts";

const actor = (p: Principal) =>
  p.grant_id ? "grant:" + p.grant_id : "employee:" + p.employee_id;

export function initUploadReceipts(catalog: DatabaseSync) {
  catalog.exec(`CREATE TABLE IF NOT EXISTS uploaded_files(actor TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(actor,digest));
 CREATE TABLE IF NOT EXISTS claim_uploads(board TEXT NOT NULL, claim TEXT NOT NULL, digest TEXT NOT NULL,
 PRIMARY KEY(board,claim,digest), FOREIGN KEY(board,claim) REFERENCES worker_claims(board,claim) ON DELETE CASCADE);`);
}

function liveClaims(
  catalog: DatabaseSync,
  db: DatabaseSync,
  board: string,
  grant: string,
  now: number,
) {
  return all<{ id: string; ticket: string; revision: number }>(
    db,
    "SELECT id,ticket,revision FROM claims WHERE board=? AND state='active' AND deadline>?",
    board,
    now,
  ).filter((c) =>
    get(
      catalog,
      "SELECT 1 FROM main.worker_claims WHERE board=? AND claim=? AND grant_id=?",
      board,
      c.id,
      grant,
    ),
  );
}

function inShard<T>(
  store: Store,
  board: string,
  f: (shard: DatabaseSync) => T,
) {
  if (!validBoardID(board)) return;
  const shard = new DatabaseSync(join(store.dir, "boards", board + ".sqlite"), {
    readOnly: true,
  });
  try {
    return f(shard);
  } finally {
    shard.close();
  }
}

export function recordUpload(store: Store, p: Principal, digest: string) {
  const catalog = store.db;
  run(
    catalog,
    "INSERT OR IGNORE INTO main.uploaded_files(actor,digest) VALUES(?,?)",
    actor(p),
    digest,
  );
  const grant = p.grant_id;
  if (!grant) return;
  const now = store.now();
  const row = get<{ board: string }>(
    catalog,
    "SELECT board FROM worker_grants WHERE id=? AND revoked=0 AND expires>?",
    grant,
    now,
  );
  if (!row) return;
  // Legacy workers send no claim ID on PUT. Their trusted supervisor may
  // read staged verifier inputs while a lease it held at upload is live.
  inShard(store, row.board, (shard) => {
    for (const c of liveClaims(catalog, shard, row.board, grant, now))
      run(
        catalog,
        "INSERT OR IGNORE INTO main.claim_uploads VALUES(?,?,?)",
        row.board,
        c.id,
        digest,
      );
  });
}

function includesFile(t: Ticket, digest: string) {
  return !!(
    t.files?.some((f) => f.digest === digest) ||
    t.reports?.some((r) => r.files?.some((f) => f.digest === digest))
  );
}

function readable(
  catalog: DatabaseSync,
  db: DatabaseSync,
  p: Principal,
  board: string,
  digest: string,
  now: number,
) {
  const role = boardRole(catalog, p, board, now);
  if (role === "worker") {
    const leases = liveClaims(catalog, db, board, p.grant_id!, now);
    if (!leases.length) return false;
    for (const c of leases) {
      if (
        get(
          catalog,
          "SELECT 1 FROM main.claim_uploads WHERE board=? AND claim=? AND digest=?",
          board,
          c.id,
          digest,
        )
      )
        return true;
      if (includesFile(loadTicket(db, board, c.ticket, c.revision), digest))
        return true;
      const deps = strings(
        db,
        "SELECT d.needs FROM dependencies d JOIN tickets t ON t.id=d.needs WHERE d.ticket=? AND (t.confidential=0 OR d.deliver_private=1)",
        c.ticket,
      );
      for (const id of deps) {
        const input = loadTicket(db, board, id);
        if (
          includesFile(
            input.confidential ? privateOutput(input) : input,
            digest,
          )
        )
          return true;
      }
    }
  }
  const privileged = role === "owner" || role === "editor";
  return !!get(
    db,
    `SELECT 1 FROM revisions r JOIN tickets t ON t.id=r.ticket
    WHERE t.board=? AND (t.confidential=0 OR ?)
      AND instr(CAST(r.body AS TEXT),?)>0
      AND (EXISTS(SELECT 1 FROM json_each(r.body,'$.files') f WHERE json_extract(f.value,'$.digest')=?)
        OR EXISTS(SELECT 1 FROM json_each(r.body,'$.reports') p, json_each(p.value,'$.files') f
          WHERE json_extract(f.value,'$.digest')=?)) LIMIT 1`,
    board,
    Number(privileged),
    digest,
    digest,
    digest,
  );
}

export function mayAttach(tx: Transaction, board: string, digest: string) {
  const { db, principal: p, now } = tx;
  return (
    !!p &&
    (!!get(
      db,
      "SELECT 1 FROM main.uploaded_files WHERE actor=? AND digest=?",
      actor(p),
      digest,
    ) ||
      readable(db, db, p, board, digest, now))
  );
}

/** Legacy /files/:digest/:name URLs have no board parameter. Only consider
 * boards the caller currently has access to. Revocation takes effect here. */
export function mayDownload(store: Store, p: Principal, digest: string) {
  const { db } = store;
  const boards = p.employee_id
    ? strings(db, "SELECT board FROM members WHERE employee=?", p.employee_id)
    : strings(
        db,
        "SELECT board FROM worker_grants WHERE id=? AND revoked=0 AND expires>?",
        p.grant_id!,
        store.now(),
      );
  return boards.some((board) =>
    inShard(store, board, (shard) =>
      readable(db, shard, p, board, digest, store.now()),
    ),
  );
}
