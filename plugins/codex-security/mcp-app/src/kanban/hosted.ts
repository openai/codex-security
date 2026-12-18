import { createHash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import {
  all,
  bad,
  decode,
  durable,
  get,
  iso,
  limit,
  missing,
  run,
} from "./store-sql.ts";
import {
  type Board,
  type Principal,
  type Request,
  type Member,
  type IssuedGrant,
  KanbanError,
  newId,
} from "./types.ts";

const sha256 = (secret: string) => createHash("sha256").update(secret).digest();
const unauthenticated = () => new KanbanError(401, "authentication required");
const denied = () => new KanbanError(403, "operation not permitted");
function assertPrincipal(p: Principal) {
  if (!!p.employee_id === !!p.grant_id) throw unauthenticated();
}

export function authenticateGrant(
  db: DatabaseSync,
  secret: string,
  now: number,
): Principal {
  const row = get<{ id: string }>(
    db,
    "SELECT id FROM worker_grants WHERE secret_hash=? AND revoked=0 AND expires>?",
    sha256(secret),
    now,
  );
  if (!row) throw unauthenticated();
  return { grant_id: row.id };
}

export function boardRole(
  db: DatabaseSync,
  p: Principal,
  board: string,
  now: number,
) {
  assertPrincipal(p);
  if (p.grant_id) {
    const row = get<{ board: string }>(
      db,
      "SELECT board FROM worker_grants WHERE id=? AND revoked=0 AND expires>?",
      p.grant_id,
      now,
    );
    if (!row) throw unauthenticated();
    if (row.board === board) return "worker";
  } else {
    const row = get<{ role: string }>(
      db,
      "SELECT role FROM members WHERE board=? AND employee=?",
      board,
      p.employee_id!,
    );
    if (row) return row.role;
  }
  throw missing("board not found");
}

// Authorize inside the dispatch transaction, including when replaying a saved outcome.
export function authorize(
  db: DatabaseSync,
  p: Principal,
  op: string,
  q: Request,
  now: number,
): string {
  assertPrincipal(p);
  let board = q.board_id || "";
  const creating = op === "board-save" && !board;
  if (durable(op) && q.request_id) {
    const prev = get<{ board: string; actor: string | null }>(
      db,
      "SELECT r.board,a.actor FROM request_boards r LEFT JOIN receipt_actors a USING(id) WHERE r.id=?",
      q.request_id,
    );
    if (prev) {
      const actor = p.grant_id
        ? "grant:" + p.grant_id
        : "employee:" + p.employee_id;
      if (prev.actor !== actor) throw denied();
      if (creating) board = prev.board;
      // Deletion also deletes the membership. Only its original author can replay the ack.
      if (
        p.employee_id &&
        op === "board-delete" &&
        board === prev.board &&
        get(
          db,
          "SELECT 1 FROM global_outcomes WHERE id=? AND board=? AND op='board-delete' AND code=0",
          q.request_id,
          board,
        )
      )
        return "";
    }
  }
  if (p.employee_id && (op === "boards" || (creating && !board))) return "";
  const role = boardRole(db, p, board, now);
  if (role === "worker") {
    if (op === "claim" && !q.expected) return role;
    if (
      [
        "renew",
        "activity",
        "agent-find",
        "agent-show",
        "release",
        "fail",
        "finish",
      ].includes(op)
    ) {
      if (
        !get(
          db,
          "SELECT 1 FROM worker_claims WHERE board=? AND claim=? AND grant_id=?",
          board,
          q.claim_id || "",
          p.grant_id!,
        )
      )
        throw missing("unknown claim for this worker");
      return role;
    }
  } else {
    if (
      [
        "board",
        "find",
        "show",
        "active-runs",
        "viewer-find",
        "stage-counts",
        "viewer-stage-counts",
        "viewer-show",
        "viewer-active-runs",
      ].includes(op)
    )
      return role;
    if (
      (role === "editor" || role === "owner") &&
      [
        "board-save",
        "create",
        "create-batch",
        "ticket-page",
        "edit",
        "stop",
        "resume",
        "changes",
      ].includes(op)
    )
      return role;
    if (
      role === "owner" &&
      [
        "board-delete",
        "members",
        "member-set",
        "worker-grants",
        "worker-grant",
        "worker-revoke",
      ].includes(op)
    )
      return role;
  }
  throw denied();
}

export const publicBoard = (board: Board): Board => ({
  ...board,
  stages: board.stages.filter((s) => !s.confidential),
});

export function memberBoards(db: DatabaseSync, p: Principal, q: Request) {
  return all<{ body: Uint8Array; role: string }>(
    db,
    "SELECT r.body,m.role FROM members m JOIN registry r ON m.board=r.id WHERE m.employee=? ORDER BY r.rowid LIMIT ? OFFSET ?",
    p.employee_id!,
    limit(q.limit),
    q.offset || 0,
  ).map(({ body, role }) => {
    const board = decode<Board>(body);
    return role === "reader" ? publicBoard(board) : board;
  });
}

export function addOwner(db: DatabaseSync, board: string, employee: string) {
  db.exec("INSERT OR IGNORE INTO hosted_instance(active) VALUES(1)");
  run(
    db,
    "INSERT INTO members(board,employee,role) VALUES(?,?,'owner')",
    board,
    employee,
  );
}

export function manageAccess(
  db: DatabaseSync,
  p: Principal,
  op: string,
  q: Request,
  now: number,
): unknown {
  const board = q.board_id!;
  switch (op) {
    case "members":
      return all<Member>(
        db,
        "SELECT employee AS employee_id,role FROM members WHERE board=? ORDER BY employee",
        board,
      );
    case "member-set": {
      const id = q.employee_id;
      if (!id || id !== id.trim() || Buffer.byteLength(id) > 512)
        throw bad("a stable employee ID is required");
      if (id === p.employee_id)
        throw bad("the board owner cannot be removed or demoted");
      if (!q.role)
        run(db, "DELETE FROM members WHERE board=? AND employee=?", board, id);
      else if (q.role === "reader" || q.role === "editor")
        run(
          db,
          "INSERT INTO members(board,employee,role) VALUES(?,?,?) ON CONFLICT(board,employee) DO UPDATE SET role=excluded.role",
          board,
          id,
          q.role,
        );
      else throw bad("role must be reader, editor, or empty to remove");
      return {};
    }
    case "worker-grant": {
      const expires = now + 30 * 24 * 60 * 60 * 1e6;
      const grant: IssuedGrant = {
        id: newId(),
        board_id: board,
        issuer: p.employee_id!,
        expires_at: iso(expires),
        revoked: false,
        secret: "kb1_" + newId() + newId(),
      };
      run(
        db,
        "INSERT INTO worker_grants(id,board,issuer,secret_hash,expires) VALUES(?,?,?,?,?)",
        grant.id,
        board,
        grant.issuer,
        sha256(grant.secret),
        expires,
      );
      return grant;
    }
    case "worker-grants":
      return all<{
        id: string;
        issuer: string;
        expires: number;
        revoked: number;
      }>(
        db,
        "SELECT id,issuer,expires,revoked FROM worker_grants WHERE board=? ORDER BY rowid DESC",
        board,
      ).map(({ id, issuer, expires, revoked }) => ({
        id,
        board_id: board,
        issuer,
        expires_at: iso(expires),
        revoked: !!revoked,
      }));
    case "worker-revoke":
      if (
        !run(
          db,
          "UPDATE worker_grants SET revoked=1 WHERE board=? AND id=?",
          board,
          q.grant_id || "",
        ).changes
      )
        throw missing("worker grant not found");
      return {};
    default:
      throw denied();
  }
}
