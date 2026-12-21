import type { DatabaseSync } from "node:sqlite";
import { addOwner } from "./hosted.ts";
import {
  KanbanError,
  newId,
  type Board,
  type File,
  type Proposal,
  type Stage,
  type Ticket,
} from "./types.ts";
import type { DecodedRequest as Query } from "./store-request.ts";
import {
  get,
  run,
  strings,
  encode,
  decode,
  iso,
  zeroTime,
  bad,
  missing,
  conflict,
  type Transaction,
} from "./store-sql.ts";

export type SavedBoard = Board & { id: string; revision: number };
type Body = { body: Uint8Array };

export function change(
  db: DatabaseSync,
  board: string,
  ticket: string,
  revision: number,
  now: number,
  kind: string,
  created?: Record<string, string>,
) {
  run(
    db,
    "INSERT INTO changes(board,ticket,revision,at,kind,created) VALUES(?,?,?,?,?,?)",
    board,
    ticket,
    revision,
    now,
    kind,
    created && Object.keys(created).length ? encode(created) : null,
  );
}

export function loadBoard(
  db: DatabaseSync,
  id: string,
  revision = 0,
): SavedBoard {
  const row = get<Body>(
    db,
    `SELECT d.body FROM boards b JOIN definitions d
    ON d.board=b.id AND d.revision=CASE WHEN ?=0 THEN b.revision ELSE ? END WHERE b.id=?`,
    revision,
    revision,
    id,
  );
  if (!row) throw missing("board or board revision not found");
  return decode(row.body);
}

function validateDefinition(b: Board, tokenless: boolean) {
  const stages = new Map<string, Stage>();
  if (!b.name.trim() || !b.stages.length)
    throw bad("board name and stages required");
  for (const stage of b.stages) {
    if (tokenless && stage.confidential)
      throw new KanbanError(
        403,
        "set KANBAN_TOKEN on the server before enabling confidential stages",
      );
    if (!stage.name.trim() || (!stage.final && !stage.prompt?.trim()))
      throw bad(
        "each stage requires a name and each working stage requires a prompt",
      );
    if (stages.has(stage.name))
      throw bad(`duplicate stage ${JSON.stringify(stage.name)}`);
    stages.set(stage.name, stage);
  }
  return stages;
}

export function saveBoard(
  tx: Transaction,
  q: Pick<Query, "name" | "board_id" | "expected" | "hasStages"> & {
    board: Board;
  },
  id: string,
): SavedBoard {
  const { db, now, principal, tokenless } = tx;
  if (q.name && (!q.board_id || q.expected < 1))
    throw bad("renaming requires a board ID and expected revision");
  const old = q.board_id ? loadBoard(db, q.board_id) : undefined;
  const rev = old?.revision ?? 0;
  if (
    q.name &&
    (q.board.id ||
      q.board.revision ||
      q.board.name ||
      q.board.prompt ||
      q.hasStages)
  )
    throw bad("choose a new name or a board definition, not both");
  const definition = old && q.name ? { ...old, name: q.name.trim() } : q.board;
  const b: SavedBoard = { ...definition, id, revision: rev + 1 };
  const stages = validateDefinition(b, tokenless);
  if (q.expected !== rev) throw conflict(rev, "board revision changed");
  if (old) {
    for (const name of strings(
      db,
      "SELECT DISTINCT stage FROM tickets WHERE board=? AND closed=0",
      id,
    ))
      if (!stages.has(name) || stages.get(name)!.final)
        throw conflict(rev, "open tickets still occupy stage " + name);
    run(db, "UPDATE boards SET revision=? WHERE id=?", b.revision, id);
  } else run(db, "INSERT INTO boards(id,revision) VALUES(?,?)", id, b.revision);
  const formerlyPrivate = new Set(
    old?.stages.filter((s) => s.confidential).map((s) => s.name),
  );
  for (const st of b.stages) {
    if (!st.confidential || formerlyPrivate.has(st.name)) continue;
    if (
      old &&
      get(
        db,
        "SELECT 1 FROM claims WHERE board=? AND state='active' LIMIT 1",
        id,
      )
    )
      throw conflict(
        rev,
        "stop or drain active claims before enabling a confidential column",
      );
    run(db, "INSERT OR IGNORE INTO protected_boards(board) VALUES(?)", id);
    run(
      db,
      "INSERT OR IGNORE INTO main.retained_protected_files(present) VALUES(1)",
    );
    run(
      db,
      "UPDATE tickets SET confidential=1 WHERE board=? AND stage=? AND confidential=0",
      id,
      st.name,
    );
  }
  const body = encode(b);
  run(
    db,
    "INSERT INTO definitions(board,revision,body) VALUES(?,?,?)",
    id,
    b.revision,
    body,
  );
  run(
    db,
    "INSERT INTO main.registry(id,body) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body",
    id,
    body,
  );
  if (principal && !old) addOwner(db, id, principal.employee_id!);
  change(db, id, "", b.revision, now, "board-save");
  return b;
}

export function loadTemplate(db: DatabaseSync, name: string): Board {
  if (!name.trim()) throw bad("template name required");
  const row = get<Body>(
    db,
    "SELECT body FROM main.templates WHERE name=?",
    name.trim(),
  );
  if (!row) throw missing("template not found");
  return decode(row.body);
}

export function saveTemplate({ db, tokenless }: Transaction, q: Query): Board {
  const name = q.template.trim();
  if (!name) throw bad("template name required");
  let b: Board = q.board;
  if (q.board_id) {
    if (b.name || b.prompt || q.hasStages)
      throw bad("choose a board ID or a definition, not both");
    b = loadBoard(db, q.board_id);
    if (q.expected && q.expected !== b.revision)
      throw conflict(b.revision!, "board revision changed");
  } else if (q.expected) throw bad("expected revision requires a source board");
  b = { name, prompt: b.prompt, stages: b.stages };
  validateDefinition(b, tokenless);
  if (
    !run(
      db,
      "INSERT INTO main.templates(name,body) VALUES(?,?) ON CONFLICT(name) DO NOTHING",
      name,
      encode(b),
    ).changes
  )
    throw conflict(0, "template name already exists");
  return b;
}

export function loadTicket(
  db: DatabaseSync,
  board: string,
  id: string,
  rev = 0,
): Ticket {
  const row = get<Body & { confidential: number }>(
    db,
    `SELECT r.body,t.confidential FROM tickets t
    JOIN revisions r ON r.ticket=t.id AND r.revision=CASE WHEN ?=0 THEN t.revision ELSE ? END
    WHERE t.board=? AND t.id=?`,
    rev,
    rev,
    board,
    id,
  );
  if (!row) throw missing("ticket or ticket revision not found");
  // Historical revisions of a now-private ticket are private too.
  return {
    ...decode<Ticket>(row.body),
    confidential: row.confidential ? true : undefined,
  };
}

export function saveRevision(
  db: DatabaseSync,
  t: Ticket,
  now: number,
  kind: string,
  created?: Record<string, string>,
) {
  const body = encode({
    ...t,
    status: "",
    claim_id: undefined,
    worker: undefined,
    started: zeroTime,
  });
  run(
    db,
    `INSERT INTO tickets(id,board,revision,stage,title,closed,hold,failures,parent,confidential)
    VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,
    stage=excluded.stage,title=excluded.title,closed=excluded.closed,hold=excluded.hold,
    failures=excluded.failures,confidential=MAX(tickets.confidential,excluded.confidential)`,
    t.id,
    t.board_id,
    t.revision,
    t.stage,
    t.title,
    Number(t.closed),
    t.hold ?? "",
    t.failures ?? 0,
    t.parent ?? "",
    t.confidential ? 1 : 0,
  );
  run(
    db,
    "INSERT INTO revisions(ticket,revision,body) VALUES(?,?,?)",
    t.id,
    t.revision,
    body,
  );
  change(db, t.board_id, t.id, t.revision, now, kind, created);
}

export function dependsOnOpen(db: DatabaseSync, id: string) {
  return !!get(
    db,
    "SELECT 1 FROM dependencies d JOIN tickets n ON n.id=d.needs WHERE d.ticket=? AND n.closed=0 LIMIT 1",
    id,
  );
}
export function currentState(db: DatabaseSync, t: Ticket): Ticket {
  if (t.closed || t.hold)
    return { ...t, status: t.closed ? "Closed" : t.hold! };
  const claim = get<{ id: string; worker: string; started: number }>(
    db,
    "SELECT id,worker,started FROM claims WHERE ticket=? AND state='active'",
    t.id,
  );
  if (claim)
    return {
      ...t,
      status: "Claimed",
      claim_id: claim.id,
      worker: claim.worker,
      started: iso(claim.started),
    };
  return { ...t, status: dependsOnOpen(db, t.id) ? "Waiting" : "Ready" };
}

export function replaceDeps(
  db: DatabaseSync,
  t: Ticket,
  grants: ReadonlySet<string>,
) {
  run(db, "DELETE FROM dependencies WHERE ticket=?", t.id);
  for (const id of t.dependencies ?? []) {
    if (
      !get(db, "SELECT 1 FROM tickets WHERE board=? AND id=?", t.board_id, id)
    )
      throw bad(`unknown dependency ${JSON.stringify(id)} on this board`);
    if (!t.closed)
      run(
        db,
        "INSERT INTO dependencies(ticket,needs,deliver_private) VALUES(?,?,?)",
        t.id,
        id,
        Number(grants.has(id)),
      );
  }
}
export function checkCycle(db: DatabaseSync, id: string) {
  if (
    get(
      db,
      `WITH RECURSIVE reachable(id) AS (SELECT needs FROM dependencies WHERE ticket=? UNION
    SELECT d.needs FROM dependencies d JOIN reachable r ON d.ticket=r.id)
    SELECT 1 FROM reachable WHERE id=? LIMIT 1`,
      id,
      id,
    )
  )
    throw bad("dependency cycle at ticket " + id);
}

export function validateFiles(tx: Transaction, files: File[] = []) {
  const names = new Set<string>();
  for (const f of files) {
    if (
      !f.name ||
      f.name === "." ||
      f.name === ".." ||
      /[/\\\0]/.test(f.name) ||
      names.has(f.name)
    )
      throw bad("unsafe or duplicate file name " + JSON.stringify(f.name));
    names.add(f.name);
    if (!tx.hasFile(f.digest))
      throw bad("missing file " + JSON.stringify(f.digest));
  }
}
export function uniqueDeps(ids: string[] = []) {
  const seen = new Set<string>();
  for (const id of ids) {
    if (!id || seen.has(id))
      throw bad("empty or duplicate dependency " + JSON.stringify(id));
    seen.add(id);
  }
}
export function validateProposal(tx: Transaction, p: Proposal, b: Board) {
  if (!p.title.trim() || !p.assignment.trim())
    throw bad("ticket title and assignment required");
  const st = b.stages.find((s) => s.name === p.stage);
  if (!st) throw bad("unknown stage " + JSON.stringify(p.stage));
  uniqueDeps(p.dependencies);
  validateFiles(tx, p.files);
  return st;
}

export function resumeTicket(
  db: DatabaseSync,
  t: Ticket,
  now: number,
  kind: string,
): Ticket {
  if (!t.hold) throw conflict(t.revision, "ticket is not held");
  const resumed = {
    ...t,
    hold: undefined,
    failures: undefined,
    revision: t.revision + 1,
  };
  saveRevision(db, resumed, now, kind);
  return resumed;
}

export function writeTicket(
  tx: Transaction,
  op: "create" | "edit" | "resume",
  q: Query,
) {
  const { db, now } = tx,
    b = loadBoard(db, q.board_id);
  const old = op === "create" ? undefined : loadTicket(db, b.id, q.ticket_id);
  if (old) {
    if (old.revision !== q.expected)
      throw conflict(old.revision, "ticket revision changed");
    if (old.closed) throw conflict(old.revision, "ticket is closed");
    if (
      get(db, "SELECT 1 FROM claims WHERE ticket=? AND state='active'", old.id)
    )
      throw conflict(old.revision, "ticket has a live claim");
    if (op === "resume")
      return currentState(db, resumeTicket(db, old, now, op));
  }
  const p = q.ticket;
  if (p.ref) throw bad("local references belong to prepared tickets");
  const st = validateProposal(tx, p, b);
  // An edit only grants newly added edges. Existing untrusted edges stay untrusted.
  const grants = new Set(p.dependencies);
  if (old) {
    for (const id of old.dependencies ?? []) grants.delete(id);
    for (const id of strings(
      db,
      "SELECT needs FROM dependencies WHERE ticket=? AND deliver_private=1",
      old.id,
    ))
      grants.add(id);
  }
  const t: Ticket = {
    ...p,
    id: old?.id ?? newId(),
    board_id: b.id,
    revision: (old?.revision ?? 0) + 1,
    confidential: old?.confidential || st.confidential,
    closed: !!st.final,
    hold: st.final ? undefined : old?.hold,
    failures: old?.failures,
    parent: old?.parent,
    reports: old?.reports,
    status: "",
    started: zeroTime,
  };
  saveRevision(db, t, now, op);
  replaceDeps(db, t, grants);
  checkCycle(db, t.id);
  if (!old)
    run(
      db,
      `INSERT INTO activity(id,ticket,claim,at,kind,body) VALUES(?,?,'',?,'verification-skipped','Human-created ticket. Model verification skipped.')`,
      newId(),
      t.id,
      now,
    );
  return currentState(db, t);
}

export function deleteBoard(db: DatabaseSync, q: Query) {
  if (!q.board_id || q.expected < 1 || !q.name)
    throw bad("board ID, expected revision, and exact board name required");
  const b = loadBoard(db, q.board_id);
  if (b.revision !== q.expected)
    throw conflict(b.revision, "board revision changed");
  if (b.name !== q.name)
    throw bad("confirmation must exactly match the board name");
  if (
    get(
      db,
      "SELECT 1 FROM claims WHERE board=? AND state='active' LIMIT 1",
      b.id,
    )
  )
    throw conflict(
      b.revision,
      "stop or drain active claims before deleting this board",
    );
  run(
    db,
    "INSERT OR IGNORE INTO main.retained_protected_files(present) SELECT 1 FROM protected_boards WHERE board=?",
    b.id,
  );
  // This shard contains exactly one board, verified against the registry on open.
  for (const table of [
    "links",
    "dependencies",
    "activity",
    "revisions",
    "claims",
    "tickets",
    "changes",
    "definitions",
    "protected_boards",
    "boards",
  ])
    db.exec("DELETE FROM boarddb." + table);
  const gone = encode(missing("board deleted"));
  run(
    db,
    `INSERT INTO main.global_outcomes(id,op,digest,code,body,board)
    SELECT id,op,digest,404,?,? FROM outcomes`,
    gone,
    b.id,
  );
  run(
    db,
    "UPDATE main.global_outcomes SET code=404,body=? WHERE board=?",
    gone,
    b.id,
  );
  run(db, "DELETE FROM main.registry WHERE id=?", b.id);
}

export function publicTicket(db: DatabaseSync, board: string, id: string) {
  return !!get(
    db,
    "SELECT 1 FROM tickets WHERE board=? AND id=? AND confidential=0",
    board,
    id,
  );
}

export function filterPublicRefs(db: DatabaseSync, t: Ticket): Ticket {
  // Keep the short dependency list first so SQLite looks up tickets by ID.
  // A reordered join can scan the entire board for each claim.
  const deps = t.dependencies?.length
    ? strings(
        db,
        `SELECT t.id FROM json_each(?) dep CROSS JOIN tickets t ON t.id=dep.value
    WHERE t.board=? AND t.confidential=0 ORDER BY dep.key`,
        JSON.stringify(t.dependencies),
        t.board_id,
      )
    : [];
  return {
    ...t,
    claim_id: undefined,
    worker: undefined,
    started: zeroTime,
    parent:
      t.parent && publicTicket(db, t.board_id, t.parent) ? t.parent : undefined,
    dependencies: deps.length ? deps : undefined,
  };
}
