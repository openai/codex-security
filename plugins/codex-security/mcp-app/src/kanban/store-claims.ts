import type { DatabaseSync } from "node:sqlite";
import type { DecodedRequest as Query } from "./store-request.ts";
import {
  KanbanError,
  newId,
  type Claim,
  type EmptyClaim,
  type Ticket,
  type RunProgress,
  type ActiveRun,
} from "./types.ts";
import {
  currentState,
  filterPublicRefs,
  loadBoard,
  loadTicket,
  resumeTicket,
  saveRevision,
} from "./store-model.ts";
import {
  get,
  all,
  run,
  strings,
  iso,
  encode,
  decode,
  zeroTime,
  bad,
  missing,
  conflict,
  type Transaction,
} from "./store-sql.ts";

export interface LeaseRecord {
  id: string;
  board: string;
  ticket: string;
  revision: number;
  definition: number;
  worker: string;
  started: number;
  deadline: number;
  state: string;
  filter_ticket: string;
  filter_stage: string;
  expected: number;
}
// A targeted resume and its lease share a revision. Replays must match the
// original held revision even though the claim advanced the ticket.
export const selectLease = `SELECT c.*, coalesce((SELECT x.revision-1 FROM changes x WHERE x.ticket=c.ticket
  AND x.revision=c.revision AND x.kind='resume-claim'),0) AS expected FROM claims c `;

export function getLease(
  db: DatabaseSync,
  q: Pick<Query, "claim_id" | "board_id" | "ticket_id">,
  allowUnknownTicket = false,
) {
  const c = get<LeaseRecord>(
    db,
    selectLease + "WHERE id=? AND board=?",
    q.claim_id,
    q.board_id,
  );
  if (!c || (c.ticket !== q.ticket_id && !(allowUnknownTicket && !q.ticket_id)))
    throw missing("unknown claim for ticket on board");
  return c;
}
export function inactive(db: DatabaseSync, c: LeaseRecord) {
  const { revision } = get<{ revision: number }>(
    db,
    "SELECT revision FROM tickets WHERE id=?",
    c.ticket,
  )!;
  return new KanbanError(409, "claim is " + c.state, revision, c.state);
}
export function boardProtected(db: DatabaseSync, id: string) {
  return !!get(db, "SELECT 1 FROM protected_boards WHERE board=?", id);
}
export function expire(db: DatabaseSync, now: number) {
  const records = all<LeaseRecord>(
    db,
    selectLease + "WHERE state='active' AND deadline<=?",
    now,
  );
  for (const c of records)
    endClaim(db, c, "expired", "claim deadline reached", now);
}
function emptyTicket(): Ticket {
  return {
    id: "",
    board_id: "",
    title: "",
    assignment: "",
    stage: "",
    revision: 0,
    closed: false,
    status: "",
    started: zeroTime,
  };
}
function emptyClaim(deadline = zeroTime, isolated = false): EmptyClaim {
  return {
    id: "",
    board: { name: "", stages: null },
    ticket: emptyTicket(),
    deadline,
    isolated: isolated || undefined,
  };
}

// Only the closing output crosses a confidential dependency. An operator
// moving an old ticket to a final stage does not publish that ticket's inputs.
export function privateOutput(t: Ticket): Ticket {
  const out = {
    ...emptyTicket(),
    id: t.id,
    revision: t.revision,
    closed: true,
    confidential: true,
  };
  const last = t.reports?.at(-1);
  if (last?.revision === t.revision) out.reports = [last];
  else if (!last && !t.parent && t.revision === 1) out.files = t.files;
  return out;
}

export function claim(tx: Transaction, q: Query): Claim | EmptyClaim {
  const { db, now, lease, principal } = tx;
  if (!q.worker.trim()) throw bad("worker name required");
  if (q.expected < 0 || (q.expected > 0 && !q.ticket_id))
    throw bad(
      "claiming a held revision requires a ticket ID and a positive expected revision",
    );
  let b = loadBoard(db, q.board_id);
  const isolated = boardProtected(db, b.id);
  if (isolated && !q.isolated)
    throw new KanbanError(
      412,
      "this board requires an isolated worker for every claim",
    );
  const id = q.request_id || newId();
  let c = get<LeaseRecord>(db, selectLease + "WHERE id=?", id);
  if (c) {
    if (
      principal?.grant_id &&
      !get(
        db,
        "SELECT 1 FROM worker_claims WHERE board=? AND claim=? AND grant_id=?",
        b.id,
        id,
        principal.grant_id,
      )
    )
      throw missing("unknown claim for this worker");
    if (
      c.board !== b.id ||
      c.worker !== q.worker ||
      c.filter_ticket !== q.ticket_id ||
      c.filter_stage !== q.stage ||
      c.expected !== q.expected
    )
      throw conflict(c.revision, "claim request no longer available");
    if (c.state !== "active") throw inactive(db, c);
    b = loadBoard(db, b.id, c.definition);
  } else {
    if (q.expected) {
      const t = loadTicket(db, b.id, q.ticket_id);
      if (t.revision !== q.expected)
        throw conflict(t.revision, "ticket revision changed");
      if (t.closed || t.hold !== "Needs attention")
        throw conflict(t.revision, "ticket must need attention");
      resumeTicket(db, t, now, "resume-claim");
    }
    let sql = `SELECT t.id AS ticket,t.revision FROM tickets t WHERE t.board=? AND t.closed=0 AND t.hold=''
      AND NOT EXISTS(SELECT 1 FROM claims c WHERE c.ticket=t.id AND c.state='active')
      AND NOT EXISTS(SELECT 1 FROM dependencies d JOIN tickets pre ON pre.id=d.needs WHERE d.ticket=t.id AND pre.closed=0)`;
    const args = [b.id];
    if (q.ticket_id) {
      sql += " AND t.id=?";
      args.push(q.ticket_id);
    }
    if (q.stage) {
      sql += " AND t.stage=?";
      args.push(q.stage);
    }
    const ready = get<{ ticket: string; revision: number }>(
      db,
      sql + " ORDER BY t.rowid LIMIT 1",
      ...args,
    );
    if (!ready) {
      if (q.expected)
        throw conflict(
          q.expected,
          "ticket has an active claim, open dependencies, or a different stage",
        );
      return emptyClaim(zeroTime, isolated);
    }
    c = {
      ...ready,
      id,
      board: b.id,
      worker: q.worker,
      definition: b.revision,
      started: now,
      deadline: now + lease,
      state: "active",
      filter_ticket: q.ticket_id,
      filter_stage: q.stage,
      expected: q.expected,
    };
    run(
      db,
      `INSERT INTO claims(id,board,ticket,revision,definition,worker,started,deadline,state,filter_ticket,filter_stage)
      VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
      id,
      b.id,
      c.ticket,
      c.revision,
      c.definition,
      c.worker,
      now,
      c.deadline,
      c.state,
      q.ticket_id,
      q.stage,
    );
    if (principal?.grant_id)
      run(
        db,
        "INSERT INTO main.worker_claims(board,claim,grant_id) VALUES(?,?,?)",
        b.id,
        id,
        principal.grant_id,
      );
  }

  let t = loadTicket(db, b.id, c.ticket, c.revision);
  const inputs: Ticket[] = [];
  const readable =
    isolated && t.dependencies?.length
      ? new Set(
          strings(
            db,
            `SELECT d.needs FROM dependencies d
    JOIN tickets p ON p.id=d.needs WHERE d.ticket=? AND (p.confidential=0 OR d.deliver_private=1)`,
            t.id,
          ),
        )
      : undefined;
  for (const id of t.dependencies ?? []) {
    if (readable && !readable.has(id)) continue;
    let input = loadTicket(db, b.id, id);
    if (input.confidential) {
      input = privateOutput(input);
      if (!t.confidential) {
        // Hide logs, reports and all further attempts before delivery.
        run(db, "UPDATE tickets SET confidential=1 WHERE id=?", t.id);
        t.confidential = true;
      }
    } else if (isolated) input = filterPublicRefs(db, input);
    inputs.push({ ...input, status: "Closed" });
  }
  t = currentState(db, t);
  return {
    id,
    board: b,
    ticket: isolated ? filterPublicRefs(db, t) : t,
    deadline: iso(c.deadline),
    inputs: inputs.length ? inputs : undefined,
    isolated: isolated || undefined,
  };
}

const events = new Set([
  "",
  "process started",
  "session started",
  "turn started",
  "turn completed",
  "command started",
  "command completed",
  "tool started",
  "tool completed",
  "message",
  "reasoning",
  "work resumed",
]);

function progressSample(p: RunProgress | undefined, ageMicros: number) {
  if (!p || p.idle_ms < 0) return null;
  switch (p.phase) {
    case "setup":
    case "publishing":
    case "working":
      if (p.event || p.idle_ms) return null;
      break;
    case "generating":
    case "verifying":
      if (!events.has(p.event ?? "")) return null;
      break;
    default:
      return null;
  }
  return encode({
    ...p,
    idle_ms: Math.min(p.idle_ms, Math.max(0, Math.trunc(ageMicros / 1000))),
  });
}

export function manageClaim(
  { db, now, lease }: Transaction,
  op: "stop" | "renew" | "fail" | "release",
  q: Query,
) {
  // A cancelled worker may know only its claim request ID after a lost reply.
  const c = getLease(db, q, op === "release");
  if (c.state !== "active") {
    if (op === "release" && c.state === "released") return {};
    if (op === "fail" && c.state === "failed-" + q.kind) return {};
    throw inactive(db, c);
  }
  if (op === "renew") {
    const deadline = now + lease;
    run(
      db,
      "UPDATE claims SET deadline=?,checked_in=?,progress=? WHERE id=?",
      deadline,
      now,
      progressSample(q.progress, now - c.started),
      c.id,
    );
    return emptyClaim(iso(deadline));
  }
  if (op === "release") {
    endClaim(db, c, "released", q.text, now);
    return {};
  }
  if (op === "fail") {
    if (!["execution", "verifier", "review"].includes(q.kind))
      throw bad("failure kind must be execution, verifier or review");
    endClaim(db, c, "failed-" + q.kind, q.text, now);
    return {};
  }
  return endClaim(db, c, "stopped", q.text, now);
}

export function endClaim(
  db: DatabaseSync,
  c: Pick<LeaseRecord, "board" | "ticket" | "id"> & { expected?: number },
  state: string,
  reason: string,
  now: number,
) {
  const t = loadTicket(db, c.board, c.ticket);
  switch (state) {
    case "released":
    case "restored":
      break; // Moving a collection does not charge a worker failure.
    case "stopped":
      t.hold = "Stopped";
      break;
    case "failed-verifier":
    case "failed-review":
      t.hold = "Needs attention";
      break;
    default:
      t.failures = (t.failures ?? 0) + 1;
      if (c.expected || t.failures >= 2) t.hold = "Needs attention";
  }
  t.revision++;
  run(db, "UPDATE claims SET state=? WHERE id=?", state, c.id);
  saveRevision(db, t, now, state);
  run(
    db,
    "INSERT INTO activity(id,ticket,claim,at,kind,body) VALUES(?,?,?,?,?,?)",
    newId(),
    c.ticket,
    c.id,
    now,
    state,
    reason,
  );
  return currentState(db, t);
}

export function recordActivity({ db, now }: Transaction, q: Query) {
  if (!q.request_id || !q.kind)
    throw bad("activity requires request_id and kind");
  getLease(db, q);
  const result = run(
    db,
    "INSERT OR IGNORE INTO activity(id,ticket,claim,at,kind,body) VALUES(?,?,?,?,?,?)",
    q.request_id,
    q.ticket_id,
    q.claim_id,
    now,
    q.kind,
    q.text,
  );
  if (
    !result.changes &&
    !get(
      db,
      "SELECT 1 FROM activity WHERE id=? AND ticket=? AND claim=? AND kind=? AND body=?",
      q.request_id,
      q.ticket_id,
      q.claim_id,
      q.kind,
      q.text,
    )
  )
    throw conflict(0, "activity ID already used for different content");
  return {};
}

export function activeRuns(
  db: DatabaseSync,
  board: string,
  ordinaryOnly: boolean,
): ActiveRun[] {
  type Row = Omit<ActiveRun, "checked_in" | "progress"> & {
    at: number;
    progress: Uint8Array | null;
  };
  if (!get(db, "SELECT 1 FROM boards WHERE id=?", board))
    throw missing("board not found");
  const rows = all<Row>(
    db,
    `SELECT c.ticket AS ticket_id,t.title,t.stage,c.worker,coalesce(c.checked_in,c.started) AS at,c.progress
    FROM claims c JOIN tickets t ON t.id=c.ticket WHERE c.board=? AND c.state='active'
    ${ordinaryOnly ? "AND t.confidential=0" : ""} ORDER BY c.worker,c.ticket`,
    board,
  );
  const workers = new Map<string, string>();
  return rows.map(({ at, progress, ...row }) => {
    if (ordinaryOnly) {
      if (!workers.has(row.worker))
        workers.set(row.worker, "Worker " + (workers.size + 1));
      row.worker = workers.get(row.worker)!;
    }
    return {
      ...row,
      checked_in: iso(at),
      progress: progress ? decode<RunProgress>(progress) : undefined,
    };
  });
}
