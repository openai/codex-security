import type { DatabaseSync, SQLInputValue } from "node:sqlite";
import type {
  Activity,
  Changes,
  Detail,
  Link,
  Ticket,
  TicketLabel,
} from "./types.ts";
import type { DecodedRequest as Query } from "./store-request.ts";
import {
  currentState,
  filterPublicRefs,
  loadBoard,
  loadTicket,
  publicTicket,
} from "./store-model.ts";
import { getLease, inactive, boardProtected } from "./store-claims.ts";
import { holdDiagnostic } from "./hold-diagnostic.ts";
import {
  all,
  bad,
  decode,
  get,
  iso,
  limit,
  missing,
  strings,
  zeroTime,
} from "./store-sql.ts";

export function find(db: DatabaseSync, q: Query, restricted = false): Ticket[] {
  loadBoard(db, q.board_id);
  if (q.offset < 0) throw bad("negative offset");
  // Cards deliberately leave out reports, assignments, files and dependencies.
  let sql =
    "SELECT t.id,t.board AS board_id,t.revision,t.stage,t.title,t.closed,t.hold,t.failures,t.parent,t.confidential FROM tickets t";
  if (q.search)
    sql += " JOIN revisions r ON r.ticket=t.id AND r.revision=t.revision";
  if (q.board_order)
    sql += " LEFT JOIN claims c ON c.ticket=t.id AND c.state='active'";
  sql += " WHERE t.board=?";
  const args: SQLInputValue[] = [q.board_id];
  if (restricted) sql += " AND t.confidential=0";
  if (q.stage) {
    sql += " AND t.stage=?";
    args.push(q.stage);
  }
  if (q.search) {
    sql +=
      " AND (instr(lower(t.title),lower(?))>0 OR instr(t.id,?)>0 OR instr(lower(json_extract(r.body,'$.assignment')),lower(?))>0)";
    args.push(q.search, q.search, q.search);
  }
  sql += " ORDER BY ";
  if (q.board_order)
    sql += `(c.started IS NOT NULL) DESC,max(coalesce(c.started,0),
    coalesce((SELECT max(at) FROM changes WHERE ticket=t.id),0),
    coalesce((SELECT max(at) FROM activity WHERE ticket=t.id),0)) DESC, `;
  sql += "t.rowid DESC LIMIT ? OFFSET ?";
  args.push(limit(q.limit), q.offset);
  type Card = Pick<
    Ticket,
    "id" | "board_id" | "revision" | "stage" | "title"
  > & {
    closed: number;
    confidential: number;
    failures: number;
    hold: string;
    parent: string;
  };
  return all<Card>(db, sql, ...args).map((r) => {
    const t = currentState(db, {
      ...r,
      assignment: "",
      status: "",
      started: zeroTime,
      closed: !!r.closed,
      confidential: r.confidential ? true : undefined,
      failures: r.failures || undefined,
      hold: r.hold || undefined,
      parent: r.parent || undefined,
    });
    return restricted ? filterPublicRefs(db, t) : t;
  });
}

function relations(db: DatabaseSync, q: Query, d: Detail, restricted: boolean) {
  const t = d.ticket;
  const expanded = q.detail_part === "relationships";
  const n = limit(q.limit),
    take = expanded ? n + 1 : n;
  // Older revisions only see the children they had already published.
  const children = q.revision
    ? strings(
        db,
        `SELECT child.value FROM changes c,json_each(c.created) child
      WHERE c.ticket=? AND c.kind='finish' AND c.revision<=?
      ${restricted ? "AND EXISTS(SELECT 1 FROM tickets p WHERE p.id=child.value AND p.confidential=0)" : ""}
      ORDER BY c.revision,child.key LIMIT ? OFFSET ?`,
        t.id,
        t.revision,
        take,
        q.offset,
      )
    : strings(
        db,
        `SELECT id FROM tickets WHERE parent=? ${restricted ? "AND confidential=0" : ""}
      ORDER BY rowid LIMIT ? OFFSET ?`,
        t.id,
        take,
        q.offset,
      );
  const links = all<Link>(
    db,
    `SELECT source,kind,target${expanded ? ",revision" : ""} FROM links
    WHERE ((source=? AND revision<=?) OR (target=? AND source<>?))
    ${restricted ? "AND NOT EXISTS(SELECT 1 FROM tickets p WHERE p.id=CASE WHEN links.source=? THEN links.target ELSE links.source END AND p.confidential=1)" : ""}
    ORDER BY rowid LIMIT ? OFFSET ?`,
    t.id,
    t.revision,
    t.id,
    t.id,
    ...(restricted ? [t.id] : []),
    take,
    q.offset,
  );
  if (children.length) d.children = children.slice(0, n);
  if (links.length) d.links = links.slice(0, n);
  if (!expanded) return;

  const dependents = q.revision
    ? []
    : strings(
        db,
        `SELECT dep.ticket FROM dependencies dep CROSS JOIN tickets t ON t.id=dep.ticket
    WHERE dep.needs=? AND t.board=? ${restricted ? "AND t.confidential=0" : ""}
    ORDER BY dep.ticket LIMIT ? OFFSET ?`,
        t.id,
        t.board_id,
        take,
        q.offset,
      );
  if (dependents.length) d.dependents = dependents.slice(0, n);
  if (
    (t.dependencies?.length ?? 0) - q.offset > n ||
    [children, links, dependents].some((v) => v.length > n)
  )
    d.more_relations = true;

  const peerIds = [
    ...(t.dependencies?.slice(q.offset, q.offset + n) ?? []),
    ...(d.children ?? []),
    ...(d.dependents ?? []),
    t.id,
  ];
  if (t.parent && !q.offset) peerIds.push(t.parent);
  for (const link of d.links ?? [])
    peerIds.push(link.source === t.id ? link.target : link.source);
  const labels = all<TicketLabel & { id: string }>(
    db,
    `SELECT t.id,t.title,t.stage,substr(json_extract(r.body,'$.assignment'),1,1600) AS briefing
    FROM (SELECT DISTINCT value FROM json_each(?)) peer CROSS JOIN tickets t ON t.id=peer.value
    JOIN revisions r ON r.ticket=t.id AND r.revision=1 WHERE t.board=?
    ${restricted ? "AND (t.confidential=0 OR t.id=?)" : ""}`,
    JSON.stringify(peerIds),
    t.board_id,
    ...(restricted ? [t.id] : []),
  );
  for (const { id, ...label } of labels) {
    if (id === t.id) d.focus_briefing = label.briefing || undefined;
    else
      (d.peers ??= Object.create(null) as Record<string, TicketLabel>)[id] =
        label;
  }
}

function ticketActivity(db: DatabaseSync, q: Query): Activity[] {
  const event = q.detail_part === "event";
  // Listing event headers should never load process-log bodies.
  const rows = all<Omit<Activity, "at"> & { at: number }>(
    db,
    `SELECT ${q.detail_part ? "id" : "''"} AS id,claim AS claim_id,
    kind,${q.detail_part === "activity" ? "''" : "body"} AS text,at FROM activity WHERE ticket=?
    ${event ? "AND id=?" : "ORDER BY rowid DESC LIMIT ? OFFSET ?"}`,
    q.ticket_id,
    ...(event ? [q.activity_id] : [limit(q.limit), q.offset]),
  );
  if (event && !rows.length) throw missing("activity not found");
  return rows.map((r) => ({
    ...r,
    at: iso(r.at),
    id: r.id || undefined,
    claim_id: r.claim_id || undefined,
  }));
}

/** Restricted reads require a public ticket unless the lease already established ownership. */
export function detail(
  db: DatabaseSync,
  q: Query,
  restricted = false,
  ownTicket = false,
): Detail {
  if (restricted && !ownTicket && !publicTicket(db, q.board_id, q.ticket_id))
    throw missing("ticket not found");
  let t = loadTicket(db, q.board_id, q.ticket_id, q.revision);
  t = q.revision
    ? { ...t, status: t.closed ? "Closed" : "Historical" }
    : currentState(db, t);
  const d: Detail = { ticket: restricted ? filterPublicRefs(db, t) : t };
  if (q.offset < 0) throw bad("negative offset");
  if (!q.revision && t.hold === "Needs attention")
    d.hold_diagnostic = holdDiagnostic(db, t.id);
  switch (q.detail_part) {
    case "ticket":
      return d;
    case "relationships":
      relations(db, q, d, restricted);
      return d;
    case "":
      relations(db, q, d, restricted);
      if (restricted) return d;
      break;
    case "activity":
    case "event":
      if (restricted) throw missing("activity not found");
      break;
    default:
      throw bad("unknown ticket detail part");
  }
  const activity = ticketActivity(db, q);
  if (activity.length) d.activity = activity;
  return d;
}

export function agentRead(
  db: DatabaseSync,
  op: "agent-find" | "agent-show",
  q: Query,
) {
  const c = getLease(db, q);
  if (c.state !== "active") throw inactive(db, c);
  const restricted = boardProtected(db, c.board);
  if (op === "agent-find") return find(db, q, restricted);
  return detail(
    db,
    { ...q, ticket_id: q.search, revision: 0 },
    restricted,
    q.search === c.ticket,
  );
}

// Parse RFC3339 without losing sub-millisecond precision to Date.parse.
function nanos(value: string) {
  const digits = /\.(\d+)/.exec(value)?.[1] ?? "";
  const seconds = Date.parse(value.replace(/\.\d+/, ""));
  return (
    BigInt(seconds) * 1_000_000n + BigInt(digits.padEnd(9, "0").slice(0, 9))
  );
}
const zeroNanos = nanos(zeroTime);
const ceilMicros = (ns: bigint) => ns / 1000n + (ns % 1000n > 0n ? 1n : 0n);

export function changesPage(db: DatabaseSync, q: Query): Changes {
  loadBoard(db, q.board_id);
  const from = nanos(q.from),
    to = nanos(q.to);
  if (
    q.cursor < 0 ||
    q.upper < 0 ||
    (from !== zeroNanos && to !== zeroNanos && from > to)
  )
    throw bad("invalid change interval or cursor");
  const upper =
    q.upper ||
    get<{ seq: number }>(
      db,
      "SELECT coalesce(max(seq),0) AS seq FROM changes WHERE board=?",
      q.board_id,
    )!.seq;
  let sql =
    "SELECT seq AS cursor,at,kind,ticket AS ticket_id,revision,created FROM changes WHERE board=? AND seq>? AND seq<=?";
  const args: SQLInputValue[] = [q.board_id, q.cursor, upper];
  if (from !== zeroNanos) {
    sql += " AND at>=?";
    args.push(ceilMicros(from));
  }
  if (to !== zeroNanos) {
    sql += " AND at<?";
    args.push(ceilMicros(to));
  }
  const n = limit(q.limit);
  type Row = {
    cursor: number;
    at: number;
    kind: string;
    ticket_id: string;
    revision: number;
    created: Uint8Array | null;
  };
  const rows = all<Row>(db, sql + " ORDER BY seq LIMIT ?", ...args, n + 1);
  const items = rows.slice(0, n).map((r) => ({
    ...r,
    at: iso(r.at),
    ticket_id: r.ticket_id || undefined,
    revision: r.revision || undefined,
    created: r.created?.length
      ? decode<Record<string, string>>(r.created)
      : undefined,
  }));
  return { upper, next: rows.length > n ? items[n - 1].cursor : upper, items };
}

// Authors need full current revisions for reconciliation. Keyset paging leaves
// offset and card-only semantics of the interactive board's Find unchanged.
export function ticketPage(db: DatabaseSync, q: Query) {
  const board = q.board_id;
  loadBoard(db, board);
  // Keep the rowid range scan. A board-prefixed index can sort the whole board on each page.
  const high = get<{ n: number }>(
    db,
    "SELECT IFNULL(MAX(rowid),0) n FROM tickets NOT INDEXED WHERE board=?",
    board,
  )!.n;
  const upper = q.upper || high;
  if (q.cursor < 0 || upper < q.cursor || upper > high)
    throw bad("invalid ticket cursor");
  const rows = db
    .prepare(
      `SELECT t.rowid AS position,t.confidential,r.body
   FROM tickets t NOT INDEXED JOIN revisions r ON r.ticket=t.id AND r.revision=t.revision
   WHERE t.rowid>? AND t.rowid<=? AND t.board=? ORDER BY t.rowid LIMIT ?`,
    )
    .iterate(q.cursor, upper, board, limit(q.limit));
  const tickets: Ticket[] = [];
  let next = upper,
    bytes = 0;
  for (const row of rows) {
    const { body, confidential, position } = row as {
      body: Uint8Array;
      confidential: number;
      position: number;
    };
    tickets.push({
      ...decode<Ticket>(body),
      confidential: confidential ? true : undefined,
    });
    next = position;
    // Cut the page between whole tickets so a few huge reports don't make
    // every client buffer the maximum number of rows times the largest row.
    if ((bytes += body.byteLength) >= 4 * 1024 * 1024) break;
  }
  return { tickets, next, upper };
}

export function stageCounts(
  db: DatabaseSync,
  board: string,
  restricted: boolean,
) {
  loadBoard(db, board);
  return all<{ stage: string; total: number }>(
    db,
    "SELECT stage,count(*) AS total FROM tickets WHERE board=?" +
      (restricted ? " AND confidential=0" : "") +
      " GROUP BY stage",
    board,
  );
}
