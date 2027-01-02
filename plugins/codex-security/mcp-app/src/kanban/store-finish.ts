import {
  KanbanError,
  newId,
  type FinishResult,
  type Stage,
  type Ticket,
} from "./types.ts";
import type { DecodedRequest as Query } from "./store-request.ts";
import { getLease, inactive } from "./store-claims.ts";
import {
  loadTicket,
  loadBoard,
  uniqueDeps,
  validateFiles,
  publicTicket,
  filterPublicRefs,
  currentState,
  validateProposal,
  saveRevision,
  replaceDeps,
  checkCycle,
} from "./store-model.ts";
import { bad, conflict, run, type Transaction } from "./store-sql.ts";

/** Runs entirely inside the dispatch savepoint, including links, children and lease closure. */
export function finish(
  tx: Transaction,
  q: Query,
  clock: () => number,
): FinishResult {
  const { db, now } = tx;
  const c = getLease(db, q);
  if (c.state !== "active") throw inactive(db, c);
  const t = loadTicket(db, c.board, c.ticket);
  if (t.revision !== q.expected || t.revision !== c.revision)
    throw conflict(t.revision, "ticket revision changed");
  const current = loadBoard(db, c.board);
  const pinned = new Map(
    loadBoard(db, c.board, c.definition).stages.map((s) => [s.name, s]),
  );
  const stages = new Map(current.stages.map((s) => [s.name, s]));
  function destination(name: string): Stage {
    const was = pinned.get(name),
      is = stages.get(name);
    if (!was)
      throw bad(`unknown stage ${JSON.stringify(name)} in claimed definition`);
    if (
      !is ||
      !!was.final !== !!is.final ||
      !!was.confidential !== !!is.confidential
    )
      throw conflict(
        t.revision,
        "stage removed or final/confidential role changed: " + name,
      );
    return is;
  }
  const stage = destination(q.stage);
  if (stage.final && q.dependencies.length)
    throw bad("closing Finish cannot set next dependencies");
  if (!q.text.trim()) throw bad("Finish report required");
  validateFiles(tx, q.files);

  // Allocate all IDs up front so siblings can refer forward in the batch.
  const ids = new Map<string, string>();
  for (const { ref = "" } of q.prepared) {
    if (!ref.startsWith("@") || ref.length < 2 || ref === "@self")
      throw bad("invalid prepared reference " + JSON.stringify(ref));
    if (ids.has(ref))
      throw bad("duplicate prepared reference " + JSON.stringify(ref));
    ids.set(ref, newId());
  }
  function resolve(ref: string) {
    if (ref === "@self") return t.id;
    if (ref.startsWith("@")) {
      if (!ids.has(ref))
        throw bad("unresolved reference " + JSON.stringify(ref));
      return ids.get(ref)!;
    }
    // A known ID cannot be used to discover or subscribe to a private result.
    if (ref !== t.id && !publicTicket(db, c.board, ref))
      throw bad("unknown ticket reference " + JSON.stringify(ref));
    return ref;
  }
  function resolveDeps(refs?: string[]) {
    if (!refs?.length) return undefined;
    const deps = refs.map(resolve);
    uniqueDeps(deps);
    return deps;
  }

  const changed = q.prepared.map((p) => {
    const st = destination(p.stage);
    validateProposal(tx, p, current);
    const child: Ticket = {
      ...p,
      ref: undefined,
      dependencies: resolveDeps(p.dependencies),
      id: ids.get(p.ref!)!,
      board_id: t.board_id,
      revision: 1,
      parent: t.id,
      closed: !!st.final,
      confidential: st.confidential || t.confidential,
      status: "",
    };
    saveRevision(db, child, now, "child-created");
    return child;
  });
  t.revision++;
  (t.reports ??= []).push({
    revision: t.revision,
    text: q.text,
    files: q.files.length ? q.files : undefined,
  });
  t.stage = stage.name;
  t.confidential ||= stage.confidential;
  t.closed = !!stage.final;
  t.failures = undefined;
  if (!t.closed) t.dependencies = resolveDeps(q.dependencies);
  const created = Object.fromEntries(ids);
  saveRevision(db, t, now, "finish", created);
  changed.push(t);
  const grants = new Set(ids.values());
  for (const v of changed) replaceDeps(db, v, grants);
  for (const v of changed) if (!v.closed) checkCycle(db, v.id);

  for (const link of q.links) {
    if (link.revision) throw bad("link revision is read-only");
    if (!link.kind.trim()) throw bad("link kind required");
    const source = ["", "@self", t.id].includes(link.source)
      ? t.id
      : ids.get(link.source);
    if (!source)
      throw bad("link source must be this ticket or a prepared reference");
    run(
      db,
      "INSERT OR IGNORE INTO links(source,kind,target,revision) VALUES(?,?,?,?)",
      source,
      link.kind,
      resolve(link.target),
      source === t.id ? t.revision : 1,
    );
  }
  // Validation can read large files or traverse a large graph. The worker
  // must still own the lease at the publication decision.
  if (
    !run(
      db,
      "UPDATE claims SET state='finished' WHERE id=? AND state='active' AND deadline>?",
      c.id,
      clock(),
    ).changes
  )
    throw new KanbanError(
      409,
      "claim expired before publication",
      c.revision,
      "expired",
    );
  return { ticket: filterPublicRefs(db, currentState(db, t)), created };
}
