import { isDeepStrictEqual } from "node:util";
import type { BoardConnection } from "../index.ts";
import { loadPlan } from "./board-plan.ts";
import type { Inventory, Coverage, Plan } from "./contracts.ts";

/** Keep only the last reconciled report in a scan host. Pagination need not
 * unpack the whole commit again. Never retain a source snapshot or treat a
 * cursor as a credential. Use one instance per coordinator/data directory. */
export class CoverageCache {
  #last?: { report: Coverage; reauthorize: Inventory["reauthorize"] };

  save(inv: Inventory, report: Coverage) {
    if (!isDeepStrictEqual(inv.plan, report.plan))
      throw Error("Cannot cache results for a different plan.");
    this.#last = { report, reauthorize: inv.reauthorize };
  }

  async lookup(
    c: BoardConnection,
    boardId: string,
    plan: Plan,
    checkRead: (p: string) => void,
    signal?: AbortSignal,
  ) {
    const hit = this.#last;
    if (
      !hit ||
      hit.report.boardId !== boardId ||
      !isDeepStrictEqual(hit.report.plan, plan)
    )
      return;
    if (!(await hit.reauthorize(checkRead, signal))) return;
    if (!isDeepStrictEqual(await loadPlan(c, boardId, signal), plan)) return;
    const { upper } = await c.call(
      "changes",
      { board_id: boardId, limit: 1 },
      signal,
    );
    return upper === hit.report.cursor ? hit.report : undefined;
  }
}
