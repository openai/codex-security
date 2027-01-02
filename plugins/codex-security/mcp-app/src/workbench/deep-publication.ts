import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { completionScan } from "./completion-binding";
import { DeepStateUnavailable, type failDeepScan } from "./deep-coordinator";
import { prepareDeepDeadline } from "./deep-deadline";
import type { finishDeepScan } from "./deep-finish";
import { scanOwner } from "./scan-owner";
import { prepareRetention, publishAfterStop } from "./scan-retention";
import { transaction, type SyncValue } from "./transaction";

export type DeepPublication = NonNullable<
  ReturnType<typeof finishDeepScan> | ReturnType<typeof failDeepScan>
>;

// Keep the completion lock across preparation, but release SQLite while
// reading potentially large worker drafts. Recheck the snapshot before writes.
export function deferPublication<T extends SyncValue>(
  db: DatabaseSync,
  scanId: string,
  plan: DeepPublication,
  read: () => T,
) {
  if (plan.kind === "stopped") {
    return async () => {
      await publishAfterStop(db, scanId, async () => {
        const publish = await prepareRetention(db, scanId, plan);
        if (!publish)
          throw new Error(
            "Saved scan results could not be published or verified.",
          );
        await publish();
      });
      return transaction(db, "BEGIN", read);
    };
  }
  // Other scans can commit progress while we read the drafts. Recheck only
  // this scan's binding, ownership, coordinator lease and worker inputs.
  const snapshot = () => ({
    parent: completionScan(db, scanId),
    owner: scanOwner(db, scanId),
    run: read(),
  });
  const before = snapshot();
  return async () => {
    const publish = await prepareDeepDeadline(
      db,
      before.parent,
      plan.now,
      plan.preserveReduction,
      plan.allowEmpty,
    ).catch(() => undefined);
    if (!publish) throw new DeepStateUnavailable();
    db.exec("BEGIN IMMEDIATE");
    try {
      if (!isDeepStrictEqual(before, snapshot()))
        throw new DeepStateUnavailable();
      // The unsealed checkpoint and coordinator success are one operation.
      await publish((verifyOutputs) => {
        plan.transition();
        verifyOutputs();
        db.exec("COMMIT");
      });
    } catch (error) {
      try {
        db.exec("ROLLBACK");
      } catch {
        /* SQLite may already have rolled back. */
      }
      throw error;
    }
    return transaction(db, "BEGIN", read);
  };
}
