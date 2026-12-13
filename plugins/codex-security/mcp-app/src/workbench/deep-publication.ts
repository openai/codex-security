import type { DatabaseSync } from "node:sqlite";
import { DeepStateUnavailable, type failDeepScan } from "./deep-coordinator";
import { prepareDeepDeadline } from "./deep-deadline";
import type { finishDeepScan } from "./deep-finish";
import { prepareRetention, publishAfterStop } from "./scan-retention";
import { dataVersion, transaction } from "./transaction";

export type DeepPublication = NonNullable<
  ReturnType<typeof finishDeepScan> | ReturnType<typeof failDeepScan>
>;

// Keep the completion lock across preparation, but release SQLite while
// reading potentially large worker drafts. Recheck the snapshot before writes.
export function deferPublication<T>(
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
  const before = dataVersion(db);
  return async () => {
    const publish = await prepareDeepDeadline(
      db,
      scanId,
      plan.now,
      plan.preserveReduction,
      plan.allowEmpty,
    ).catch(() => undefined);
    if (!publish) throw new DeepStateUnavailable();
    db.exec("BEGIN IMMEDIATE");
    try {
      if (dataVersion(db) !== before) throw new DeepStateUnavailable();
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
