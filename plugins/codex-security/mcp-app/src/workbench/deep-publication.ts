import type { DatabaseSync } from "node:sqlite";
import { DeepStateUnavailable, type failDeepScan } from "./deep-coordinator";
import { prepareDeepDeadline } from "./deep-deadline";
import type { finishDeepScan } from "./deep-finish";
import { prepareRetention, publishAfterStop } from "./scan-retention";
import { transaction } from "./transaction";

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
    // Persist the cause with the staged manifest. A concurrent writer or
    // unreadable draft must not leave the failed run appearing active.
    plan.transition();
    return async () => {
      await publishAfterStop(db, scanId, async () => {
        const publish = await prepareRetention(db, scanId, {
          outcome: plan.outcome,
          message: plan.cause,
          completedAt: plan.now,
        });
        if (!publish)
          throw new Error(
            "Saved scan results could not be published or verified.",
          );
        await publish();
      });
      return transaction(db, "BEGIN", read);
    };
  }
  const version = () => db.prepare("PRAGMA data_version").get()!.data_version;
  const before = version();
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
      if (version() !== before) throw new DeepStateUnavailable();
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
