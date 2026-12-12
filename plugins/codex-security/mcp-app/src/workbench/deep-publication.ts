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
  pluginRoot?: string,
) {
  const version = () => db.prepare("PRAGMA data_version").get()!.data_version;
  const before = version();
  const verify = () => {
    if (version() !== before) throw new DeepStateUnavailable();
  };
  return async () => {
    if (plan.kind === "stopped") {
      // The worker can fail while writing a result. Record that cause first
      // so even unreadable evidence cannot leave the run appearing active.
      transaction(db, "BEGIN IMMEDIATE", () => {
        verify();
        plan.transition();
      });
      await publishAfterStop(db, scanId, async () => {
        const publish = await prepareRetention(db, scanId, {
          outcome: plan.outcome,
          message: plan.cause,
          completedAt: plan.now,
          pluginRoot,
        });
        if (!publish)
          throw new Error(
            "Saved scan results could not be published or verified.",
          );
        await publish();
      });
    } else {
      const publish = await prepareDeepDeadline(
        db,
        scanId,
        plan.now,
        plan.preserveReduction,
        pluginRoot,
        plan.allowEmpty,
      ).catch(() => undefined);
      if (!publish) throw new DeepStateUnavailable();
      db.exec("BEGIN IMMEDIATE");
      try {
        verify();
        // The unsealed checkpoint and coordinator success are one operation.
        await publish(() => {
          plan.transition();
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
    }
    return transaction(db, "BEGIN", read);
  };
}
