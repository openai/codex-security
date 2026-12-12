import type { DatabaseSync } from "node:sqlite";
import { DeepRequiresPython, type failDeepScan } from "./deep-coordinator";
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
    if (version() !== before) throw new DeepRequiresPython();
  };
  return async () => {
    if (plan.kind === "stopped") {
      const publish = await prepareRetention(db, scanId, {
        outcome: plan.outcome,
        message: plan.cause,
        completedAt: plan.now,
        pluginRoot,
      }).catch(() => undefined);
      if (!publish) throw new DeepRequiresPython();
      transaction(db, "BEGIN IMMEDIATE", () => {
        verify();
        plan.transition();
      });
      // A failed projection must not undo the terminal failure.
      await publishAfterStop(db, scanId, publish);
    } else {
      const publish = await prepareDeepDeadline(
        db,
        scanId,
        plan.now,
        plan.preserveReduction,
        pluginRoot,
      ).catch(() => undefined);
      if (!publish) throw new DeepRequiresPython();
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
