import { hash, randomUUID } from "node:crypto";
import {
  constants,
  lstatSync,
  readFileSync,
  statSync,
  type BigIntStats,
} from "node:fs";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { requireSqlite } from "../sqlite";
import { enclosingCheckouts } from "./git-generation";
import { transaction, type SyncValue } from "./transaction";

function checkout(path: string) {
  const directory = statSync(path, { bigint: true, throwIfNoEntry: false });
  if (!directory?.isDirectory()) return;
  const root = enclosingCheckouts(path).next().value;
  const marker = root && join(root, ".git");
  const git = marker ? lstatSync(marker, { bigint: true }) : undefined;
  // Restoring the same gitfile changes ctime. Bind history to its contents
  // and use ctime only to catch changes during confirmation.
  const pointer =
    marker && git?.isFile()
      ? hash(
          "sha256",
          readFileSync(marker, {
            flag:
              constants.O_RDONLY |
              (constants.O_NOFOLLOW ?? 0) |
              (constants.O_NONBLOCK ?? 0),
          }),
        )
      : undefined;
  // Configuration edits during confirmation invalidate approval. Ordinary
  // later edits (e.g. adding a mirror) must not orphan a checkout's history.
  const config =
    marker && git?.isDirectory()
      ? statSync(join(marker, "config"), {
          bigint: true,
          throwIfNoEntry: false,
        })
      : undefined;
  function key(includeDevice: boolean) {
    // A remount can change the device number. Keep it in new keys only
    // when there is no creation time to distinguish a reused inode.
    function stamp(info?: BigIntStats, detail = "") {
      if (!info) return;
      const { dev, ino, birthtimeNs } = info;
      const device = includeDevice || birthtimeNs <= 0n ? dev : "";
      return [device, ino, birthtimeNs, detail].join(":");
    }
    return {
      identity: hash(
        "sha256",
        JSON.stringify([path, stamp(directory), stamp(git, pointer)]),
      ),
      // A rename changes ctime even when restoring the original file.
      configKey: stamp(config, `${config?.mtimeNs}:${config?.size}`) ?? "",
    };
  }
  return {
    current: key(false),
    // Also compare devices throughout confirmation, even for new imports.
    deviceBound: key(true),
    gitfileCtime: git?.isFile() ? git.ctimeNs : undefined,
    configCtime: config?.ctimeNs,
  };
}

// Absolute path keys carry no proof of ownership. Older previews even
// associated them with the first checkout to reimport. Never use such an
// association for a read, including offline history and publication receipts.
const checkoutBindings = `SELECT identity, repository, pending_config
  FROM external_finding_checkouts
  WHERE path = ? AND repository = 'checkout:' || identity`;

// Finding IDs include the repository key. Prefer the key that survives
// remounts even if an earlier device number returns. Check the config pin
// only after choosing the history so a mismatch cannot trigger a fallback.
function importBinding(
  db: DatabaseSync,
  path: string,
  { current, deviceBound }: NonNullable<ReturnType<typeof checkout>>,
) {
  const match = db
    .prepare(
      `${checkoutBindings} AND identity IN (?, ?)
       ORDER BY identity = ? DESC LIMIT 1`,
    )
    .get(path, current.identity, deviceBound.identity, current.identity);
  const key =
    current.identity === deviceBound.identity ||
    match?.identity === deviceBound.identity
      ? deviceBound
      : current;
  return { ...key, match };
}

export function findingRepository(
  db: DatabaseSync,
  path: string,
  access: "history" | "publication",
) {
  const selected = checkout(path);
  // A missing directory can be the gap between two renames. Offline
  // readback must never authorize publication or a receipt write.
  if (!selected && access === "publication") return null;
  if (!selected) {
    const rows = db.prepare(`${checkoutBindings} LIMIT 2`).all(path);
    if (rows.length > 1 || rows[0]?.pending_config != null)
      throw new Error(
        "Restore the selected checkout to read its import history.",
      );
    return rows[0] ? String(rows[0].repository) : null;
  }
  const { configKey, match } = importBinding(db, path, selected);
  if (
    !match ||
    (match.pending_config != null &&
      !String(match.pending_config).startsWith(configKey + "/"))
  )
    return null;
  return String(match.repository);
}

// SQLite and the filesystem have no shared lock. Pin the write to the
// original checkout even if the path is replaced inside or after COMMIT.
export function importTransaction<T extends SyncValue>(
  db: DatabaseSync,
  path: string,
  write: (repository: string) => T,
  confirm?: () => SyncValue,
) {
  const selected = checkout(path);
  if (!selected)
    throw new Error("Restore the selected checkout before importing findings.");
  const check = () => {
    if (!isDeepStrictEqual(selected, checkout(path)))
      throw new Error(
        "The checkout changed while confirming the local import.",
      );
  };
  let authorizing = false;
  let result: { stored: T; repository: string; pin: string };
  let denied: unknown;
  try {
    result = transaction(db, "BEGIN IMMEDIATE", () => {
      const { identity, configKey } = importBinding(db, path, selected);
      const repository = "checkout:" + identity;
      // A prior writer must never release a concurrent writer's config pin.
      const pin = configKey + "/" + randomUUID();
      // A fresh import gets its own IDs. Replace a preview's path-valued
      // binding only, leaving every legacy report, import and receipt intact.
      // Keep the config pin through the native commit, including on runtimes
      // without an authorizer. Never replace another configuration's pin.
      const bound = db
        .prepare(
          `INSERT INTO external_finding_checkouts(path, identity, repository, pending_config)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(path, identity) DO UPDATE SET
           repository = excluded.repository, pending_config = excluded.pending_config
         WHERE repository = path OR
           (repository = excluded.repository AND
             (pending_config IS NULL OR pending_config GLOB ?))`,
        )
        .run(path, identity, repository, pin, configKey + "/*");
      if (!bound.changes)
        throw new Error(
          "Restore the checkout configuration to recover the interrupted import.",
        );
      const stored = write(repository);
      check();
      confirm?.();
      check();
      // Where supported, veto a replacement at SQLite's own authorization
      // of COMMIT. The durable binding also protects older Node runtimes.
      if (typeof db.setAuthorizer === "function") {
        const { SQLITE_TRANSACTION, SQLITE_OK, SQLITE_DENY } =
          requireSqlite().constants;
        db.setAuthorizer((op, verb) => {
          if (op === SQLITE_TRANSACTION && verb === "COMMIT") {
            try {
              check();
            } catch (error) {
              denied = error;
              return SQLITE_DENY;
            }
          }
          return SQLITE_OK;
        });
        authorizing = true;
      }
      return { stored, repository, pin };
    });
  } catch (error) {
    throw denied ?? error;
  } finally {
    if (authorizing) db.setAuthorizer(null);
  }
  // Only relax the temporary config pin after observing the same checkout
  // on both sides of COMMIT. Never remove the physical checkout binding.
  if (isDeepStrictEqual(selected, checkout(path)))
    db.prepare(
      "UPDATE external_finding_checkouts SET pending_config = NULL WHERE repository = ? AND pending_config = ?",
    ).run(result.repository, result.pin);
  return result.stored;
}
