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

// A restart or remount can give the same volume a new device number. Save the
// number only when no creation time can tell a replacement checkout apart.
function stamp(info?: BigIntStats, detail: string | bigint = "") {
  if (!info) return;
  const { dev, ino, birthtimeNs } = info;
  return [birthtimeNs ? "" : dev, ino, birthtimeNs, detail].join(":");
}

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
  return {
    identity: hash(
      "sha256",
      JSON.stringify([path, stamp(directory), stamp(git, pointer)]),
    ),
    // Device numbers are stable while an import is being confirmed.
    devices: [directory.dev, git?.dev, config?.dev],
    gitfileCtime: git?.isFile() ? git.ctimeNs : undefined,
    config: stamp(config, config?.ctimeNs),
    // A rename changes ctime even when restoring the original file.
    configKey: stamp(config, `${config?.mtimeNs}:${config?.size}`) ?? "",
  };
}

// Absolute path keys carry no proof of ownership. Older previews even
// associated them with the first checkout to reimport. Never use such an
// association for a read, including offline history and publication receipts.
export function findingRepository(
  db: DatabaseSync,
  path: string,
  access: "history" | "publication",
) {
  const selected = checkout(path);
  // A missing directory can be the gap between two renames. Offline
  // readback must never authorize publication or a receipt write.
  if (!selected && access === "publication") return null;
  const bindings = db
    .prepare(
      `SELECT identity, repository, pending_config FROM external_finding_checkouts
       WHERE path = ? AND repository = 'checkout:' || identity`,
    )
    .all(path);
  if (!selected) {
    if (bindings.length > 1 || bindings[0]?.pending_config != null)
      throw new Error(
        "Restore the selected checkout to read its import history.",
      );
    return bindings[0] ? String(bindings[0].repository) : null;
  }
  const match = bindings.find((row) => row.identity === selected.identity);
  if (
    !match ||
    (match.pending_config != null &&
      !String(match.pending_config).startsWith(selected.configKey + "/"))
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
  const repository = "checkout:" + selected.identity;
  // A prior writer must never release a concurrent writer's config pin.
  const pin = selected.configKey + "/" + randomUUID();
  const check = () => {
    if (!isDeepStrictEqual(selected, checkout(path)))
      throw new Error(
        "The checkout changed while confirming the local import.",
      );
  };
  let authorizing = false;
  let result: T;
  let denied: unknown;
  try {
    result = transaction(db, "BEGIN IMMEDIATE", () => {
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
        .run(
          path,
          selected.identity,
          repository,
          pin,
          selected.configKey + "/*",
        );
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
      return stored;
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
    ).run(repository, pin);
  return result;
}
