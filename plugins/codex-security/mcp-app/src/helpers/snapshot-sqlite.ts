import {
  chmodSync,
  closeSync,
  fchmodSync,
  mkdirSync,
  openSync,
  statSync,
} from "node:fs";
import { dirname, resolve } from "node:path";
import { DatabaseSync, backup } from "node:sqlite";
import { expandHome } from "./resolve-security-md";
import { encodePosixPath } from "./posix-path";
import { sqliteFilename } from "../windows-path";

// Open the database through SQLite so committed WAL frames are included.
// Replace the contents in place to preserve aliases to an existing snapshot.
export async function snapshotSqlite(source: string, destination: string) {
  const path = expandHome(source, process.env.HOME);
  const input =
    process.platform === "win32" ? sqliteFilename(path) : encodePosixPath(path);
  const output = sqliteFilename(
    resolve(expandHome(destination, process.env.HOME)),
  );
  const from = statSync(input, { bigint: true });
  const to = statSync(output, { bigint: true, throwIfNoEntry: false });
  if (from.dev === to?.dev && from.ino === to.ino)
    throw new Error(
      "Destination must not be the same file as source: " + destination,
    );
  const db = new DatabaseSync(input, { readOnly: true });
  try {
    mkdirSync(dirname(output), { recursive: true });
    if (!to) {
      const fd = openSync(output, "a", 0o600);
      try {
        fchmodSync(fd, 0o600);
      } finally {
        closeSync(fd);
      }
    }
    await backup(db, output);
    chmodSync(output, 0o600);
  } finally {
    db.close();
  }
}
