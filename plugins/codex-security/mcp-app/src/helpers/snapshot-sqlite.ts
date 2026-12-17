import { chmodSync, closeSync, fchmodSync, openSync, statSync } from "node:fs";
import { dirname } from "node:path";
import { requireSqlite } from "../sqlite";
import {
  environmentValue,
  fsPath,
  mkdir,
  resolvedPathText,
  resolvedStoragePath,
} from "./helper-files";
import { expandHome } from "./resolve-security-md";
import { sqliteFilename } from "../windows-path";

// Keep non-UTF-8 POSIX filenames as native bytes to avoid substituting U+FFFD.
function filename(path: string) {
  return path.isWellFormed() ? sqliteFilename(path) : fsPath(path);
}

export async function snapshotSqlite(source: string, destination: string) {
  const sqlite = requireSqlite("backup");
  const home = environmentValue("HOME");
  // Resolve links before ".." and give SQLite absolute names, even for a
  // literal file named ":memory:". The output's parents may not exist yet.
  const input = filename(resolvedPathText(expandHome(source, home)));
  const path = resolvedStoragePath(expandHome(destination, home), "snapshot");
  const output = filename(path);
  const from = statSync(input, { bigint: true });
  const to = statSync(output, { bigint: true, throwIfNoEntry: false });
  if (from.dev === to?.dev && from.ino === to.ino)
    throw new Error(
      "Destination must not be the same file as source: " + destination,
    );
  if (typeof output !== "string" && process.versions.node.startsWith("22."))
    throw new Error("Use a UTF-8 destination path on Node.js 22.");

  const db = new sqlite.DatabaseSync(input, { readOnly: true });
  try {
    if (!to) {
      mkdir(dirname(path));
      const fd = openSync(output, "wx", 0o600);
      try {
        fchmodSync(fd, 0o600);
      } finally {
        closeSync(fd);
      }
    }
    await sqlite.backup(db, output);
    chmodSync(output, 0o600);
  } finally {
    db.close();
  }
}
