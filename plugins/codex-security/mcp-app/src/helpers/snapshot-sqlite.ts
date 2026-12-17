import {
  chmodSync,
  closeSync,
  fchmodSync,
  mkdirSync,
  openSync,
  rmSync,
  statSync,
} from "node:fs";
import { dirname } from "node:path";
import { requireSqlite } from "../sqlite";
import { fsPath, resolvedPathText } from "./helper-files";
import { encodePosixPath } from "./posix-path";
import { expandHome } from "./resolve-security-md";
import { sqliteFilename } from "../windows-path";

// Keep non-UTF-8 POSIX filenames as native bytes to avoid substituting U+FFFD.
function filename(path: string) {
  if (process.platform === "win32") return sqliteFilename(path);
  return path.isWellFormed() ? path : encodePosixPath(path);
}

export async function snapshotSqlite(source: string, destination: string) {
  const sqlite = requireSqlite();
  // Resolve links before ".." and give SQLite absolute names, even for a
  // literal file named ":memory:". The output's parents may not exist yet.
  const input = filename(
    resolvedPathText(expandHome(source, process.env.HOME)),
  );
  const path = resolvedPathText(
    expandHome(destination, process.env.HOME),
    false,
  );
  const output = filename(path);
  const from = statSync(input, { bigint: true });
  const to = statSync(output, { bigint: true, throwIfNoEntry: false });
  if (from.dev === to?.dev && from.ino === to.ino)
    throw new Error(
      "Destination must not be the same file as source: " + destination,
    );
  const backup = sqlite.backup;
  if (!backup && to)
    throw new Error(
      "Replacing an existing snapshot requires sqlite.backup. Choose a new destination.",
    );
  // Node 22 has sqlite.backup but only accepts string destinations. Reject
  // unsupported names before creating the output file or its parents.
  if (
    typeof output !== "string" &&
    (!backup || process.versions.node.startsWith("22."))
  )
    throw new Error("This Node.js runtime requires a UTF-8 destination path.");

  const db = new sqlite.DatabaseSync(input, { readOnly: true });
  try {
    mkdirSync(fsPath(dirname(path)), { recursive: true });
    if (!to) {
      const fd = openSync(output, "wx", 0o600);
      try {
        fchmodSync(fd, 0o600);
      } finally {
        closeSync(fd);
      }
    }
    if (backup) {
      await backup(db, output);
      chmodSync(output, 0o600);
    } else {
      // On Node 22.13, VACUUM INTO reads committed WAL frames. Only use a
      // fresh destination so an existing database's WAL cannot shadow it.
      try {
        db.prepare("VACUUM INTO ?").run(output);
      } catch (error) {
        rmSync(output, { force: true });
        throw error;
      }
    }
  } finally {
    db.close();
  }
}
