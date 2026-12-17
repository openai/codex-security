import {
  chmodSync,
  closeSync,
  copyFileSync,
  mkdtempSync,
  rmSync,
  fchmodSync,
  mkdirSync,
  openSync,
  statSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import * as sqlite from "node:sqlite";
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
  // Node 22.13 accepts string paths only. Preserve non-UTF-8 POSIX
  // filenames on newer runtimes that accept native filename bytes.
  const filename =
    Buffer.isBuffer(input) && input.toString() === path ? path : input;
  const db = new sqlite.DatabaseSync(filename, { readOnly: true });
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
    if (typeof sqlite.backup === "function") {
      await sqlite.backup(db, output);
    } else {
      // Node 22.13 predates sqlite.backup. VACUUM INTO also sees committed
      // WAL frames. Finish the snapshot before touching an existing output.
      const directory = mkdtempSync(join(dirname(output), ".snapshot-"));
      try {
        const temporary = join(directory, "snapshot.db");
        db.prepare("VACUUM INTO ?").run(temporary);
        copyFileSync(temporary, output);
      } finally {
        rmSync(directory, { recursive: true, force: true });
      }
    }
    chmodSync(output, 0o600);
  } finally {
    db.close();
  }
}
