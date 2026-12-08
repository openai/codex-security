import { randomUUID } from "node:crypto";
import { constants, fstatSync, readSync } from "node:fs";
import { lstat, mkdir, open, rename, rm } from "node:fs/promises";
import { json } from "node:stream/consumers";
import {
  tryAcquireScanFileLock,
  requirePrivateOutputDirectory,
  requireTrustedOutputAncestor,
  requireTrustedRolloutArtifacts,
} from "./runtime.js";
import {
  mergeRolloutPublication,
  ROLLOUT_PUBLISH_BUSY,
  type ByteRange,
  type Publication,
} from "./rollout-session-index.js";

// Load the runtime in the SDK directory before entering the scan output.
// Relative writes stay rooted here even after an archive reuses the old path.
const expected = fstatSync(3, { bigint: true });
process.chdir(process.argv[2]!);
// Match the parent’s handle lookup. Windows path and handle lookups can
// report different volume serial widths for the same directory.
const cwd = await open(".", constants.O_RDONLY);
const root = await cwd.stat({ bigint: true }).finally(() => cwd.close());
if (!expected.ino || root.dev !== expected.dev || root.ino !== expected.ino)
  throw new Error(
    "The scan output directory changed before rollout publication.",
  );

// Enter each verified directory before touching its children. An archive or
// substituted link cannot redirect relative mkdir, copies, or rollback.
const scan = await lstat(".");
if (process.platform !== "win32") requireTrustedOutputAncestor(scan, ".");
for (const name of ["artifacts", "rollout-sessions"]) {
  try {
    await mkdir(name, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }
  const selected = await lstat(name, { bigint: true });
  if (!selected.isDirectory() || selected.ino === 0n)
    throw new Error("The rollout output must remain a directory.");
  process.chdir(name);
  const opened = await lstat(".", { bigint: true });
  if (opened.dev !== selected.dev || opened.ino !== selected.ino)
    throw new Error("The rollout directory changed before publication.");
  if (name === "artifacts")
    requireTrustedRolloutArtifacts(scan, await lstat("."), name);
}
requirePrivateOutputDirectory(await lstat("."), ".");

const created: string[] = [];
const buffer = Buffer.alloc(64 * 1024);
async function create(path: string, data: string | ByteRange) {
  const file = await open(path, "wx", 0o600);
  created.push(path);
  try {
    if (typeof data === "string") return await file.writeFile(data);
    let position = data.start;
    while (position < data.end) {
      const length = Math.min(buffer.length, data.end - position);
      const n = readSync(4, buffer, 0, length, position);
      if (!n) throw new Error("Incomplete rollout event input.");
      await file.writeFile(buffer.subarray(0, n));
      position += n;
    }
  } finally {
    await file.close();
  }
}

const publication = (await json(process.stdin)) as Publication;
// The publisher may outlive its caller. Hold the lock here from reading
// the latest index through its atomic replacement.
const release = await tryAcquireScanFileLock(".writer.sqlite3");
if (!release) process.exit(ROLLOUT_PUBLISH_BUSY);
try {
  const { pending, contents } = await mergeRolloutPublication(publication);
  for (const segment of pending) await create(segment.filename, segment);
  const temporary = `.index-${randomUUID()}.tmp`;
  await create(temporary, contents);
  await rename(temporary, "index.json");
} catch (error) {
  await Promise.all(created.map((path) => rm(path, { force: true })));
  throw error;
} finally {
  release();
}
