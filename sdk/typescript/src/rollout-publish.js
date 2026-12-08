import { randomUUID } from "node:crypto";
import { constants, fstatSync, readSync } from "node:fs";
import { lstat, mkdir, open, rename, rm } from "node:fs/promises";
import {
  tryAcquireScanFileLock,
  requirePrivateOutputDirectory,
  requireTrustedOutputAncestor,
  requireTrustedRolloutArtifacts,
} from "./runtime.js";
import {
  mergeRolloutPublication,
  ROLLOUT_PUBLISH_BUSY,
} from "./rollout-session-index.js";

// Load the runtime in the SDK directory before entering the scan output.
// Relative writes stay rooted here even after an archive reuses the old path.
const expected = fstatSync(3, { bigint: true });
process.chdir(process.argv[2]);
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
    if (error.code !== "EEXIST") throw error;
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
process.stdin.setEncoding("utf8");
let input = "";
for await (const chunk of process.stdin) input += chunk;
const publication = JSON.parse(input);
// The publisher may outlive its caller. Hold the lock here from reading
// the latest index through its atomic replacement.
const release = await tryAcquireScanFileLock(".writer.sqlite3");
if (!release) process.exit(ROLLOUT_PUBLISH_BUSY);
const created = [];
const temporary = `.index-${randomUUID()}.tmp`;
try {
  const { pending, contents } = await mergeRolloutPublication(publication);
  const buffer = Buffer.alloc(64 * 1024);
  for (const { filename, start, end } of pending) {
    const file = await open(filename, "wx", 0o600);
    created.push(filename);
    try {
      let position = start;
      while (position < end) {
        const n = readSync(
          4,
          buffer,
          0,
          Math.min(buffer.length, end - position),
          position,
        );
        if (!n) throw new Error("Incomplete rollout event input.");
        await file.writeFile(buffer.subarray(0, n));
        position += n;
      }
    } finally {
      await file.close();
    }
  }
  const index = await open(temporary, "wx", 0o600);
  created.push(temporary);
  await index.writeFile(contents).finally(() => index.close());
  await rename(temporary, "index.json");
  created.length = 0;
} finally {
  release();
  await Promise.all(created.map((path) => rm(path, { force: true })));
}
