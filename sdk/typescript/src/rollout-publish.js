import { randomUUID } from "node:crypto";
import { constants, readSync } from "node:fs";
import { lstat, mkdir, open, rename, rm } from "node:fs/promises";
import {
  requirePrivateOutputDirectory,
  requireTrustedOutputAncestor,
  requireTrustedRolloutArtifacts,
} from "./runtime.js";

// Load the runtime in the SDK directory before entering the scan output.
// Relative writes stay rooted here even after an archive reuses the old path.
const [, , expected, output] = process.argv;
process.chdir(output);
// Match the parent’s handle lookup. Windows path and handle lookups can
// report different volume serial widths for the same directory.
const cwd = await open(".", constants.O_RDONLY);
const root = await cwd.stat({ bigint: true }).finally(() => cwd.close());
if (`${root.dev}-${root.ino}` !== expected)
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
const { pending, contents } = JSON.parse(input);
const created = [];
const temporary = `.index-${randomUUID()}.tmp`;
try {
  const buffer = Buffer.alloc(64 * 1024);
  for (const { filename, start, end } of pending) {
    const file = await open(filename, "wx", 0o600);
    created.push(filename);
    try {
      let position = start;
      while (position < end) {
        const n = readSync(
          3,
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
  await Promise.all(created.map((path) => rm(path, { force: true })));
}
