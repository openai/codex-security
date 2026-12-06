import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { copyFile, lstat, mkdir, open, rename, rm } from "node:fs/promises";
import { join } from "node:path";
import {
  requirePrivateOutputDirectory,
  requireTrustedOutputAncestor,
  requireTrustedRolloutArtifacts,
} from "./runtime.js";

// Load the runtime in the SDK directory before entering the scan output.
// Relative writes stay rooted here even after an archive reuses the old path.
const [, , expected, stage, output] = process.argv;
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
let input = "";
for await (const chunk of process.stdin) input += chunk;
const segments = JSON.parse(input);
const created = [];
const temporary = `.index-${randomUUID()}.tmp`;
try {
  for (const name of [...segments, "index.json"]) {
    const destination = name === "index.json" ? temporary : name;
    await copyFile(join(stage, name), destination, constants.COPYFILE_EXCL);
    created.push(destination);
  }
  await rename(temporary, "index.json");
  created.length = 0;
} finally {
  await Promise.all(created.map((path) => rm(path, { force: true })));
}
