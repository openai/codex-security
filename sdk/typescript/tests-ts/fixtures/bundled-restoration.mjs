import assert from "node:assert/strict";
import { mkdir, readFile, rename, stat, symlink } from "node:fs/promises";
import { join } from "node:path";
import { prepareScanArtifactRestorer } from "../../src/runtime.ts";

const directory = join(process.argv[2], "scan");
await mkdir(directory, { mode: 0o700 });
const writer = await prepareScanArtifactRestorer(directory);
const relative = "artifacts/payload";
const path = join(directory, relative);
const payload = Buffer.from([0, 9, 255]);
await writer.restore(relative, payload);
assert.deepEqual(await readFile(path), payload);
const before = await stat(path);
await writer.restore(relative, payload);
assert.equal((await stat(path)).ino, before.ino);

await symlink("payload", join(directory, "artifacts/link"));
await assert.rejects(writer.restore("artifacts/link", payload));
await assert.rejects(writer.restore("../outside", payload));
await rename(directory, directory + "-old");
await mkdir(directory);
await assert.rejects(writer.restore(relative, payload));
