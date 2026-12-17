import { execFile } from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterEach, test } from "bun:test";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures();
afterEach(cleanup);

test.skipIf(process.platform !== "linux")(
  "Node restores scan files without Python and rejects replaced directories",
  async () => {
    const root = await temporaryDirectory();
    const scan = join(root, "scan");
    await mkdir(scan, { mode: 0o700 });
    const source = new URL("../src/runtime.ts", import.meta.url);
    const built = await Bun.build({
      entrypoints: [fileURLToPath(source)],
      target: "node",
      define: { "import.meta.url": JSON.stringify(source.href) },
    });
    const entry = join(root, "runtime.mjs");
    await writeFile(entry, await built.outputs[0]!.text());
    await promisify(execFile)("node", [
      "--input-type=module",
      "--eval",
      `
    import assert from "node:assert/strict";
    import { mkdir, readFile, rename, stat, symlink } from "node:fs/promises";
    import { pathToFileURL } from "node:url";
    const [entry, directory] = process.argv.slice(1);
    const { prepareScanArtifactRestorer } = await import(pathToFileURL(entry));
    const writer = await prepareScanArtifactRestorer({environment:{}, pluginRoot:"unused"},directory);
    const relative = "artifacts/payload";
    const path = directory + "/" + relative;
    const payload = Buffer.from([0,9,255]);
    await writer.restore(relative,payload);
    assert.deepEqual(await readFile(path),payload);
    const before = await stat(path);
    await writer.restore(relative,payload);
    assert.equal((await stat(path)).ino,before.ino);
    await symlink("payload", directory + "/artifacts/link");
    await assert.rejects(writer.restore("artifacts/link",payload));
    await assert.rejects(writer.restore("../outside",payload));
    await rename(directory,directory+"-old");
    await mkdir(directory);
    await assert.rejects(writer.restore(relative,payload));
  `,
      entry,
      scan,
    ]);
  },
);
