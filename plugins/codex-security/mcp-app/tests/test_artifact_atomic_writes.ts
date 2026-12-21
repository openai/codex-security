import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { promises as fs, type PathLike } from "node:fs";
import {
  open,
  readFile,
  readdir,
  rename,
  stat,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { after, test } from "node:test";
import { bundledMcpDefine, importSource } from "./import-module.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

const { replaceArtifactText } = await importSource("src/artifact-io.ts");
const directories = createTemporaryDirectories();
after(() => directories.cleanup());

async function fixture() {
  const root = await directories.create("artifact-atomic-write-");
  const destination = join(root, "result.json");
  await writeFile(destination, "original");
  return { root, destination };
}

test("failed exclusive creation preserves the unowned staging file", async (t) => {
  const { destination } = await fixture();
  let staging: PathLike | undefined;
  t.mock.method(fs, "open", async (...args: Parameters<typeof open>) => {
    staging = args[0];
    await writeFile(staging, "another writer", { flag: "wx" });
    return open(...args);
  });
  await assert.rejects(replaceArtifactText(destination, "replacement"), {
    code: "EEXIST",
  });
  assert.equal(await readFile(destination, "utf8"), "original");
  assert.ok(staging);
  assert.equal(await readFile(staging, "utf8"), "another writer");
});

test("successful rename publishes private bytes and leaves a subsequent writer's staging file intact", async (t) => {
  const { destination } = await fixture();
  await replaceArtifactText(destination, "");
  assert.equal(await readFile(destination, "utf8"), "");
  let staging: PathLike | undefined;
  t.mock.method(fs, "rename", async (from: PathLike, to: PathLike) => {
    await rename(from, to);
    staging = from;
    await writeFile(from, "next writer", { flag: "wx" });
  });
  await replaceArtifactText(destination, "replacement\n");
  assert.equal(await readFile(destination, "utf8"), "replacement\n");
  if (process.platform !== "win32")
    assert.equal((await stat(destination)).mode & 0o777, 0o600);
  assert.ok(staging);
  assert.equal(await readFile(staging, "utf8"), "next writer");
});

test("failed rename removes the completed staging file and preserves the original", async (t) => {
  const { root, destination } = await fixture();
  const failure = new Error("rename failed");
  t.mock.method(fs, "rename", async (from: PathLike, to: PathLike) => {
    assert.equal(to, destination);
    assert.equal(await readFile(from, "utf8"), "replacement");
    throw failure;
  });
  await assert.rejects(
    replaceArtifactText(destination, "replacement"),
    (error) => error === failure,
  );
  assert.equal(await readFile(destination, "utf8"), "original");
  assert.deepEqual(await readdir(root), ["result.json"]);
});

for (const failure of ["write", "close", "write and close"]) {
  test(`failed ${failure} retains original file, discards staging and reports error`, async (t) => {
    const { root, destination } = await fixture();
    const writeError = Object.assign(new Error("write failed"), {
      code: "EIO",
    });
    const closeError = new Error("close failed");
    let closed = false;

    t.mock.method(fs, "open", async (...args: Parameters<typeof open>) => {
      const handle = await open(...args);
      if (failure !== "close")
        t.mock.method(handle, "writeFile", async () => {
          await handle.write("partial");
          throw writeError;
        });
      const close = handle.close.bind(handle);
      t.mock.method(handle, "close", async () => {
        await close();
        closed = true;
        if (failure !== "write") throw closeError;
      });
      return handle;
    });

    const expected =
      failure === "write and close"
        ? {
            name: "AggregateError",
            errors: [writeError, closeError],
            code: "EIO",
            message: "write failed",
          }
        : failure === "write"
          ? writeError
          : closeError;
    await assert.rejects(
      replaceArtifactText(destination, "replacement"),
      expected,
    );
    assert.ok(closed);
    assert.equal(await readFile(destination, "utf8"), "original");
    assert.deepEqual(await readdir(root), ["result.json"]);
  });
}

const { writeExportFile } = await importSource("src/artifact-output.ts");
const { exportScanArtifact } = await importSource("src/artifact-export.ts", {
  define: bundledMcpDefine("helpers"),
});

for (const kind of ["directory", "symlink"]) {
  test(
    `refuses to overwrite a relocated scan after replacement by a ${kind}`,
    { skip: process.platform !== "linux" },
    async () => {
      const root = await directories.create("export-swap-");
      const scanDir = join(root, "scan");
      const moved = join(root, "moved");
      await fs.mkdir(scanDir);
      const identity = await stat(scanDir, { bigint: true });
      await writeFile(join(scanDir, "scan-manifest.json"), "original");
      await rename(scanDir, moved);
      if (kind === "directory") await fs.mkdir(scanDir);
      else await fs.symlink(moved, scanDir);

      const output = join(moved, "scan-manifest.json");
      await assert.rejects(
        writeExportFile(
          { scanDir, format: "json", output },
          "findings.json",
          Buffer.from("replacement"),
          identity,
        ),
        /Scan directory changed/,
      );
      assert.equal(await readFile(output, "utf8"), "original");
    },
  );
}

for (const race of [
  "created",
  "unsupported",
  "unsupported pinned",
  "changed manifest",
]) {
  test(
    `exclusive findings export handles ${race} without replacing files or losing the manifest pin`,
    { skip: process.platform !== "linux" },
    async (t) => {
      const root = await directories.create("exclusive-export-");
      const scanDir = join(root, "scan");
      await fs.cp(
        join(import.meta.dirname, "../../examples/completed-scan"),
        scanDir,
        { recursive: true },
      );
      const output = join(root, "export");
      const manifest = join(scanDir, "scan-manifest.json");
      const expectedManifestDigest =
        race === "changed manifest" || race === "unsupported pinned"
          ? "sha256:" + hash("sha256", await readFile(manifest))
          : undefined;
      const link = fs.link;
      const publish = t.mock.method(
        fs,
        "link",
        async (from: PathLike, to: PathLike) => {
          if (race === "created") {
            await writeFile(output, "another export");
            return link(from, to);
          }
          if (race === "changed manifest") await fs.appendFile(manifest, "\n");
          throw Object.assign(new Error("Links unsupported"), {
            code: "ENOTSUP",
          });
        },
      );
      const operation = exportScanArtifact({
        scanDir,
        format: "json",
        output,
        noClobber: true,
        expectedManifestDigest,
      });
      if (race === "created") {
        await assert.rejects(operation, /already exists/);
        assert.equal(await readFile(output, "utf8"), "another export");
      } else if (race.startsWith("unsupported")) {
        await operation;
        assert.deepEqual(
          await readFile(output),
          await readFile(join(scanDir, "findings.json")),
        );
      } else await assert.rejects(operation, /saved scan manifest changed/);
      assert.equal(publish.mock.callCount(), 1);
      assert.deepEqual(
        (await readdir(root)).sort(),
        race === "changed manifest" ? ["scan"] : ["export", "scan"],
      );
    },
  );
}
