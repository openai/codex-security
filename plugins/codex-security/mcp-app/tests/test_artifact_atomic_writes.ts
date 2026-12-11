import assert from "node:assert/strict";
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
import { importSource } from "./import-module.ts";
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
