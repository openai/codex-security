import assert from "node:assert/strict";
import { createHash, hash } from "node:crypto";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

const { instructionDigest } = await importSource(
  "src/workbench/instruction-digest.ts",
);

test("bundle measurement uses sorted relative names and exact Markdown bytes", async (t) => {
  const temporary = createTemporaryDirectories(true);
  t.after(() => temporary.cleanup());
  const root = await temporary.create("instructions-");
  const skill = "skills/scan/SKILL.md";
  const reference = "references/rules.MD";
  await mkdir(join(root, "skills/scan"), { recursive: true });
  await mkdir(join(root, "references"));
  await writeFile(join(root, skill), "scan\r\n");
  await writeFile(join(root, reference), "rule\n");
  await writeFile(join(root, "references/ignored.txt"), "text");
  const expected = createHash("sha256")
    .update(reference + "\0")
    .update(hash("sha256", "rule\n", "buffer"))
    .update(skill + "\0")
    .update(hash("sha256", "scan\r\n", "buffer"))
    .digest("hex");
  assert.equal(instructionDigest(root), "sha256:" + expected);
  const sources = { [skill]: hash("sha256", "scan\r\n") };
  assert.equal(
    instructionDigest(root, undefined, sources),
    "sha256:" + expected,
  );
  await writeFile(join(root, skill), "scan\n");
  assert.notEqual(instructionDigest(root), "sha256:" + expected);
  assert.equal(instructionDigest(root, undefined, sources), null);
  if (process.platform !== "win32") {
    await symlink(join(root, skill), join(root, "references/link.md"));
    assert.equal(instructionDigest(root), null);
  }
});
