import { copyFile, readFile, symlink } from "node:fs/promises";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { runCommand, writeSource } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("the SDK build preserves tokenizer outputs when inventory validation fails", async () => {
  await using fixture = await scopedTemporaryDirectory("embedding-tokenizer-");
  const cwd = fixture.path;
  writeSource(cwd, "src/server/embedding-tokenizer.ts", "export {};");
  const bundle = "dist/server/embedding-tokenizer.js";
  writeSource(cwd, bundle, "previous build");
  const sdk = join(import.meta.dirname, "..");
  for (const file of ["package.json", "tsconfig.json", "tsconfig.build.json"])
    await copyFile(join(sdk, file), join(cwd, file));
  for (const dir of ["scripts", "node_modules"])
    await symlink(join(sdk, dir), join(cwd, dir), "junction");
  const result = await runCommand("node", ["--run", "build"], { cwd });
  expect(result.status).toBe(1);
  expect(result.stderr).toContain("Missing tokenizer bundle inputs");
  expect(await readFile(join(cwd, bundle), "utf8")).toBe("previous build");
});
