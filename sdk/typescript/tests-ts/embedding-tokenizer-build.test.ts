import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "bun:test";
import { runCommand, writeSource } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("the standalone tokenizer build preserves its outputs when inventory validation fails", async () => {
  await using root = await scopedTemporaryDirectory("embedding-tokenizer-");
  writeSource(root.path, "src/server/embedding-tokenizer.ts", "export {};");
  const outputs = ["js", "js.map", "cdx.json"].map(
    (extension) => `dist/server/embedding-tokenizer.${extension}`,
  );
  for (const path of outputs) writeSource(root.path, path, "previous build");
  const script = fileURLToPath(
    new URL("../scripts/build-embedding-tokenizer.mjs", import.meta.url),
  );
  const result = await runCommand("node", [script], { cwd: root.path });
  expect(result.status).toBe(1);
  expect(result.stderr).toContain("Missing tokenizer bundle inputs");
  for (const path of outputs)
    expect(await readFile(join(root.path, path), "utf8")).toBe(
      "previous build",
    );
});
