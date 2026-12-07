import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { expect, test } from "bun:test";

test("preserves the previous tokenizer when inventory validation fails", async () => {
  const root = await mkdtemp(join(tmpdir(), "embedding-tokenizer-"));
  try {
    await mkdir(join(root, "src/server"), { recursive: true });
    await mkdir(join(root, "dist/server"), { recursive: true });
    const previous = ["js", "js.map", "cdx.json"].map((extension) =>
      join(root, "dist/server", `embedding-tokenizer.${extension}`),
    );
    for (const path of previous) await writeFile(path, "previous build");
    await writeFile(
      join(root, "src/server/embedding-tokenizer.ts"),
      "export {};",
    );
    const build = fileURLToPath(
      new URL("../scripts/build-embedding-tokenizer.mjs", import.meta.url),
    );
    await expect(
      promisify(execFile)("node", [build], { cwd: root }),
    ).rejects.toThrow("Missing tokenizer bundle inputs");
    for (const path of previous)
      expect(await readFile(path, "utf8")).toBe("previous build");
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
