import { expect, test } from "bun:test";
import { copyFile, mkdir, mkdtemp, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stripVTControlCharacters } from "node:util";
import { fileURLToPath } from "node:url";
import { git } from "./git-fixture.js";
import { runCommand, writeSource } from "./support/shell.js";

test("checks the formatting of tracked Markdown across the repository, including leading-dash paths", async () => {
  const root = await mkdtemp(join(tmpdir(), "markdown checks "));
  const sdk = join(root, "sdk", "typescript");
  const script = "scripts/check-markdown.mjs";
  try {
    await mkdir(join(sdk, "scripts"), { recursive: true });
    await copyFile(
      new URL("../scripts/check-markdown.mjs", import.meta.url),
      join(sdk, script),
    );
    await symlink(
      fileURLToPath(new URL("../node_modules", import.meta.url)),
      join(sdk, "node_modules"),
      "junction",
    );
    writeSource(root, ".gitignore", "node_modules/\n");
    const guides = [
      "README.md",
      "CONTRIBUTING.md",
      "CODE_OF_CONDUCT.md",
      "SECURITY.md",
      "examples/README.md",
      "docs/nested/guide.md",
      "github-action/README.md",
      "docker/README.md",
      "examples/custom-validation/guide.md",
      "RELEASING.md",
      ".github/release-notes.md",
      "sdk/typescript/guide with # spaces.md",
      "sdk/typescript/--plugin=fixture.md",
    ];
    const title = "# Title\n";
    const invalid = title + "\n\n";
    for (const guide of [
      ...guides,
      "examples/custom-validation/nested/outside.md",
      "sdk/typescript/deleted.md",
    ])
      writeSource(root, guide, invalid);
    // The combined paths exceed the Windows process command-line limit.
    for (let index = 0; index < 400; index++)
      writeSource(sdk, `guide-${index}-${"x".repeat(80)}.md`, title);
    if (process.platform !== "win32")
      await symlink("untracked.md", join(sdk, "linked.md"));
    git(root, "init", "-q");
    git(root, "config", "core.autocrlf", "false");
    git(root, "add", ".");
    await rm(join(sdk, "deleted.md"));
    writeSource(sdk, "untracked.md", invalid);
    const run = () =>
      runCommand("node", [script], { cwd: sdk, timeout: 30_000 });
    const failed = await run();
    expect(failed.status).toBe(1);
    expect(
      stripVTControlCharacters(failed.stderr)
        .replaceAll("\\", "/")
        .split(/\r?\n/)
        .filter((line) => line.endsWith(".md"))
        .map((line) => line.replace(/^\[warn\] /, ""))
        .sort(),
    ).toEqual(guides.sort());
    for (const guide of guides) writeSource(root, guide, title);
    const passed = await run();
    expect(passed.status, passed.stderr).toBe(0);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
