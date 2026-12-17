import { afterEach, expect, test } from "bun:test";
import { readFile, writeFile, mkdir, symlink } from "node:fs/promises";
import { join } from "node:path";
import {
  checkout,
  snapshotSubmodules,
  validatePatch,
  type WorkspaceSource,
} from "../src/multi-pass/workspace.js";
import { gitText } from "./support/shell.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } =
  createApiTestFixtures("multi pass role ");
afterEach(cleanup);

function git(cwd: string, ...args: string[]) {
  return gitText(
    ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", ...args],
    {
      cwd,
      env: {
        ...process.env,
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_GLOBAL: "/dev/null",
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  ).trim();
}

async function fixture(
  format = "sha1",
  submodule = false,
): Promise<WorkspaceSource> {
  const repository = await temporaryDirectory();
  git(repository, "init", "-q", `--object-format=${format}`);
  await writeFile(join(repository, "target.txt"), "old\n\nanchor\n");
  git(repository, "add", ".");
  if (submodule)
    git(
      repository,
      "update-index",
      "--add",
      "--cacheinfo",
      "160000",
      "a".repeat(format === "sha1" ? 40 : 64),
      "dependency",
    );
  git(repository, "commit", "-qm", "base");
  return {
    repository,
    submodules: await snapshotSubmodules(
      repository,
      git(repository, "ls-tree", "-rz", "HEAD"),
      new AbortController().signal,
    ),
    commit: git(repository, "rev-parse", "HEAD"),
    root: await temporaryDirectory(),
    git: Bun.which("git")!,
    environment: {
      ...process.env,
      GIT_INDEX_FILE: join(repository, ".git", "index"),
    },
    signal: new AbortController().signal,
  };
}

test.each(["sha1", "sha256"])(
  "the disposable %s base pins committed files and leaves the source index alone",
  async (format) => {
    const source = await fixture(format);
    const { repository, commit } = source;
    const index = join(repository, ".git/index");
    const before = await readFile(index);
    await writeFile(join(repository, "target.txt"), "local edits\n");
    const repo = await checkout(source);
    expect(git(repo, "rev-parse", "HEAD")).toBe(commit);
    expect(await readFile(join(repo, "target.txt"), "utf8")).toBe(
      "old\n\nanchor\n",
    );
    expect(await readFile(index)).toEqual(before);
  },
);

test("a changed submodule cannot enter the pinned base", async () => {
  const source = await fixture("sha1", true);
  const path = join(source.repository, "dependency");
  await mkdir(path, { recursive: true });
  await writeFile(join(path, "extra"), "changed");
  await expect(checkout(source)).rejects.toThrow(/Submodule contents changed/);
});

test("a linked submodule cannot supply files from another directory", async () => {
  const source = await fixture("sha1", true);
  await symlink(
    await temporaryDirectory(),
    join(source.repository, "dependency"),
    "junction",
  );
  await expect(checkout(source)).rejects.toThrow(
    /Linked or replaced submodule/,
  );
});

test.each([
  "new file mode 160000",
  "index abc..def 160000",
  "+Subproject commit " + "a".repeat(40) + "-dirty",
])("rejects a Git link in the handoff (%s)", (line) => {
  expect(() =>
    validatePatch("diff --git a/nested b/nested\n" + line + "\n"),
  ).toThrow(/submodules/);
});
