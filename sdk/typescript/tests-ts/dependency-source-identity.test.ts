import { expect, spyOn, test } from "bun:test";
import { hash } from "node:crypto";
import { copyFile, unlink } from "node:fs/promises";
import { basename, join } from "node:path";
import * as targets from "../src/targets.js";
import {
  createDependencyCitationReader,
  readDependencySourceCitation,
  readDependencyTarget,
} from "../src/validation/source-identity.js";
import { git, initGitFixture } from "./git-fixture.js";
import { writeSource } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("citation batches read each commit and path independently", async () => {
  await using directory = await scopedTemporaryDirectory("source-identity-");
  const repo = directory.path;
  const path = "app.js";
  initGitFixture(repo, { [path]: "before\n", "other.js": "other\n" });
  const before = git(repo, "rev-parse", "HEAD");
  writeSource(repo, path, "after\nsecond\n");
  git(repo, "-c", "core.autocrlf=false", "commit", "-qam", "update");
  const after = git(repo, "rev-parse", "HEAD");
  const controller = new AbortController();
  const cite = createDependencyCitationReader(repo, after, controller.signal);
  const citeBefore = createDependencyCitationReader(repo, before);
  const range = { path, startLine: 1, endLine: 1 };
  using calls = spyOn(targets, "gitOutput");
  const citations = await Promise.all([
    cite(range),
    citeBefore(range),
    cite({ path: "./app.js", startLine: 2, endLine: 2 }),
    cite({ ...range, path: "other.js" }),
  ]);
  expect(citations.map((s) => s.excerpt)).toEqual([
    "after\n",
    "before\n",
    "second\n",
    "other\n",
  ]);
  controller.abort(new Error("stop reading"));
  await expect(cite(range)).rejects.toThrow("stop reading");
  for (const command of ["rev-parse", "ls-tree", "cat-file"])
    expect(
      calls.mock.calls.filter(([, args]) => args[0] === command),
    ).toHaveLength(3);
});

test("a nested checkout citation hashes the whole selected blob but decodes only the requested lines", async () => {
  await using directory = await scopedTemporaryDirectory("source-identity-");
  const root = directory.path;
  const repo = join(root, "nested");
  const path = "source.txt";
  const first = "\uFEFFfirst\r\nsecond\n";
  const bytes = Buffer.concat([
    Buffer.from(first),
    Buffer.from("café\nlast", "latin1"),
  ]);
  git(root, "init", "-q");
  writeSource(root, path, "root caller");
  writeSource(root, "outside.js", "unrelated code");
  writeSource(repo, path, bytes);
  git(root, "-c", "core.autocrlf=false", "add", ".");
  const blob = git(root, "rev-parse", ":nested/" + path);
  const link = `120000,${blob},nested/link`;
  git(root, "update-index", "--add", "--cacheinfo", link);
  git(repo, "commit", "-qm", "fixture");
  const commit = git(repo, "rev-parse", "HEAD");
  writeSource(repo, path, "dirty worktree\n");
  const range = { path, startLine: 1, endLine: 2 };
  const cite = (startLine: number, endLine: number) =>
    readDependencySourceCitation(repo, commit, { path, startLine, endLine });
  expect(await cite(1, 2)).toEqual({
    ...range,
    commit,
    blob,
    contentSha256: hash("sha256", bytes),
    excerpt: first,
  });
  expect(await cite(4, 9)).toMatchObject({
    startLine: 4,
    endLine: 4,
    excerpt: "last",
  });
  await expect(cite(2, 3)).rejects.toThrow();
  await expect(cite(5, 9)).rejects.toThrow(/end of the Git file/);

  git(repo, "tag", "-a", "-m", "points to commit", "release");
  const tag = git(repo, "rev-parse", "release");
  for (const [rev, file, reason] of [
    [commit, "../source.txt", /scan-relative/],
    [commit, "outside.js", /regular Git file/],
    [commit, "link", /regular Git file/],
    [tag, path, /commit object/],
    ["HEAD", path, /full Git commit ID/],
  ] as const)
    await expect(
      readDependencySourceCitation(repo, rev, { ...range, path: file }),
    ).rejects.toThrow(reason);

  // Simulate a damaged loose object in the throwaway checkout.
  const objectPath = (id: string) =>
    join(root, ".git", "objects", id.slice(0, 2), id.slice(2));
  const dirty = git(repo, "hash-object", "-w", path);
  await unlink(objectPath(blob));
  await copyFile(objectPath(dirty), objectPath(blob));
  await expect(cite(1, 1)).rejects.toThrow(/object ID/);
});

test("target labels use the remote repository path without credentials or local directories", async () => {
  await using directory = await scopedTemporaryDirectory("source-identity-");
  const repo = directory.path;
  git(repo, "init", "-q");
  expect(await readDependencyTarget(repo)).toBeUndefined();
  git(repo, "commit", "--allow-empty", "-qm", "fixture");
  const sha = git(repo, "rev-parse", "HEAD");
  for (const [origin, repository] of [
    ["", basename(repo)],
    [
      "https://user:secret@example.invalid/team/reader.git?auth=key",
      "team/reader",
    ],
    ["git@example.invalid:team/core/reader.git", "team/core/reader"],
    ["file:///fixtures/reader.git", basename(repo)],
  ] as const) {
    if (origin) git(repo, "config", "remote.origin.url", origin);
    expect(await readDependencyTarget(repo)).toEqual({ repository, sha });
  }
});
