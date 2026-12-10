import { expect, test } from "bun:test";
import { hash } from "node:crypto";
import { chmod, copyFile } from "node:fs/promises";
import { basename, join } from "node:path";
import {
  readDependencySourceCitation,
  readDependencyTarget,
} from "../src/exploitability/source-identity.js";
import { git, initGitFixture } from "./git-fixture.js";
import { writeSource } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("a citation hashes the whole committed blob and decodes only the requested lines", async () => {
  await using directory = await scopedTemporaryDirectory("source-identity-");
  const repo = directory.path;
  const path = "source.txt";
  const first = "\uFEFFfirst\r\nsecond\n";
  const bytes = Buffer.concat([
    Buffer.from(first),
    Buffer.from("café\nlast", "latin1"),
  ]);
  git(repo, "init", "-q");
  writeSource(repo, path, bytes);
  git(repo, "-c", "core.autocrlf=false", "add", path);
  const blob = git(repo, "rev-parse", ":" + path);
  git(repo, "update-index", "--add", "--cacheinfo", `120000,${blob},link`);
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
    [commit, "link", /regular Git file/],
    [tag, path, /commit object/],
    ["HEAD", path, /full Git commit ID/],
  ] as const)
    await expect(
      readDependencySourceCitation(repo, rev, { ...range, path: file }),
    ).rejects.toThrow(reason);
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

test("citations use the same nested checkout as source tracing", async () => {
  await using directory = await scopedTemporaryDirectory("source-nested-");
  const repo = directory.path;
  initGitFixture(repo, {
    "app.js": "root caller",
    "nested/app.js": "nested caller",
    "outside.js": "unrelated code",
  });
  const commit = git(repo, "rev-parse", "HEAD");
  const cite = (path: string) =>
    readDependencySourceCitation(join(repo, "nested"), commit, {
      path,
      startLine: 1,
      endLine: 1,
    });
  expect(await cite("app.js")).toMatchObject({
    path: "app.js",
    blob: git(repo, "rev-parse", "HEAD:nested/app.js"),
    excerpt: "nested caller",
  });
  await expect(cite("outside.js")).rejects.toThrow(/regular Git file/);
});

test("citations reject bytes that disagree with the committed blob ID", async () => {
  await using directory = await scopedTemporaryDirectory("source-blob-");
  const repo = directory.path;
  initGitFixture(repo, { "app.js": "one", "other.js": "two" });
  const commit = git(repo, "rev-parse", "HEAD");
  function looseObject(path: string) {
    const id = git(repo, "rev-parse", "HEAD:" + path);
    return join(repo, ".git", "objects", id.slice(0, 2), id.slice(2));
  }
  const blob = looseObject("app.js");
  await chmod(blob, 0o600);
  await copyFile(looseObject("other.js"), blob);
  await expect(
    readDependencySourceCitation(repo, commit, {
      path: "app.js",
      startLine: 1,
      endLine: 1,
    }),
  ).rejects.toThrow(/object ID/);
});
