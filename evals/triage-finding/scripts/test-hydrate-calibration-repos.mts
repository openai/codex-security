#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { generateTests } from "./generate-calibration-tests.mts";
import runtimeVars from "./runtime-vars.mts";

const script = join(import.meta.dirname, "hydrate-calibration-repos.mts");
const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", args, { cwd, encoding: "utf8", stdio: "pipe" }).trimEnd();
function commit(repo: string, contents: string) {
  fs.writeFileSync(join(repo, "fixture.txt"), contents);
  git(repo, "add", "fixture.txt");
  git(
    repo,
    "-c",
    "user.name=Synthetic",
    "-c",
    "user.email=test@example.invalid",
    "commit",
    "--no-gpg-sign",
    "-m",
    contents,
  );
  return git(repo, "rev-parse", "HEAD");
}
function fixture(t: TestContext) {
  const root = fs.realpathSync(
    fs.mkdtempSync(join(os.tmpdir(), "calibration-checkouts-")),
  );
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const source = join(root, "source");
  git(root, "init", "-b", "main", source);
  const sha = commit(source, "original");
  const datasetPath = join(root, "dataset.json");
  function select(repoRoot: string, checkout_ref = sha) {
    const entry = {
      case_id: "case",
      repo: { url: source, name: "source" },
      finding: { title: "issue" },
      variants: [{ variant_id: "variant", checkout_ref }],
    };
    fs.writeFileSync(datasetPath, JSON.stringify({ cases: [entry] }));
    const [row] = generateTests({ datasetPath, repoRoot });
    return runtimeVars(row.vars).target_repo as string;
  }
  const hydrate = (repoRoot: string) =>
    execFileSync(
      process.execPath,
      [
        "--experimental-strip-types",
        script,
        "--dataset",
        datasetPath,
        "--repo-root",
        repoRoot,
      ],
      { encoding: "utf8", stdio: "pipe" },
    );
  return { root, source, sha, select, hydrate };
}

test("an invalid nested checkout cannot change the enclosing repository", (t) => {
  const { root, sha, select, hydrate } = fixture(t);
  const parent = join(root, "parent");
  git(root, "init", "-b", "main", parent);
  const parentSha = commit(parent, "unrelated");
  const origin = "https://example.invalid/original.git";
  git(parent, "remote", "add", "origin", origin);
  const repos = join(parent, "checkout fixtures");
  const target = select(repos);
  const marker = join(target, ".git");
  fs.mkdirSync(marker, { recursive: true });
  assert.throws(() => hydrate(repos), /non-empty non-git directory/);
  assert.equal(git(parent, "remote", "get-url", "origin"), origin);
  assert.equal(git(parent, "symbolic-ref", "--short", "HEAD"), "main");
  assert.equal(git(parent, "rev-parse", "HEAD"), parentSha);

  fs.rmdirSync(marker);
  hydrate(repos);
  assert.equal(git(target, "rev-parse", "HEAD"), sha);
  assert.equal(
    fs.realpathSync(git(target, "rev-parse", "--absolute-git-dir")),
    fs.realpathSync(target + ".git"),
  );
  assert.equal(git(parent, "remote", "get-url", "origin"), origin);
  assert.equal(git(parent, "rev-parse", "HEAD"), parentSha);
});

test("a legacy checkout migrates through an alias and an existing linked worktree retains its gitfile", (t) => {
  const { root, source, sha, select, hydrate } = fixture(t);
  const repos = join(root, "legacy");
  const target = select(repos);
  git(root, "clone", source, target);
  const marker = join(target, ".git");
  assert.ok(fs.statSync(marker).isDirectory());
  const alias = join(root, " checkout alias ");
  fs.symlinkSync(
    repos,
    alias,
    process.platform === "win32" ? "junction" : "dir",
  );
  assert.match(hydrate(alias), /already current/);
  assert.ok(fs.lstatSync(marker).isFile());
  assert.equal(git(target, "rev-parse", "HEAD"), sha);
  assert.equal(git(target, "remote", "get-url", "origin"), source);
  assert.equal(
    fs.readFileSync(join(target, "fixture.txt"), "utf8"),
    "original",
  );
  assert.match(hydrate(alias), /already current/);

  const linkedRoot = join(root, "linked");
  const linked = select(linkedRoot);
  git(target, "worktree", "add", "--detach", linked, sha);
  const gitfile = join(linked, ".git");
  const before = fs.readFileSync(gitfile, "utf8");
  assert.match(hydrate(linkedRoot), /already current/);
  assert.equal(fs.readFileSync(gitfile, "utf8"), before);
  assert.equal(git(linked, "rev-parse", "HEAD"), sha);
});

test("fetch treats --all as the selected source branch", (t) => {
  const { root, source, sha, select, hydrate } = fixture(t);
  git(source, "update-ref", "refs/heads/--all", sha);
  commit(source, "new default branch");
  const target = select(root, "--all");
  hydrate(root);
  assert.equal(git(target, "rev-parse", "HEAD"), sha);
  assert.equal(
    fs.readFileSync(join(target, "fixture.txt"), "utf8"),
    "original",
  );
});

test("a destination refspec cannot create a tag through a linked worktree", (t) => {
  const { root, source, sha, select, hydrate } = fixture(t);
  const target = select(root, "HEAD:refs/tags/calibration-copy");
  const clone = join(root, "clone");
  git(root, "clone", source, clone);
  git(clone, "worktree", "add", "--detach", target, sha);
  assert.throws(() => hydrate(root), /invalid refspec/);
  assert.equal(git(clone, "tag", "--list", "calibration-copy"), "");
});
