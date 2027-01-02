import assert from "node:assert/strict";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { importSource } from "./import-module.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import { fixtureGit } from "./support/git-fixture.mjs";

const {
  selectReviewMethod,
  diffPaths,
}: typeof import("../src/workbench/registration-target.ts") =
  await importSource("src/workbench/registration-target.ts");

async function fixture(t: TestContext) {
  const repo = await temporaryDirectory("scan-guidance-", true);
  t.after(() => rm(repo, { recursive: true, force: true }));
  const git = (...args: string[]) => fixtureGit(repo, args);
  const write = (path: string, contents = "source\n") =>
    writeFile(join(repo, path), contents);
  const commit = () => {
    git("add", ".");
    git("commit", "-qm", "fixture");
    return git("rev-parse", "HEAD");
  };
  await mkdir(join(repo, "src"));
  await mkdir(join(repo, "ignored"));
  await write("app.py");
  await write("Cargo.toml");
  await write(".rs");
  await write(".gitignore", "ignored/\n");
  await write("ignored/lib.rs");
  return { repo, git, write, commit };
}

for (const versioned of [false, true]) {
  test(`scoped Rust selection uses the ${versioned ? "Git" : "directory"} inventory`, async (t) => {
    const { repo, git, write } = await fixture(t);
    if (versioned) git("init", "-q");
    const select = (paths: string[], excluded: string[] = []) =>
      selectReviewMethod(repo, paths, excluded);
    assert.equal(await select(["."]), undefined);
    assert.equal(await select(["ignored/lib.rs"]), "rust");
    await write("src/lib.RS");
    for (const paths of [
      ["."],
      ["src"],
      ["src/lib.RS"],
      ["app.py", "src"],
      ["app.py", "src/lib.RS"],
    ])
      assert.equal(await select(paths), "rust");
    for (const paths of [["app.py"], ["app.py", "Cargo.toml"]])
      assert.equal(await select(paths), undefined);
    assert.equal(await select(["."], ["src"]), undefined);
    assert.equal(await select(["src"], ["src/lib.RS"]), undefined);
    assert.equal(await select(["missing"]), "unavailable");
    if (versioned) {
      git("add", "-f", "ignored/lib.rs");
      assert.equal(await select(["."], ["src"]), "rust");
    }
  });
}

test("Rust in a changed directory is included unless explicitly excluded", async () => {
  const paths = ["docs/example.rs", "vendor/library.rs"];
  assert.equal(await selectReviewMethod(".", [], [], paths), "rust");
  assert.equal(
    await selectReviewMethod(".", [], ["docs", "vendor"], paths),
    undefined,
  );
});

for (const kind of ["working_tree", "range", "commit"] as const) {
  test(`Rust selection honors the registered ${kind} including deleted files`, async (t) => {
    const { repo, git, write, commit } = await fixture(t);
    git("init", "-q");
    await write("src/lib.rs");
    const baseRevision = commit();
    await write("app.py", "changed\n");
    const select = async (headRevision: string, excluded: string[] = []) => {
      const paths = diffPaths("git", repo, {
        kind,
        headRevision,
        baseRevision,
      });
      assert.ok(paths);
      return selectReviewMethod(repo, [], excluded, paths);
    };
    const head = () => (kind === "working_tree" ? baseRevision : commit());
    const unrelated = head();
    assert.equal(await select(unrelated), undefined);
    await rm(join(repo, "src/lib.rs"));
    const removed = head();
    assert.equal(await select(removed), "rust");
    assert.equal(await select(removed, ["src"]), undefined);
    await write("src/lib.rs");
    if (kind !== "working_tree") {
      commit();
      assert.equal(await select(removed), "rust");
      assert.equal(await select(unrelated), undefined);
    } else {
      assert.equal(await select(baseRevision), undefined);
      await write("new.rs");
      assert.equal(await select(baseRevision), "rust");
      git("add", "new.rs");
      assert.equal(await select(baseRevision), "rust");
      await write("src/lib.rs", "updated\n");
      assert.equal(await select(baseRevision, ["new.rs"]), "rust");
    }
  });
}
