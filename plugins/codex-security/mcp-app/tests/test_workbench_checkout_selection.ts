import { gitFixtureEnv } from "./support/git-fixture.mjs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  writeFileSync,
  readFileSync,
  renameSync,
  symlinkSync,
  unlinkSync,
  rmSync,
  cpSync,
  statSync,
  utimesSync,
} from "node:fs";
import { rm } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { replaceEnvironment } from "./support/environment.ts";
import { open, openRaw } from "./workbench-database-fixture.ts";
import { importSource } from "./import-module.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import { gitPath } from "./workbench-repository-fixture.ts";

const { captureTarget, diffPaths } = await importSource(
  "src/workbench/registration-target.ts",
);
const { scanContract } = await importSource("src/workbench/scan-contract.ts");
const { directoryContentDigest, worktreeContentDigest } = await importSource(
  "src/workbench/checkout-digest.ts",
);
const { gitGeneration } = await importSource("src/workbench/git-generation.ts");
const { inspectTarget } = await importSource(
  "src/workbench/setup-inspection.ts",
);
const { targetBinding } = await importSource(
  "src/workbench/workspace-setup.ts",
);
const { repositoryScope } = await importSource(
  "src/workbench/repository-scope.ts",
);
const linux = { skip: process.platform !== "linux" };
const working = {
  kind: "working_tree",
  baseRevision: "HEAD",
  headRevision: "HEAD",
};

async function checkout(t: TestContext) {
  const dir = await temporaryDirectory("checkout-selection-", true);
  t.after(() => rm(dir, { recursive: true, force: true }));
  function init(name: string) {
    const root = join(dir, name);
    mkdirSync(root, { recursive: true });
    const git = (...args: string[]) =>
      execFileSync(
        gitPath,
        [
          "-c",
          "user.name=Fixture",
          "-c",
          "user.email=test@example.invalid",
          ...args,
        ],
        { cwd: root, encoding: "utf8", env: gitFixtureEnv() },
      );
    git("init", "-q");
    writeFileSync(join(root, "README.md"), "original\n");
    git("add", "README.md");
    git("commit", "--no-gpg-sign", "-qm", "initialize");
    return { root, git };
  }
  return { dir, init, ...init("repo") };
}

for (const flag of [
  "assume-unchanged",
  "skip-worktree",
  "sparse-checkout",
  "sparse-index",
]) {
  test(`repository scans bind changes hidden by ${flag} to the worktree`, async (t) => {
    const { root, git } = await checkout(t);
    mkdirSync(join(root, "src"));
    git("mv", "README.md", "src/file");
    git("commit", "--no-gpg-sign", "-qm", "move into src");
    const capture = () => captureTarget(inspectTarget(root), []);
    const clean = await capture();
    assert.ok(clean.scopes.targetTree);
    const path = join(root, "src/file");
    const sparse = flag.startsWith("sparse-");
    if (sparse)
      git(
        "sparse-checkout",
        "set",
        "--cone",
        ...(flag === "sparse-index" ? ["--sparse-index"] : []),
        "other",
      );
    else {
      git("config", "core.trustctime", "false");
      git("config", "core.checkStat", "minimal");
      git("config", "diff.autoRefreshIndex", "false");
      git("update-index", "--" + flag, "src/file");
      assert.deepEqual(await capture(), clean);
      assert.deepEqual(await diffPaths(gitPath, root, working), []);
      const { mtime } = statSync(path);
      writeFileSync(path, "modified\n");
      utimesSync(path, mtime, mtime);
    }
    assert.equal(git("status", "--porcelain"), "");
    const index = readFileSync(join(root, ".git/index"));
    const hidden = await capture();
    assert.deepEqual(await diffPaths(gitPath, root, working), ["src/file"]);
    const { target } = scanContract({
      scope: ".",
      target_path: root,
      target_revision: hidden.revision,
      target_snapshot_digest: hidden.snapshot,
      recipe_json: null,
    });
    assert.deepEqual(target.allowedKinds, ["git_worktree"]);
    assert.equal(target.requiredSnapshotDigest, hidden.snapshot);
    assert.deepEqual(hidden.scopes.scopes, []);
    assert.deepEqual(readFileSync(join(root, ".git/index")), index);
    writeFileSync(join(root, "added"), "staged\n");
    git("add", "added");
    const staged = await capture();
    assert.notEqual(staged.snapshot, hidden.snapshot);
    if (sparse) {
      git("sparse-checkout", "disable");
      unlinkSync(path);
    } else {
      git("update-index", "--no-" + flag, "src/file");
      utimesSync(path, 1, 1); // Make the edit visible to ordinary Git again.
    }
    assert.deepEqual(await capture(), staged);
  });
}

test("a stat-only change stays out of local diffs without refreshing the live index", async (t) => {
  const { root } = await checkout(t);
  utimesSync(join(root, "README.md"), 1, 1);
  const index = join(root, ".git/index");
  const before = readFileSync(index);
  assert.deepEqual(await diffPaths(gitPath, root, working), []);
  assert.deepEqual(readFileSync(index), before);
});

test(
  "staging a deletion after listing flagged files invalidates the comparison",
  linux,
  async (t) => {
    const { root, git, dir } = await checkout(t);
    git("update-index", "--assume-unchanged", "README.md");
    writeFileSync(join(root, ".git/info/exclude"), "README.md\n");
    // Keep the file on disk. Reusing its stale entry would undo the staged
    // deletion in the private index and make the checkout look clean.
    const wrapper = join(dir, "git");
    writeFileSync(
      wrapper,
      `#!/bin/sh
set -e
/usr/bin/git "$@"
case " $* " in
  *" ls-files "*" --stage "*) /usr/bin/git -C "$(dirname "$0")/repo" rm -q --cached README.md ;;
esac
`,
      { mode: 0o700 },
    );
    assert.equal(await worktreeContentDigest(wrapper, root, "."), undefined);
    assert.equal(git("status", "--porcelain"), "D  README.md\n");
  },
);

test("large patches keep their v1 digest without a patch-sized string", async (t) => {
  const { root, git } = await checkout(t);
  const file = join(root, "README.md");
  const context = "\n" + "context\n".repeat(10);
  writeFileSync(file, "original" + context + "old\n");
  git("commit", "--no-gpg-sign", "-qam", "add context");
  // A source line spans reads and the next hunk's header straddles a read boundary.
  const limit = 2 * 1024 * 1024;
  writeFileSync(file, "x".repeat(limit - 40) + context + "new\n");
  // Exercise Node's string limit without a half-gigabyte fixture.
  const original = Buffer.prototype.toString;
  t.mock.method(
    Buffer.prototype,
    "toString",
    function (this: Buffer, ...args: Parameters<Buffer["toString"]>) {
      if (this.length > limit) throw new RangeError("String too large");
      return original.apply(this, args);
    },
  );
  assert.equal(
    await worktreeContentDigest(gitPath, root, "."),
    "codex-security-snapshot/v1:sha256:4bb756e8fdaa295036dca623f61549f949b78879d4f413c830a5987f25277bce",
  );
});

test("local diffs keep a file replacing a staged directory", async (t) => {
  const { root, git } = await checkout(t);
  const dir = join(root, "new");
  mkdirSync(join(dir, "sub"), { recursive: true });
  writeFileSync(join(dir, "direct.ts"), "staged");
  writeFileSync(join(dir, "sub", "nested.ts"), "staged");
  git("add", "new");
  rmSync(dir, { recursive: true });
  writeFileSync(dir, "replacement");
  assert.deepEqual(await diffPaths(gitPath, root, working), ["new"]);
});

test("an untracked replacement cannot hide a tracked deletion", async (t) => {
  const { root, git, init } = await checkout(t);
  const path = join(root, "README.md");
  git("rm", "README.md");
  symlinkSync("missing", path);
  symlinkSync("missing", join(root, "unrelated"));
  assert.deepEqual(await diffPaths(gitPath, root, working), ["README.md"]);
  unlinkSync(path);
  writeFileSync(path, "replacement");
  assert.deepEqual(await diffPaths(gitPath, root, working), ["README.md"]);
  unlinkSync(path);
  init("repo/README.md");
  assert.deepEqual(await diffPaths(gitPath, root, working), [
    "README.md",
    "README.md/README.md",
  ]);
});

test(
  "untracked repositories contribute tracked and unignored files to local diffs and snapshots",
  linux,
  async (t) => {
    const { root, init } = await checkout(t);
    const nested = init("repo/nested").root;
    writeFileSync(join(nested, ".git/info/exclude"), "*.md\n");
    writeFileSync(join(nested, "ignored.md"), "ignored");
    writeFileSync(join(nested, "new.ts"), "export {};\n");
    assert.deepEqual(await diffPaths(gitPath, root, working), [
      "nested/README.md",
      "nested/new.ts",
    ]);
    const snapshot = () => worktreeContentDigest(gitPath, root, ".");
    const start = await snapshot();
    assert.ok(start);
    writeFileSync(join(nested, "ignored.md"), "still ignored");
    assert.equal(await snapshot(), start);
    writeFileSync(join(nested, "README.md"), "tracked");
    assert.notEqual(await snapshot(), start);
  },
);

for (const [destination, missing] of [
  ["new.ts", false],
  ["new.ts", true],
  [".svn/new.ts", false],
] as const)
  test(
    "local diffs keep deletions for renamed files going to " +
      destination +
      (missing ? " (missing)" : ""),
    linux,
    async (t) => {
      const { root, git } = await checkout(t);
      mkdirSync(join(root, ".svn"));
      git("config", "diff.renames", "true");
      git("mv", "README.md", destination);
      if (missing) {
        git("update-index", "--skip-worktree", destination);
        unlinkSync(join(root, destination));
      }
      const selected = await diffPaths(gitPath, root, working);
      assert.deepEqual(
        selected,
        !missing && destination === "new.ts"
          ? ["README.md", "new.ts"]
          : ["README.md"],
      );
    },
  );

test("unborn snapshots follow case-only changes to indexed paths", async (t) => {
  const { root, git } = await checkout(t);
  git("checkout", "--quiet", "--orphan", "fresh");
  git("config", "core.ignorecase", "true");
  mkdirSync(join(root, "Src"));
  writeFileSync(join(root, "Src", "File"), "original");
  git("add", "Src/File");
  renameSync(join(root, "Src"), join(root, "temp"));
  renameSync(join(root, "temp"), join(root, "src"));
  const file = join(root, "src", "file");
  renameSync(join(root, "src", "File"), file);
  writeFileSync(join(root, ".git", "info", "exclude"), "src/\n");
  const snapshot = () => directoryContentDigest(root, [], "checkout", gitPath);
  const before = await snapshot();
  assert.ok(before);
  writeFileSync(join(root, "src", "ignored"), "cache");
  assert.equal(await snapshot(), before);
  const { directoryPaths } = await importSource("src/helpers/inventory-git.ts");
  const scoped = () =>
    directoryContentDigest(join(root, "src"), [], "checkout", gitPath);
  assert.deepEqual(await directoryPaths(join(root, "src")), [file]);
  const selected = await scoped();
  assert.ok(selected);
  writeFileSync(file, "changed");
  assert.notEqual(await snapshot(), before);
  assert.notEqual(await scoped(), selected);
  if (process.platform === "linux") {
    writeFileSync(join(root, "src", "FILE"), "ambiguous");
    await assert.rejects(snapshot(), /Ambiguous Git working tree path/);
    await assert.rejects(scoped(), /Ambiguous Git working tree path/);
    git("config", "core.ignorecase", "false");
    const deleted = await snapshot();
    writeFileSync(file, "ignored");
    assert.equal(await snapshot(), deleted);
  }
});

test(
  "scoped snapshots preserve undecodable directory names",
  linux,
  async (t) => {
    const { root, git } = await checkout(t);
    const { fsPath } = await importSource("src/helpers/helper-files.ts");
    const scope = join(root, "\udcff");
    const file = fsPath(join(scope, "source.py"));
    mkdirSync(fsPath(scope));
    writeFileSync(file, "before");
    git("add", ".");
    git("config", "core.ignorecase", "true");
    const snapshot = () =>
      directoryContentDigest(scope, [], "checkout", gitPath);
    const before = await snapshot();
    assert.ok(before);
    writeFileSync(file, "after");
    assert.notEqual(await snapshot(), before);
  },
);

test(
  "checkout snapshots skip tracked and untracked .svn metadata and absent indexed files",
  linux,
  async (t) => {
    const { root, git } = await checkout(t);
    const svn = join(root, "src/.svn");
    mkdirSync(svn, { recursive: true });
    const tracked = join(svn, "tracked");
    writeFileSync(tracked, "before");
    writeFileSync(join(root, "src/source.ts"), "export {};");
    git("add", "src");
    git("commit", "--no-gpg-sign", "-qm", "add files");
    git("update-index", "--skip-worktree", "README.md");
    unlinkSync(join(root, "README.md"));
    const snapshot = () =>
      Promise.all([
        directoryContentDigest(root, [], "checkout", gitPath),
        directoryContentDigest(root, [], "source"),
        worktreeContentDigest(gitPath, root, "."),
        worktreeContentDigest(gitPath, root, "src"),
      ]);
    const original = await snapshot();
    original.forEach((digest) => assert.ok(digest));
    writeFileSync(tracked, "after");
    writeFileSync(join(svn, "new"), "new");
    assert.deepEqual(await snapshot(), original);
    writeFileSync(join(root, "src/source.ts"), "export const changed=true;");
    (await snapshot()).forEach((digest, i) =>
      assert.notEqual(digest, original[i]),
    );
  },
);

test(
  "diff display preferences and configured binary drivers do not alter working content",
  linux,
  async (t) => {
    const { root, git } = await checkout(t);
    writeFileSync(join(root, ".git/info/attributes"), "*.md diff=sample\n");
    const source = join(root, "README.md");
    writeFileSync(source, "new\nline\n");
    writeFileSync(join(root, "second.md"), "another change\n");
    git("add", "second.md");
    const snapshot = () => worktreeContentDigest(gitPath, root, ".");
    const original = await snapshot();
    assert.ok(original);
    const order = join(root, ".git/info/order");
    writeFileSync(order, "second.md\n");
    git("config", "diff.orderFile", order);
    assert.equal(git("diff", "--name-only", "HEAD"), "second.md\nREADME.md\n");
    assert.equal(await snapshot(), original);
    git("config", "diff.sample.binary", "true");
    git("config", "diff.noprefix", "true");
    git("config", "diff.algorithm", "patience");
    git("config", "diff.context", "0");
    git("config", "color.diff", "always");
    assert.equal(await snapshot(), original);
    writeFileSync(source, "new\nline\nmore\n");
    assert.notEqual(await snapshot(), original);
  },
);

test(
  "repository ownership follows the Git store and scope through linked and replaced checkouts",
  linux,
  async (t) => {
    const { root, git, dir } = await checkout(t);
    const generation = (path: string) => {
      const result = gitGeneration(path, gitPath, "/usr/bin/stat");
      assert.ok(result, path);
      return result;
    };
    const main = generation(root);
    const alias = join(dir, "alias");
    symlinkSync(root, alias);
    assert.equal(generation(alias).generation, main.generation);
    const linked = join(dir, "linked\nworktree ");
    mkdirSync(linked.trimEnd());
    git("worktree", "add", "--quiet", "--detach", linked);
    assert.equal(generation(linked).generation, main.generation);
    for (const path of [root, linked]) mkdirSync(join(path, "src"));
    const scoped = generation(join(root, "src"));
    assert.notEqual(scoped.generation, main.generation);
    assert.equal(scoped.generation, generation(join(linked, "src")).generation);
    rmSync(join(root, "src"), { recursive: true });
    mkdirSync(join(root, "src"));
    assert.equal(generation(join(root, "src")).generation, scoped.generation);
    git("worktree", "remove", "--force", linked);
    assert.equal(gitGeneration(linked, gitPath, "/usr/bin/stat"), undefined);
    git("worktree", "add", "--quiet", "--detach", linked);
    assert.equal(generation(linked).generation, main.generation);
    const description = join(root, ".git/description");
    writeFileSync(
      description,
      Buffer.concat([readFileSync(description), Buffer.from("new\n")]),
    );
    assert.equal(generation(root).generation, main.generation);
    const objects = join(root, ".git/objects");
    const birth = statSync(objects, { bigint: true }).birthtimeNs;
    assert.equal(main.predates(birth - 1n), false);
    assert.equal(main.predates(birth), true);
    const path = join(dir, "history.sqlite3");
    const db = open(t, path);
    const { target, tools } = inspectTarget(root, db);
    const pending = targetBinding(db, target, tools);
    renameSync(objects, objects + ".old");
    cpSync(objects + ".old", objects, { recursive: true });
    assert.notEqual(generation(root).generation, main.generation);
    const register = () => pending.register(new Date().toISOString());
    assert.throws(register, /target changed/);
    rmSync(objects, { recursive: true });
    renameSync(objects + ".old", objects);
    assert.equal(generation(root).generation, main.generation);
    register();
    const existing = targetBinding(db, target, inspectTarget(root, db).tools);
    openRaw(t, path).exec(
      "UPDATE security_targets SET repository_identity='different'",
    );
    assert.throws(
      () => existing.register(new Date().toISOString()),
      /target changed/,
    );
  },
);

function registration(t: TestContext) {
  const db = open(t);
  t.after(replaceEnvironment({ CODEX_SECURITY_GIT: gitPath }));
  const now = "2099-01-01T00:00:00Z";
  const scope = (path: string) =>
    repositoryScope(db, path, new TextDecoder("utf-8", { fatal: true }));
  function bind(path: string) {
    const { target, tools } = inspectTarget(path, db);
    return targetBinding(db, target, tools);
  }
  function record(path: string, scan: string) {
    const binding = bind(path);
    binding.register(now);
    db.prepare(
      "INSERT INTO workspaces(id,target_id,created_at,updated_at) VALUES(?,?,?,?)",
    ).run(scan, binding.id, now, now);
    db.prepare(
      `INSERT INTO scans(id,workspace_id,target_id,target_path,target_device,target_inode,target_revision,scope,mode,scan_dir,status,phase,started_at,created_at,updated_at,repository_generation)
      VALUES(?,?,?,?,?,?,?,'.','standard',?,'complete','reporting',?,?,?,?)`,
    ).run(
      scan,
      scan,
      binding.id,
      path,
      binding.original.dev,
      binding.original.ino,
      binding.generation ? "rev" : "unversioned",
      join(path, scan),
      now,
      now,
      now,
      binding.generation,
    );
    return binding;
  }
  function list(path: string) {
    const selected = scope(path);
    if (!selected) return [];
    return db
      .prepare("SELECT id FROM scans WHERE " + selected.clause + " ORDER BY id")
      .all(...selected.values)
      .map((row) => row.id);
  }
  return { db, scope, bind, record, list, now };
}

test(
  "a recreated Git component rejoins the same generation, while broken ownership cannot borrow sibling history",
  linux,
  async (t) => {
    const { dir, root, git } = await checkout(t);
    const { list, bind, record, db } = registration(t);
    const linked = join(dir, "linked");
    git("worktree", "add", "--quiet", "--detach", linked);
    const component = join(root, "src"),
      peer = join(linked, "src");
    mkdirSync(component);
    mkdirSync(peer);
    record(peer, "peer");
    git("worktree", "remove", "--force", linked);
    assert.deepEqual(list(component), ["peer"]);
    const first = record(component, "first");
    renameSync(component, component + "-retired");
    mkdirSync(component);
    assert.deepEqual(list(component), ["first", "peer"]);
    const second = record(component, "second");
    assert.equal(second.id, first.id);
    assert.equal(second.generation, first.generation);
    assert.notEqual(first.original.ino, second.original.ino);
    db.exec("UPDATE scans SET target_inode=NULL WHERE id='first'");
    assert.deepEqual(list(component), []);
    db.exec(
      "UPDATE scans SET target_device=NULL,target_inode=NULL WHERE id IN ('first','second')",
    );
    assert.throws(() => bind(component), /no longer matches/);
    assert.deepEqual(list(component), []);
  },
);

test(
  "only local legacy history crosses a transition from a plain checkout to Git",
  linux,
  async (t) => {
    const { dir, init } = await checkout(t);
    const { db, record, list, bind } = registration(t);
    const path = join(dir, "plain");
    mkdirSync(path);
    const first = record(path, "first");
    assert.equal(first.generation, null);
    const { git } = init("plain");
    assert.deepEqual(list(path), ["first"]);
    const linked = join(dir, "peer");
    git("worktree", "add", "--quiet", "--detach", linked);
    assert.deepEqual(list(linked), []);
    for (const stamp of ["invalid", "2000-01-01T00:00:00Z"]) {
      db.prepare("UPDATE scans SET target_revision='rev',started_at=?").run(
        stamp,
      );
      assert.throws(() => bind(path), /no longer matches/);
      assert.deepEqual(list(path), []);
    }
    db.exec(
      "UPDATE scans SET target_revision='unversioned',started_at=created_at",
    );
    const second = record(path, "second");
    assert.equal(second.id, first.id);
    assert.ok(second.generation);
    assert.deepEqual(list(path), ["first", "second"]);
    assert.deepEqual(list(linked), ["second"]);
    assert.equal(
      db
        .prepare("SELECT repository_identity FROM security_targets WHERE id=?")
        .get(first.id)?.repository_identity,
      null,
    );
    assert.equal(
      db
        .prepare("SELECT repository_generation FROM scans WHERE id='first'")
        .get()?.repository_generation,
      null,
    );
  },
);

test(
  "a concurrent binding cannot be overwritten by a target inspected before it gained history",
  linux,
  async (t) => {
    const { dir, init } = await checkout(t);
    const { db, bind, now } = registration(t);
    const path = join(dir, "older");
    mkdirSync(path);
    bind(path).register(now);
    init("older");
    const prepared = bind(path);
    db.exec("UPDATE security_targets SET repository_identity='replacement'");
    assert.throws(
      () => prepared.register(now),
      /changed while it was being registered/,
    );
    assert.equal(
      db.prepare("SELECT repository_identity FROM security_targets").get()
        ?.repository_identity,
      "replacement",
    );
  },
);

test(
  "a filesystem-root launch directory does not hide the installed Git",
  linux,
  async (t) => {
    const { root } = await checkout(t);
    const { record, list, scope } = registration(t);
    const cwd = process.cwd();
    t.after(() => process.chdir(cwd));
    process.chdir("/");
    record(root, "first");
    for (const configured of [gitPath, undefined]) {
      const restore = replaceEnvironment({ CODEX_SECURITY_GIT: configured });
      try {
        assert.equal(scope(root)?.checkout?.root, root);
        assert.deepEqual(list(root), ["first"]);
      } finally {
        restore();
      }
    }
  },
);

test(
  "a deleted checkout behind a moved parent does not hide another checkout's scans",
  { skip: process.platform === "win32" },
  async (t) => {
    const { dir, root, init } = await checkout(t);
    const { record, list } = registration(t);
    const parent = join(dir, "projects");
    const peer = init("projects/peer").root;
    record(root, "first");
    record(peer, "second");

    rmSync(peer, { recursive: true });
    renameSync(parent, parent + "-moved");
    symlinkSync(parent + "-moved", parent);
    delete process.env.CODEX_SECURITY_GIT;
    assert.deepEqual(list(root), ["first"]);
  },
);

test(
  "configured Git cannot be borrowed from another recorded checkout",
  linux,
  async (t) => {
    const { root, init } = await checkout(t);
    const { record, scope } = registration(t);
    const peer = init("sibling").root;
    record(root, "first");
    record(peer, "second");
    const candidate = join(peer, "git");
    symlinkSync(gitPath, candidate);
    process.env.CODEX_SECURITY_GIT = candidate;
    assert.throws(() => scope(root), /outside the protected repository/);
  },
);

test(
  "a legacy unversioned directory can be read through an alias without authorizing Git",
  linux,
  async (t) => {
    const { dir, init } = await checkout(t);
    const { db, record, list, scope } = registration(t);
    const path = join(dir, "plain");
    mkdirSync(path);
    record(path, "plain-scan");
    db.exec("UPDATE security_targets SET git_checkout_root=NULL");
    init("plain");
    const alias = join(dir, "alias");
    symlinkSync(path, alias);
    delete process.env.CODEX_SECURITY_GIT;
    assert.deepEqual(list(alias), ["plain-scan"]);
    assert.equal(scope(alias)?.checkout, undefined);
    db.exec("UPDATE scans SET target_revision='rev'");
    assert.equal(scope(alias), undefined);
    db.exec(
      "UPDATE scans SET target_revision='unversioned',target_device=NULL",
    );
    assert.equal(scope(alias), undefined);
    db.exec("UPDATE scans SET target_inode=NULL");
    assert.equal(scope(alias), undefined);
  },
);

test(
  "explicit Git cannot be borrowed from a rejected checkout after it loses its Git metadata",
  linux,
  async (t) => {
    const { dir, root } = await checkout(t);
    const { db, record, scope } = registration(t);
    record(root, "first");
    const rejected = join(dir, "rejected");
    mkdirSync(rejected);
    db.prepare("UPDATE workspaces SET rejected_checkout_roots_json=?").run(
      JSON.stringify([rejected]),
    );
    const candidate = join(rejected, "git");
    cpSync(gitPath, candidate);
    process.env.CODEX_SECURITY_GIT = candidate;
    assert.throws(() => scope(root), /outside the protected repository/);
  },
);
