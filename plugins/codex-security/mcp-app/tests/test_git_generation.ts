import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import {
  mkdirSync,
  readFileSync,
  renameSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { after, test } from "node:test";
import {
  enclosingCheckouts,
  filesystemId,
  gitGeneration,
} from "../src/workbench/git-generation.ts";
import { importModule } from "./import-module.ts";
import { replaceEnvironment } from "./support/fake-codex-source.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import { migrationsThrough, open } from "./workbench-database-fixture.ts";

const temporary = createTemporaryDirectories(true);
after(() => temporary.cleanup());
const posix = { skip: process.platform === "win32" };
const git = (...args: string[]) => execFileSync("/usr/bin/git", args);

test("a file in a saved path does not hide an enclosing checkout", async () => {
  const root = await temporary.create("checkout-");
  writeFileSync(join(root, ".git"), "gitdir: elsewhere");
  writeFileSync(join(root, "component"), "replacement");
  const path = join(root, "component", "nested");
  assert.equal(enclosingCheckouts(path).next().value, root);
});

async function worktrees() {
  const dir = await temporary.create("git-worktrees-");
  const repo = join(dir, "repo");
  const linked = join(dir, "linked");
  git("init", "-q", repo);
  git(
    "-C",
    repo,
    "-c",
    "user.name=Fixture",
    "-c",
    "user.email=fixture@example.invalid",
    "commit",
    "--allow-empty",
    "--no-gpg-sign",
    "-qm",
    "fixture",
  );
  git("-C", repo, "worktree", "add", "--quiet", "--detach", linked);
  return {
    dir,
    repo,
    linked,
    backlink: join(repo, ".git/worktrees/linked/gitdir"),
  };
}

test(
  "a sibling worktree with a raw-byte name neither hides the checkout nor authorizes its Unicode lookalike",
  { skip: process.platform !== "linux" },
  async () => {
    const { dir, repo, linked, backlink } = await worktrees();
    const generation = (path: string) =>
      gitGeneration(path, "/usr/bin/git", "/usr/bin/stat")?.generation;
    const expected = generation(repo);
    assert.ok(expected);
    const raw = Buffer.concat([Buffer.from(join(dir, "bad")), Buffer.of(0xff)]);
    renameSync(linked, raw);
    writeFileSync(backlink, Buffer.concat([raw, Buffer.from("/.git\n")]));
    assert.equal(generation(repo), expected);

    // The old registration still names the raw bytes after this move.
    const lookalike = join(dir, "bad\ufffd");
    renameSync(raw, lookalike);
    assert.equal(generation(lookalike), undefined);
  },
);

test(
  "Git without worktree list -z requires both sides of the worktree binding",
  posix,
  async () => {
    const { dir, repo, linked, backlink } = await worktrees();
    const wrapper = join(dir, "git");
    const simulate = (status: number) =>
      writeFileSync(
        wrapper,
        `#!/bin/sh
case "$*" in *"worktree list --porcelain -z") exit ${status};; esac
exec /usr/bin/git "$@"
`,
        { mode: 0o700 },
      );
    const generation = (path: string) =>
      gitGeneration(path, wrapper, "/usr/bin/stat")?.generation;
    simulate(128);
    assert.equal(generation(repo), undefined);
    simulate(129);
    const main = generation(repo);
    assert.ok(main);
    assert.equal(generation(linked), main);
    writeFileSync(backlink, join(repo, ".git") + "\n");
    assert.equal(generation(linked), undefined);

    const separate = join(dir, "separate");
    const admin = join(dir, "metadata");
    git("init", "-q", "--separate-git-dir", admin, separate);
    const included = join(dir, "include");
    git("config", "--file", included, "core.worktree", separate);
    git("-C", separate, "config", "include.path", included);
    assert.equal(generation(separate), undefined);
    git("-C", separate, "config", "--unset", "include.path");
    git("-C", separate, "config", "core.worktree", "../separate");
    const valid = generation(separate);
    assert.ok(valid);
    git("-C", separate, "config", "--unset", "core.worktree");
    git("-C", separate, "config", "extensions.worktreeConfig", "true");
    git("-C", separate, "config", "--worktree", "core.worktree", separate);
    assert.equal(generation(separate), valid);
    const forged = join(dir, "forged");
    mkdirSync(forged);
    writeFileSync(join(forged, ".git"), readFileSync(join(separate, ".git")));
    assert.equal(generation(forged), undefined);
  },
);

test(
  "macOS history upgrades floating-point birth times only for the original owner",
  posix,
  async (t) => {
    const { applyMigrations, repositoryScope, gitGeneration } =
      await importModule({
        define: { "process.platform": '"darwin"' },
        stdin: {
          contents: `
        import { nativeImageMagic } from "../helpers/inventory-git";
        nativeImageMagic.add(0x7f454c46); // Allow the host Git on Linux.
        export { applyMigrations } from "./migrations";
        export { repositoryScope } from "./repository-scope";
        export { gitGeneration } from "./git-generation";`,
          resolveDir: resolve(import.meta.dirname, "../src/workbench"),
        },
      });
    t.after(replaceEnvironment({ CODEX_SECURITY_GIT: "/usr/bin/git" }));
    const root = await temporary.create("mac-history-");
    git("init", "-q", root);
    const exact = gitGeneration(root, "/usr/bin/git").generation;
    const fields = [join(root, ".git"), join(root, ".git", "objects")].flatMap(
      (path) => {
        const { dev, ino, birthtimeNs } = statSync(path, { bigint: true });
        const seconds =
          Number(birthtimeNs / 1000000000n) +
          Number(birthtimeNs % 1000000000n) * 1e-9;
        return [
          path,
          filesystemId(dev),
          filesystemId(ino),
          BigInt(Math.trunc(seconds * 1e9)),
        ];
      },
    );
    const old =
      "repository_sha256_" +
      hash("sha256", ["git-generation-v2", ...fields, "."].join("\0"));
    if (old === exact)
      return t.skip(
        "This filesystem already reports exactly representable times",
      );
    const { dev, ino } = statSync(root, { bigint: true });
    const fixture = () => {
      const db = open(t, ":memory:", migrationsThrough(83));
      db.prepare(
        `INSERT INTO security_targets(id,current_path,display_name,repository_identity,git_checkout_root,created_at,updated_at)
      VALUES ('target',?,'repo',?,?,'created','updated')`,
      ).run(root, old, root);
      db.exec(
        "INSERT INTO workspaces(id,target_id,created_at,updated_at) VALUES ('w','target','created','updated')",
      );
      db.prepare(
        `INSERT INTO scans(id,workspace_id,target_id,target_path,target_device,target_inode,target_revision,scope,mode,
        scan_dir,status,phase,started_at,created_at,updated_at,repository_generation)
      VALUES ('s','w','target',?,?,?,'rev','.','standard','output','running','reporting','started','created','updated',?)`,
      ).run(root, filesystemId(dev), filesystemId(ino), old);
      return db;
    };
    const db = fixture();
    // A release carrying the independent replay migration must still backfill 84.
    applyMigrations(db, [migrationsThrough(85).at(-1)!]);
    applyMigrations(db);
    assert.equal(
      db.prepare("SELECT repository_generation FROM scans").get()
        ?.repository_generation,
      exact,
    );
    assert.equal(
      db.prepare("SELECT repository_identity FROM security_targets").get()
        ?.repository_identity,
      exact,
    );
    const scope = (db: ReturnType<typeof fixture>) =>
      repositoryScope(db, root, new TextDecoder())?.generation;
    assert.equal(scope(db), exact);

    const stale = fixture();
    stale.exec("UPDATE scans SET target_inode = 0");
    applyMigrations(stale);
    assert.equal(
      stale.prepare("SELECT repository_generation FROM scans").get()
        ?.repository_generation,
      old,
    );
    assert.equal(scope(stale), undefined);

    const offline = fixture();
    renameSync(root, root + "-away");
    try {
      applyMigrations(offline);
    } finally {
      renameSync(root + "-away", root);
    }
    assert.equal(scope(offline), old);
    renameSync(join(root, ".git/objects"), join(root, ".git/old-objects"));
    mkdirSync(join(root, ".git/objects"));
    assert.equal(scope(offline), undefined);
  },
);
