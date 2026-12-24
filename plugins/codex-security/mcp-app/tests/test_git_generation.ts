import assert from "node:assert/strict";
import childProcess, { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import fs, {
  mkdirSync,
  readFileSync,
  renameSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join, parse, resolve } from "node:path";
import { test } from "node:test";
import {
  enclosingCheckouts,
  filesystemId,
  gitGeneration,
  launchBoundary,
} from "../src/workbench/git-generation.ts";
import { importModule, syncBuiltinMocks } from "./import-module.ts";
import { replaceEnvironment } from "./support/environment.ts";
import { testDirectories } from "./support/temporary-directories.ts";
import { migrationsThrough, open } from "./workbench-database-fixture.ts";

const temporary = testDirectories(test);
const posix = { skip: process.platform === "win32" };
const git = (...args: string[]) => execFileSync("/usr/bin/git", args);

test("a Windows share root stays protected even without a visible .git", (t) => {
  const share = "\\\\server\\share\\";
  t.mock.method(fs.realpathSync, "native", () => share);
  t.mock.method(fs, "lstatSync", () => undefined);
  syncBuiltinMocks(t);
  assert.deepEqual(launchBoundary(share), [share]);
});

for (const marker of ["file", "directory", "EACCES", "EIO"]) {
  test(`a launch root stays protected when .git lookup returns ${marker}`, (t) => {
    const root = parse(fs.realpathSync.native(process.cwd())).root;
    const lstat = fs.lstatSync;
    t.mock.method(fs, "lstatSync", (...args: Parameters<typeof lstat>) => {
      if (String(args[0]) !== join(root, ".git")) return lstat(...args);
      if (marker === "file") return lstat(import.meta.filename);
      if (marker === "directory") return lstat(import.meta.dirname);
      throw Object.assign(new Error(marker), { code: marker });
    });
    syncBuiltinMocks(t);
    assert.deepEqual(launchBoundary(root), [root]);
  });
}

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
    const { generation: exact, volumes } = gitGeneration(root, "/usr/bin/git");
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
      VALUES ('s','w','target',?,?,?,'rev','.','standard','output','running','reporting',?,?,?,?)`,
      ).run(
        root,
        filesystemId(dev),
        filesystemId(ino),
        ...Array(3).fill(new Date().toISOString()),
        old,
      );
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
    assert.equal(scope(offline), volumes ? exact : old);
    renameSync(join(root, ".git/objects"), join(root, ".git/old-objects"));
    mkdirSync(join(root, ".git/objects"));
    assert.equal(scope(offline), undefined);
  },
);

test(
  "macOS volume migration authenticates each mount and defers offline worktrees",
  posix,
  async (t) => {
    const { repo, linked } = await worktrees();
    const volume = "01234567-89ab-cdef-0123-456789abcdef";
    const created = 1600000000;
    let metadata = [volume, created];
    const original = childProcess.execFileSync;
    t.mock.method(
      childProcess,
      "execFileSync",
      (file: string, args: string[], options: object) => {
        if (file !== "/usr/bin/osascript") return original(file, args, options);
        return JSON.stringify(args.slice(4).map(() => metadata));
      },
    );
    syncBuiltinMocks(t);
    const app = await importModule({
      define: { "process.platform": '"darwin"' },
      stdin: {
        contents: `
        import { nativeImageMagic } from "../helpers/inventory-git";
        nativeImageMagic.add(0x7f454c46);
        export { applyMigrations } from "./migrations";
        export { repositoryScope, setupTools } from "./repository-scope";
        export { stableTargetId } from "./repository-migrations";
        export { targetBinding } from "./workspace-setup";
        export { findingGroups } from "./finding-groups";
        export { checkoutFailure } from "./scan-target";
        export { gitGeneration } from "./git-generation";`,
        resolveDir: resolve(import.meta.dirname, "../src/workbench"),
      },
    });
    t.after(replaceEnvironment({ CODEX_SECURITY_GIT: "/usr/bin/git" }));
    const identity = app.gitGeneration(repo, "/usr/bin/git");
    assert.match(identity.generation, /^repository_v3_sha256_/);
    const db = open(t, ":memory:", migrationsThrough(85));
    const timestamp = new Date().toISOString();
    const old = (device: bigint, rounded = false) => {
      const fields = [join(repo, ".git"), join(repo, ".git/objects")].flatMap(
        (path) => {
          const info = statSync(path, { bigint: true });
          const ns = info.birthtimeNs;
          const seconds =
            Number(ns / 1_000_000_000n) + Number(ns % 1_000_000_000n) * 1e-9;
          return [
            path,
            filesystemId(device),
            filesystemId(info.ino),
            rounded ? BigInt(Math.trunc(seconds * 1e9)) : ns,
          ];
        },
      );
      return (
        "repository_sha256_" +
        hash("sha256", ["git-generation-v2", ...fields, "."].join("\0"))
      );
    };
    // Python kept a trailing slash in drafts while hashing the normalized
    // target. An unscanned draft has no saved device to infer after remount.
    const draft = open(t, ":memory:", migrationsThrough(85));
    const targetId = app.stableTargetId(repo);
    const device = statSync(join(repo, ".git"), { bigint: true }).dev;
    draft
      .prepare(
        `INSERT INTO security_targets(id,current_path,display_name,repository_identity,created_at,updated_at)
       VALUES (?,?,'repo',?,?,?)`,
      )
      .run(targetId, repo + "/", old(device + 1n), timestamp, timestamp);
    draft
      .prepare(
        `INSERT INTO workspaces(id,target_id,target_path,created_at,updated_at)
       VALUES ('draft',?,?,?,?)`,
      )
      .run(targetId, repo + "/", timestamp, timestamp);
    app.applyMigrations(draft);
    const bindDraft = () =>
      app.targetBinding(
        draft,
        { targetPath: repo, targetMetadata: { isGit: true } },
        app.setupTools(repo, draft),
      );
    assert.throws(bindDraft, /refusing to reuse/);
    draft
      .prepare("UPDATE security_targets SET repository_identity=?")
      .run(old(device, true));
    bindDraft().register(timestamp);
    assert.equal(
      draft.prepare("SELECT target_path FROM workspaces").get()!.target_path,
      repo,
    );
    assert.equal(
      draft.prepare("SELECT repository_identity FROM security_targets").get()!
        .repository_identity,
      identity.generation,
    );

    for (const [id, path] of [
      ["repo", repo],
      ["linked", linked],
    ]) {
      db.prepare(
        `INSERT INTO security_targets(id,current_path,display_name,repository_identity,git_checkout_root,created_at,updated_at)
      VALUES (?,?,'repo',?,?,?,?)`,
      ).run(id, path, old(123n, true), path, timestamp, timestamp);
      const { ino } = statSync(path, { bigint: true });
      const insert =
        db.prepare(`INSERT INTO scans(id,workspace_id,target_id,target_path,target_device,target_inode,target_revision,scope,mode,
      scan_dir,status,phase,started_at,created_at,updated_at,repository_generation)
      VALUES (?,?,?,?,?,?,'rev','.','standard',?,'running','reporting',?,?,?,?)`);
      for (const device of [123n, 456n, 789n]) {
        const key = id + device;
        db.prepare(
          "INSERT INTO workspaces(id,target_id,created_at,updated_at) VALUES (?,?,?,?)",
        ).run(key, id, timestamp, timestamp);
        insert.run(
          key,
          key,
          id,
          path,
          device,
          filesystemId(ino),
          key,
          timestamp,
          timestamp,
          timestamp,
          device === 789n ? null : old(device, device === 123n),
        );
      }
    }
    const scope = (path: string) =>
      app.repositoryScope(db, path, new TextDecoder());
    const count = (path: string) => {
      const { clause, values } = scope(path);
      return db
        .prepare("SELECT count(*) AS n FROM scans WHERE " + clause)
        .get(...values)!.n;
    };
    const rows = (target: string) =>
      db
        .prepare(
          "SELECT repository_generation,target_volume_uuid FROM scans WHERE target_id=? ORDER BY id",
        )
        .all(target);
    renameSync(linked, linked + "-away");
    try {
      app.applyMigrations(db);
      assert.equal(rows("repo")[0].repository_generation, identity.generation);
      assert.equal(rows("linked")[0].target_volume_uuid, null);
      assert.equal(rows("linked")[1].repository_generation, old(456n));
      assert.equal(count(repo), 5);
      // The original dismissal belongs to an offline worktree. Its two
      // verified v2 fingerprints and the upgraded checkout share one decision.
      db.exec(`
        INSERT INTO findings(id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
          SELECT 'finding','fp','rule','anchor',started_at,started_at FROM scans WHERE id='repo123';
        INSERT INTO finding_occurrences(id,finding_id,scan_id,title,summary,severity,confidence,remediation,created_at)
          SELECT id,'finding',id,'title','summary','high','high','fix',started_at
          FROM scans WHERE id IN ('linked123','linked456','repo123');
        INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at)
          SELECT 'linked456','closed','false_positive','reviewed',started_at FROM scans WHERE id='linked456';
      `);
      const decision = () => {
        const { groups, root, status } = app.findingGroups(db, scope(repo));
        const current = groups.get(root("repo123"));
        return [current.count, status(current), current.decision?.id];
      };
      assert.deepEqual(decision(), [3, "closed", "linked456"]);
      // A confirmed comparison can connect distinct finding IDs across the
      // same verified generations. The dismissal follows the comparison.
      db.exec(`
        INSERT INTO findings(id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
          SELECT 'renamed','fp2','rule','anchor2',started_at,started_at FROM scans WHERE id='linked456';
        UPDATE finding_occurrences SET finding_id='renamed' WHERE id='linked456';
        INSERT INTO scan_comparisons VALUES ('linked456','repo123','{}','then','then');
        INSERT INTO scan_comparison_matches VALUES ('linked456','repo123','linked456','repo123','confirmed');
      `);
      assert.deepEqual(decision(), [3, "closed", "linked456"]);
      // A digest that no longer authenticates must not transfer its decision.
      db.prepare(
        "UPDATE scans SET repository_generation=? WHERE id='linked456'",
      ).run(old(999n));
      assert.deepEqual(decision(), [2, "open", undefined]);
      db.prepare(
        "UPDATE scans SET repository_generation=? WHERE id='linked456'",
      ).run(old(456n));
    } finally {
      renameSync(linked + "-away", linked);
    }
    // Both old fingerprints must work on the first read, before registration.
    assert.equal(count(linked), 5);
    metadata = [volume, Date.now() / 1000 + 60];
    assert.equal(scope(linked), undefined, "restored Git volume");
    metadata = [volume, created];
    db.exec("UPDATE scans SET target_device=999 WHERE id='linked456'");
    assert.equal(scope(linked), undefined, "wrong device for this fingerprint");
    db.exec("UPDATE scans SET target_device=456 WHERE id='linked456'");
    const binding = app.targetBinding(
      db,
      { targetPath: linked, targetMetadata: { isGit: true } },
      app.setupTools(linked, db),
    );
    binding.register(timestamp);
    assert.equal(count(linked), 5);
    for (const row of rows("linked"))
      assert.equal(row.target_volume_uuid, volume.replaceAll("-", ""));
    assert.equal(rows("linked")[1].repository_generation, identity.generation);
    assert.equal(rows("linked")[2].repository_generation, null);
    const { ino, dev } = statSync(linked, { bigint: true });
    assert.equal(app.checkoutFailure(linked, ino, 123n, binding.volume), null);
    metadata = [volume, Date.now() / 1000 + 60];
    assert.equal(scope(linked), undefined, "restored after the upgrade");
    metadata = ["f1234567-89ab-cdef-0123-456789abcdef", created];
    assert.equal(scope(linked), undefined);
    assert.match(
      app.checkoutFailure(linked, ino, dev, binding.volume),
      /replaced/,
    );
    metadata = [volume, created];
    db.exec("UPDATE scans SET target_inode=0 WHERE id='linked123'");
    assert.equal(scope(linked), undefined);
    db.prepare("UPDATE scans SET target_inode=? WHERE id='linked123'").run(ino);
    renameSync(join(repo, ".git/objects"), join(repo, ".git/old-objects"));
    mkdirSync(join(repo, ".git/objects"));
    assert.equal(scope(linked), undefined);
  },
);

test(
  "Git beside the loaded plugin is trusted only for scans started there",
  posix,
  async (t) => {
    // Homebrew installs Git and npm's global packages in its prefix, which is
    // a Git checkout. The Deep Scan engine starts in the loaded plugin.
    const outer = await temporary.create("homebrew-");
    const prefix = join(outer, "brew");
    git("init", "-q", prefix);
    const plugin = join(prefix, "lib/node_modules/plugin");
    mkdirSync(join(plugin, "mcp"), { recursive: true });
    mkdirSync(join(prefix, "Cellar/git/1/bin"), { recursive: true });
    const cellarGit = join(prefix, "Cellar/git/1/bin/git");
    fs.copyFileSync("/usr/bin/git", cellarGit);
    mkdirSync(join(prefix, "bin"));
    symlinkSync("../Cellar/git/1/bin/git", join(prefix, "bin/git"));
    const app = await importModule({
      define: {
        __dirname: JSON.stringify(join(plugin, "mcp")),
        "process.execPath": JSON.stringify(
          join(prefix, "Cellar/node/1/bin/node"),
        ),
      },
      stdin: {
        contents: `
        export { applyMigrations } from "./migrations";
        export { stableTargetId } from "./repository-migrations";
        export { setupTools } from "./repository-scope";`,
        resolveDir: resolve(import.meta.dirname, "../src/workbench"),
      },
    });
    const brewGit = join(prefix, "bin/git");
    t.after(replaceEnvironment({ CODEX_SECURITY_GIT: brewGit }));
    const cwd = process.cwd();
    t.after(() => process.chdir(cwd));
    const repo = await temporary.create("repo-");
    git("init", "-q", repo);
    const refused = /outside the protected repository/;

    process.chdir(plugin);
    assert.equal(app.setupTools(repo).git, cellarGit);
    fs.unlinkSync(brewGit);
    assert.equal(app.setupTools(repo).git, "");
    process.env.CODEX_SECURITY_GIT = cellarGit;
    assert.equal(app.setupTools(repo).git, cellarGit);
    process.env.CODEX_SECURITY_GIT = brewGit;
    symlinkSync("../Cellar/git/1/bin/git", brewGit);
    for (const target of [prefix, join(prefix, "lib")])
      assert.throws(() => app.setupTools(target), refused);
    const database = open(t);
    database
      .prepare(
        `INSERT INTO security_targets
      (id,current_path,display_name,created_at,updated_at,git_checkout_root)
      VALUES (?,?,'repo','created','updated',?)`,
      )
      .run(app.stableTargetId(repo), repo, repo);
    database
      .prepare(
        "INSERT INTO workspaces (id,target_path,created_at,updated_at) VALUES ('ws',?,'created','updated')",
      )
      .run(repo);
    database.exec("DROP INDEX scans_by_target");
    app.applyMigrations(database);
    const { identity } = database
      .prepare("SELECT repository_identity AS identity FROM security_targets")
      .get()!;
    assert.equal(typeof identity, "string");

    // The SDK may also select a project-local wrapper on PATH.
    const bin = join(prefix, "node_modules/.bin");
    mkdirSync(bin, { recursive: true });
    const script = join(bin, "git");
    writeFileSync(script, "#!/bin/sh\nexit 1\n", { mode: 0o755 });
    process.env.CODEX_SECURITY_GIT = script;
    assert.throws(() => app.setupTools(repo), refused);
    process.env.CODEX_SECURITY_GIT = brewGit;
    process.chdir(prefix);
    assert.throws(() => app.setupTools(repo), refused);
    process.chdir(plugin);
    mkdirSync(join(plugin, "bin"));
    symlinkSync("/usr/bin/git", join(plugin, "bin/git"));
    process.env.CODEX_SECURITY_GIT = join(plugin, "bin/git");
    assert.throws(() => app.setupTools(repo), refused);

    // A portable installation inside a project cannot exempt that project.
    process.env.CODEX_SECURITY_GIT = brewGit;
    git("init", "-q", outer);
    assert.throws(() => app.setupTools(repo), refused);
  },
);
