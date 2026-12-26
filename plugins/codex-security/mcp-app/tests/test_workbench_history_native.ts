import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, parse, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { filesystemId } from "../src/workbench/git-generation.ts";
import { macVolumes } from "../src/workbench/mac-volume.ts";
import { launchDeepScan } from "./deep-usage-limit-fixture.ts";
import { importModule, importPluginSource } from "./import-module.ts";
import { installedPlugin } from "./support/commands.ts";

const {
  setupTools,
  registerCliScan,
  scanFeedback,
  listRepositories,
  scanLocalRegularFile,
  listUnmatchedScanPairs,
  compareScans,
  listScans,
  checkoutFailure,
  directoryContentDigest,
  worktreeContentDigest,
} = await importModule({
  stdin: {
    contents: `
      export { setupTools } from "./repository-scope";
      export { registerCliScan } from "./scan-registration";
      export { scanFeedback } from "./scan-feedback";
      export { listRepositories } from "./finding-index";
      export { scanLocalRegularFile } from "./finding-artifacts";
      export { compareScans, listUnmatchedScanPairs } from "./scan-comparison";
      export { listScans } from "./scan-list";
      export { checkoutFailure } from "./scan-target";
      export { directoryContentDigest, worktreeContentDigest } from "./checkout-digest";`,
    resolveDir: resolve(import.meta.dirname, "../src/workbench"),
  },
});

function checkout(t: TestContext, source?: string) {
  const root = realpathSync.native(
    mkdtempSync(join(tmpdir(), "native-history-")),
  );
  const repository = join(root, "repository");
  const linked = join(root, "linked checkout");
  const outputs = join(root, "outputs");
  const path = join(root, "workbench.sqlite3");
  const configured = process.env.CODEX_SECURITY_GIT;
  t.after(() => {
    if (configured === undefined) delete process.env.CODEX_SECURITY_GIT;
    else process.env.CODEX_SECURITY_GIT = configured;
    rmSync(root, { recursive: true, force: true, maxRetries: 10 });
  });
  mkdirSync(repository);
  delete process.env.CODEX_SECURITY_GIT;
  const tools = setupTools(repository);
  assert.ok(tools?.git, "could not discover a trusted Git");
  process.env.CODEX_SECURITY_GIT = tools.git;
  const git = (...args: string[]) =>
    execFileSync(tools.git, ["-C", repository, ...args]);
  git("init", "--quiet");
  if (source) {
    writeFileSync(join(repository, source), "fixture");
    git("add", source);
  }
  git(
    "-c",
    "user.name=Fixture",
    "-c",
    "user.email=test@example.invalid",
    "commit",
    "--allow-empty",
    "--no-gpg-sign",
    "-qm",
    "initial",
  );
  git("worktree", "add", "--quiet", "--detach", linked);
  async function start(repository: string, key: string, database = path) {
    const scanDir = join(outputs, key);
    mkdirSync(scanDir, { recursive: true, mode: 0o700 });
    const recipe = {
      repository,
      mode: "standard",
      config: {},
      target: { kind: "repository", paths: [] },
      mock: true,
    };
    return registerCliScan(
      database,
      { repository, scanDir, registration: JSON.stringify({ recipe }) },
      resolve(import.meta.dirname, "../.."),
    );
  }
  return { repository, linked, outputs, path, start, git: tools.git };
}

function completeFirstScanWithFeedback(db: DatabaseSync) {
  db.exec(`
    UPDATE scans SET status='complete', completed_at=started_at;
    INSERT INTO findings(id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
      SELECT 'finding','fp','rule','anchor',started_at,started_at FROM scans;
    INSERT INTO finding_occurrences(id,finding_id,scan_id,title,summary,severity,confidence,remediation,created_at)
      SELECT 'occ','finding',id,'title','summary','high','high','fix',started_at FROM scans;
    INSERT INTO finding_locations(occurrence_id,relative_path,start_line,end_line,sort_order)
      VALUES('occ','source.ts',1,1,0);
    INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at)
      SELECT 'occ','closed','false_positive','reviewed',started_at FROM scans;`);
}

test("fresh and linked scans keep feedback bound to the same Git checkout generation", async (t) => {
  const { repository, linked, outputs, path, start } = checkout(t);
  const first = await start(repository, "first");
  assert.deepEqual(await scanFeedback(path, first.scanId), {
    scanId: first.scanId,
    targetId: first.targetId,
    falsePositives: [],
  });
  const db = new DatabaseSync(path);
  try {
    const row = db
      .prepare(
        "SELECT repository_generation,target_volume_uuid FROM scans WHERE id=?",
      )
      .get(first.scanId)!;
    assert.match(
      String(row.repository_generation),
      process.platform === "linux" || process.platform === "darwin"
        ? /^repository_v3_sha256_/u
        : /^repository_sha256_/u,
    );
    if (process.platform === "darwin") {
      const volumes = macVolumes([repository, join(repository, ".git")]);
      assert.ok(volumes);
      assert.match(volumes[0].uuid, /^(?!0{32})[0-9a-f]{32}$/u);
      assert.equal(volumes[0].uuid, volumes[1].uuid);
      assert.equal(row.target_volume_uuid, volumes[0].uuid);
      assert.ok(volumes[0].created > 0);
      assert.ok(volumes[0].created <= statSync(repository).birthtimeMs / 1000);
    } else {
      assert.equal(row.target_volume_uuid, null);
    }
    completeFirstScanWithFeedback(db);
    const current = await start(linked, "current");
    if (process.platform === "darwin") {
      // A remount changes the numeric device while preserving the UUID.
      db.exec("UPDATE scans SET target_device=target_device+1");
    }
    const feedback = () => scanFeedback(path, current.scanId);
    const { falsePositives } = await feedback();
    assert.equal(falsePositives.length, 1);
    assert.equal(falsePositives[0].sourceScanId, first.scanId);
    const { scans } = await listScans(path, {
      repository: linked,
      scanRoot: outputs,
    });
    assert.equal(scans.length, 2);
    const plan = await listUnmatchedScanPairs(path, { repository: linked });
    assert.equal(plan.scanCount, 1);
    assert.equal(plan.unavailableScans, 1);
    assert.equal((await listRepositories(path, {})).repositories.length, 2);
    db.prepare("UPDATE scans SET target_inode=0 WHERE id=?").run(
      current.scanId,
    );
    assert.deepEqual((await feedback()).falsePositives, []);
    const fakeGit = join(
      repository,
      process.platform === "win32" ? "git.exe" : "git",
    );
    writeFileSync(fakeGit, "fixture", { mode: 0o700 });
    process.env.CODEX_SECURITY_GIT = fakeGit;
    assert.throws(
      () => setupTools(repository, db),
      /outside the protected repository/u,
    );
  } finally {
    db.close();
  }
});

test("a fresh history can register a checkout without rebinding unverified legacy scans", async (t) => {
  const { repository, path, start, git } = checkout(t);
  const legacy = await start(repository, "legacy");
  const db = new DatabaseSync(path);
  try {
    completeFirstScanWithFeedback(db);
    await start(repository, "legacy-second");
    await start(repository, "legacy-third");
    // All three scans started on the same device. Give each a different saved
    // device number, as happens across macOS remounts, while retaining the inode.
    db.exec(`
      UPDATE security_targets SET repository_identity=NULL;
      UPDATE scans SET status='complete', completed_at=started_at,
        repository_generation=NULL, target_volume_uuid=NULL,
        target_device=target_device+rowid;`);
    // On Linux a device change alone does not invalidate the checkout.
    if (process.platform === "linux")
      db.exec("UPDATE scans SET target_inode=0");
  } finally {
    db.close();
  }
  const saved = readFileSync(path);
  for (const key of ["refused", "refused-again"]) {
    await assert.rejects(start(repository, key), /refusing to reuse/);
    assert.deepEqual(readFileSync(path), saved);
  }
  const fresh = join(dirname(path), "fresh", "workbench.sqlite3");
  const scan = await start(repository, "fresh", fresh);
  for (const filters of [{}, { repository }]) {
    const { scans } = await listScans(fresh, filters);
    assert.deepEqual(
      scans.map(({ scanId }: { scanId: string }) => scanId),
      [scan.scanId],
    );
  }
  assert.deepEqual((await scanFeedback(fresh, scan.scanId)).falsePositives, []);
  await assert.rejects(
    compareScans(fresh, {
      beforeScanId: legacy.scanId,
      afterScanId: scan.scanId,
    }),
    /scan not found/,
  );

  const original = join(dirname(path), "original-checkout");
  renameSync(repository, original);
  execFileSync(git, ["clone", "--quiet", "--no-local", original, repository]);
  await assert.rejects(
    start(repository, "replacement", fresh),
    /refusing to reuse/,
  );
  assert.deepEqual(readFileSync(path), saved);
});

// The native report gate rejects skipped tests.
const serials: [type: string, high: bigint][] =
  process.platform === "win32"
    ? [
        ["integer", 1n],
        ["text", 1n << 31n],
      ]
    : [];
for (const [type, high] of serials)
  test(`Windows history saved by Python with ${type} volume serials stays available`, async (t) => {
    const { repository, linked, outputs, path, start } = checkout(t);
    await start(repository, "python");
    const db = new DatabaseSync(path);
    const { dev, ino } = statSync(repository, { bigint: true });
    // Python 3.12 saved the 64-bit serial. libuv reports its low 32 bits.
    function save(low: bigint) {
      const device = filesystemId((high << 32n) | low);
      const directories = [".git", ".git\\objects"].flatMap((name) => {
        const directory = join(repository, name);
        const { ino, birthtimeNs } = statSync(directory, { bigint: true });
        return [directory, device, filesystemId(ino), birthtimeNs];
      });
      const material = ["git-generation-v2", ...directories, "."].join("\0");
      const generation = "repository_sha256_" + hash("sha256", material);
      db.prepare("UPDATE security_targets SET repository_identity=?").run(
        generation,
      );
      db.prepare(
        "UPDATE scans SET target_device=?,repository_generation=?",
      ).run(device, generation);
      assert.equal(
        db.prepare("SELECT typeof(target_device) AS type FROM scans").get()!
          .type,
        type,
      );
      return checkoutFailure(repository, ino, device);
    }
    const list = async (repository: string) =>
      (await listScans(path, { repository, scanRoot: outputs })).scans.length;

    try {
      assert.match(save(dev ^ 1n), /replaced/);
      await assert.rejects(list(repository), /saved scan history/);
      await assert.rejects(start(repository, "other"), /refusing to reuse/);

      assert.equal(save(dev), null);
      assert.equal(await list(repository), 1);
      await start(repository, "node");
      assert.equal(await list(repository), 2);
      assert.equal(await list(linked), 2);

      const { startScan } = await importPluginSource(
        "src/workbench/scan-start.ts",
      );
      const prompt = () =>
        startScan(path, "start-prompt-only-scan", {
          targetPath: repository,
          scanRoot: outputs,
          mode: "standard",
          threadId: "owner",
        });
      const created = await prompt();
      save(dev);
      const joined = await prompt();
      assert.equal(joined.startDisposition, "joined");
      assert.equal(joined.scan.scanId, created.scan.scanId);
    } finally {
      db.close();
    }
  });

if (process.platform === "win32")
  test("Windows Deep Scan target check accepts external Git from the MCP launcher", async (t) => {
    const { repository, path, start, git } = checkout(t, "source.txt");
    await start(repository, "registered");

    // A launcher on another drive would pass even with the root lookup bug.
    const drive = parse(git).root.toLowerCase();
    const staging = [dirname(repository), process.env.USERPROFILE].find(
      (path) =>
        path && parse(realpathSync.native(path)).root.toLowerCase() === drive,
    );
    if (!staging) return t.skip("Set TEMP to a directory on the Git drive");
    const plugin = mkdtempSync(
      join(realpathSync.native(staging), "staged plugin-"),
    );
    t.after(() =>
      rmSync(plugin, { recursive: true, force: true, maxRetries: 10 }),
    );
    const launcher = "launch_codex_security_mcp.cmd";
    const scripts = join(plugin, "scripts");
    mkdirSync(scripts, { recursive: true });
    mkdirSync(join(plugin, "mcp"));
    for (const file of [
      join("scripts", launcher),
      "mcp/server.mjs",
      "mcp/server.mjs.br",
    ])
      copyFileSync(join(installedPlugin, file), join(plugin, file));

    const check = (targetPath: string, selectedGit?: string) =>
      execFileSync(
        process.env.ComSpec!,
        ["/d", "/c", `.\\${launcher}`, "--check-deep-scan-target"],
        {
          cwd: scripts,
          env: {
            ...process.env,
            PATH: dirname(git),
            CODEX_MCP_NODE_PATH: process.execPath,
            CODEX_SECURITY_GIT: selectedGit,
          },
          input: JSON.stringify({
            targetPath,
            includePaths: ["."],
            filePaths: [],
            workbenchDatabasePath: path,
          }),
          encoding: "utf8",
          stdio: "pipe",
        },
      );
    assert.equal(check(repository, git), "ok");
    assert.equal(check(repository), "ok");
    const snapshot = resolve(repository, "..", "snapshot");
    mkdirSync(snapshot);
    writeFileSync(join(snapshot, "source.txt"), "fixture");
    assert.equal(check(snapshot, git), "ok");

    const unsafe = join(repository, "git.exe");
    writeFileSync(unsafe, "fixture");
    for (const target of [repository, snapshot])
      assert.throws(
        () => check(target, unsafe),
        /outside the protected repository/u,
      );
  });

if (process.platform === "win32")
  test("Windows snapshots match the ones saved by the Python workbench", async (t) => {
    const { repository } = checkout(t);
    const root = join(repository, "nested");
    mkdirSync(join(root, "src"), { recursive: true });
    for (const name of ["package.json", "README.md", "src/run.cmd", "src2.js"])
      writeFileSync(join(root, name), "x");
    const link = join(root, "link");
    symlinkSync(join(root, "src"), link, "junction");

    type Field = [label: string, value: string | Buffer];
    function digest(fields: Field[]) {
      const bytes = fields.flatMap(([label, value]) => {
        const header = Buffer.alloc(12 + label.length);
        header.writeUInt32BE(label.length);
        header.write(label, 4);
        header.writeBigUInt64BE(
          BigInt(Buffer.byteLength(value)),
          4 + label.length,
        );
        return [header, Buffer.from(value)];
      });
      return (
        "codex-security-snapshot/v1:sha256:" +
        hash("sha256", Buffer.concat(bytes))
      );
    }
    const entry = (path: string, mode: number, ...fields: Field[]): Field[] => [
      ["path", path],
      ["mode", String(mode)],
      ...fields,
    ];
    const file = (path: string, mode = 0o666) =>
      entry(
        path,
        mode,
        ["kind", "file"],
        ["size", "1"],
        ["content-sha256", hash("sha256", "x", "buffer")],
      );
    const script = file("src/run.cmd", 0o777);
    assert.equal(
      await directoryContentDigest(root),
      digest([
        ["format", "codex-security-directory/v1"],
        ...entry(
          "link",
          0o777,
          ["kind", "symlink"],
          ["content", "\\\\?\\" + readlinkSync(link)],
        ),
        ...file("package.json"),
        ...file("README.md"),
        ...entry("src", 0o777, ["kind", "directory"]),
        ...script,
        ...file("src2.js"),
      ]),
    );

    // Git inventories sorted the complete native path instead.
    rmSync(link);
    const git = process.env.CODEX_SECURITY_GIT!;
    execFileSync(git, ["init", "--quiet", root]);
    const command = join(repository, "run.CMD");
    writeFileSync(command, "x");
    const saved = digest([
      ["format", "codex-security-snapshot/v1"],
      ["tracked-diff", ""],
      ["untracked-path", "nested/"],
      ["untracked-mode", String(0o777)],
      ["untracked-kind", "directory"],
      [
        "untracked-content",
        digest([
          ["format", "codex-security-directory/v1"],
          ...file("README.md"),
          ...file("package.json"),
          ...file("src2.js"),
          ...script,
        ]),
      ],
      ["untracked-path", "run.CMD"],
      ["untracked-mode", String(0o777)],
      ["untracked-kind", "file"],
      ["untracked-size", "1"],
      ["untracked-content-sha256", hash("sha256", "x", "buffer")],
    ]);
    const snapshot = () => worktreeContentDigest(git, repository, ".", saved);
    assert.equal(await snapshot(), saved);
    writeFileSync(command, "y");
    assert.notEqual(await snapshot(), saved);
  });

test("completion accepts trusted local files and refuses redirected directories", (t) => {
  const root = realpathSync.native(
    mkdtempSync(join(tmpdir(), "native-artifacts-")),
  );
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const dir = join(root, "scan");
  mkdirSync(dir, { mode: 0o700 });
  const artifact = "findings.json";
  writeFileSync(join(dir, artifact), "{}", { mode: 0o600 });
  assert.equal(scanLocalRegularFile(dir, artifact, true), true);
  const alias = join(root, "alias");
  symlinkSync(dir, alias, process.platform === "win32" ? "junction" : "dir");
  assert.ok(!scanLocalRegularFile(alias, artifact, true));
  assert.ok(!scanLocalRegularFile(dir, "../scan/findings.json", true));
});

test("a usage-limited Deep Scan resumes only after a hidden edit is restored", async (t) => {
  const { repository, git, path, outputs } = checkout(t, "source.txt");
  const { pause, start } = await launchDeepScan({
    state: dirname(path),
    request: {
      threadId: "owner",
      scope: ".",
      targetPath: repository,
      scanRoot: outputs,
    },
  });
  const { usagePause } = await pause();
  assert.equal(usagePause?.resumeAvailable, true);
  const resume = () => start(usagePause.resumeGeneration);

  const source = join(repository, "source.txt");
  const original = readFileSync(source);
  const runGit = (...args: string[]) =>
    execFileSync(git, args, { cwd: repository });
  runGit("update-index", "--assume-unchanged", "source.txt");
  writeFileSync(source, "changed");
  assert.equal(runGit("status", "--porcelain").length, 0);
  await assert.rejects(resume(), /contents changed/);
  writeFileSync(source, original);
  assert.equal((await resume()).coordinatorDisposition, "adopted");
});
