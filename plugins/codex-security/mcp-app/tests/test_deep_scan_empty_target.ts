import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { once } from "node:events";
import { createServer, type AddressInfo } from "node:net";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  chmod,
  mkdir,
  rm,
  symlink,
  readFile,
  writeFile,
  rename,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { after, test } from "node:test";
import type { DeepScanRunState } from "../src/deep-scan/types.js";
import { decodePosixBytes } from "../src/helpers/posix-path.ts";
import {
  createCoordinator,
  eventually,
  FakeExecutor,
  FakeStore,
  fixtureRun,
  runCoordinator,
  temporaryDirectories,
} from "./deep_scan_coordinator_fixture.ts";
import { bundledMcpServerUrl, importSource } from "./import-module.ts";
import { replaceEnvironment, saveEnvironment } from "./support/environment.ts";

const server = fileURLToPath(bundledMcpServerUrl);
const native = process.platform === "linux" && existsSync("/proc/self/fd");
const { checkFreshTarget } = await importSource("src/deep-scan/engine.ts", {
  define: { __filename: JSON.stringify(server) },
});

const { checkSelectedTargets } = await importSource(
  "src/deep-scan/selected-targets.ts",
);

function inspect(run: DeepScanRunState) {
  return checkFreshTarget(run, new AbortController().signal);
}

after(() => temporaryDirectories.cleanup());

test("a directory tree emptied after registration dispatches no workers", async () => {
  const fixture = await fixtureRun();
  await mkdir(join(fixture.run.targetPath, "first", "nested"), {
    recursive: true,
  });
  await mkdir(join(fixture.run.targetPath, "second"));
  const source = join(fixture.run.targetPath, "first", "nested", "source.py");
  await writeFile(source, "");
  // A registration-time inventory count remains positive after its file is removed.
  Object.assign(fixture.run, { scopeFileCount: 1 });
  await rm(source);
  const executor = new FakeExecutor();
  const outcome = await runCoordinator(
    fixture,
    new FakeStore(fixture.run),
    executor,
    {
      checkFreshTarget: inspect,
    },
  );
  assert.equal(executor.discoveryCalls, 0);
  assert.equal(outcome.status, "failed");
  assert.match(outcome.error ?? "", /target is empty.*no security audit/iu);
  await writeFile(source, "");
  await inspect(fixture.run);
  await assert.rejects(
    inspect({ ...fixture.run, excludePaths: ["first/nested"] }),
    /target is empty/iu,
  );
});

test(
  "fresh admission handles raw directory entries and selected links",
  { skip: !native },
  async () => {
    const { run } = await fixtureRun();
    await mkdir(run.targetPath);
    const raw = Buffer.concat([
      Buffer.from(run.targetPath + "/"),
      Buffer.from([0xff]),
    ]);
    await mkdir(raw);
    await assert.rejects(inspect(run), /target is empty/iu);

    // A nested dangling link counts as content, but may never be explicitly selected.
    await symlink("missing", Buffer.concat([raw, Buffer.from("/link")]));
    const restore = saveEnvironment(["NODE_OPTIONS"]);
    try {
      // Process startup overrides must not load code from the target.
      process.env.NODE_OPTIONS = "--require=./missing-target-preload.js";
      await inspect(run);
    } finally {
      restore();
    }
    run.includePaths = [".", "\udcff/link"];
    await assert.rejects(inspect(run), /symbolic links/iu);
  },
);

test(
  "filesystem errors keep their errno and path, and a directory cannot replace a selected file",
  { skip: !native },
  async () => {
    const { run } = await fixtureRun();
    await mkdir(run.targetPath);
    await writeFile(join(run.targetPath, "file"), "");
    execFileSync("mkfifo", [join(run.targetPath, "pipe")]);
    for (const [selection, diagnostic] of [
      ["file/child", /ENOTDIR/],
      ["pipe", /Expected a regular file or directory/],
      ["missing", /ENOENT/],
    ] as const) {
      run.includePaths = ["file", selection];
      await assert.rejects(inspect(run), (error: Error) => {
        assert.match(error.message, diagnostic);
        assert.ok(
          error.message.includes(join(run.targetPath, selection)),
          error.message,
        );
        return true;
      });
    }
    run.filePaths = ["missing"];
    await mkdir(join(run.targetPath, "missing"));
    await assert.rejects(inspect(run), /no longer a regular file/iu);
  },
);

test(
  "fresh admission preserves the configured Git loader paths",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { run } = await fixtureRun();
    await mkdir(run.targetPath);
    git(run.targetPath, "init", "-q");
    await writeFile(join(run.targetPath, "source.ts"), "");
    const launcher = join(dirname(run.targetPath), "configured-git");
    await writeFile(
      launcher,
      '#!/bin/sh\n[ "$LD_LIBRARY_PATH" = "$0.libs" ] || exit 127\nexec git "$@"\n',
      { mode: 0o755 },
    );
    t.after(
      replaceEnvironment({
        CODEX_SECURITY_GIT: launcher,
        LD_LIBRARY_PATH: launcher + ".libs",
        NODE_OPTIONS: "--require=./missing-target-preload.js",
      }),
    );
    check(run.targetPath);
    await inspect(run);
  },
);

for (const setting of ["GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"]) {
  test(`fresh admission honors inline Git exclusions via ${setting}`, async (t) => {
    const { run } = await fixtureRun();
    const root = dirname(run.targetPath);
    const globalConfig = join(root, "gitconfig");
    const excludes = join(root, "global-ignore");
    t.after(
      replaceEnvironment({
        GIT_CONFIG_GLOBAL: globalConfig,
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_COUNT: undefined,
        GIT_CONFIG_PARAMETERS: undefined,
        NODE_OPTIONS: "--require=./missing-target-preload.js",
      }),
    );
    await mkdir(run.targetPath);
    git(run.targetPath, "init", "-q");
    await writeFile(excludes, "*.ts\n");
    git(
      run.targetPath,
      "config",
      "--file",
      globalConfig,
      "core.excludesFile",
      excludes.replaceAll("\\", "/"),
    );
    await writeFile(join(run.targetPath, "source.ts"), "");
    await writeFile(join(run.targetPath, ".git", "empty-ignore"), "");
    await assert.rejects(inspect(run), /target is empty/iu);

    const restore = replaceEnvironment(
      setting === "GIT_CONFIG_COUNT"
        ? {
            GIT_CONFIG_COUNT: "2",
            GIT_CONFIG_KEY_0: "core.excludesFile",
            GIT_CONFIG_VALUE_0: excludes,
            GIT_CONFIG_KEY_1: "core.excludesFile",
            GIT_CONFIG_VALUE_1: ".git/empty-ignore",
          }
        : { GIT_CONFIG_PARAMETERS: "'core.excludesFile=.git/empty-ignore'" },
    );
    try {
      // The host inventory and the child admission check must agree.
      check(run.targetPath);
      await inspect(run);
    } finally {
      restore();
    }
  });
}

test("only registered paths determine whether the target is empty", async () => {
  const { run } = await fixtureRun();
  run.includePaths = ["left", "right"];
  const left = join(run.targetPath, "left");
  const right = join(run.targetPath, "right");
  await mkdir(left, { recursive: true });
  await mkdir(right);
  await writeFile(join(run.targetPath, "outside.py"), "");
  const git = (...args: string[]) =>
    execFileSync("git", ["-C", run.targetPath, ...args], { stdio: "pipe" });
  git("init", "-q");
  git("add", "outside.py");
  git(
    "-c",
    "user.name=Fixture",
    "-c",
    "user.email=fixture@example.com",
    "-c",
    "commit.gpgsign=false",
    "commit",
    "-qm",
    "outside selection",
  );
  await assert.rejects(
    inspect({ ...run, targetPath: left, includePaths: undefined }),
    /target is empty.*no security audit/iu,
  );
  await assert.rejects(inspect(run), /target is empty.*no security audit/iu);

  const ignored = "right/generated.py";
  await writeFile(join(run.targetPath, ".gitignore"), "*.py\n");
  await writeFile(join(run.targetPath, ignored), "");
  await assert.rejects(inspect(run), /no security audit/iu);

  const explicit = { ...run, includePaths: [ignored], filePaths: [ignored] };
  await inspect(explicit);
  await assert.rejects(
    inspect({ ...explicit, excludePaths: ["right"] }),
    /target is empty/iu,
  );
  git("add", "-f", "--", ignored);
  await assert.rejects(
    inspect({ ...run, excludePaths: [ignored] }),
    /target is empty/iu,
  );
  await inspect({ ...run, excludePaths: ["right/generated"] });

  await rm(left, { recursive: true });
  await writeFile(left, "");
  run.includePaths = ["left"];
  run.filePaths = ["left"];
  await inspect(run);
});

test("a usable selection cannot mask a replaced file or an unsafe sibling", async () => {
  const { run } = await fixtureRun();
  await mkdir(run.targetPath);
  await writeFile(join(run.targetPath, "first"), "");
  const external = join(dirname(run.targetPath), "external");
  await mkdir(external);
  await writeFile(join(external, "source.py"), "");
  await symlink(
    external,
    join(run.targetPath, "link"),
    process.platform === "win32" ? "junction" : "dir",
  );
  await mkdir(join(run.targetPath, "was-file"));
  for (const [sibling, error] of [
    ["missing", /no such file|not found|cannot find/iu],
    ["link", /symbolic link|outside|reparse|symlink/iu],
    ["../external", /inside|outside|relative|escapes/iu],
    ["was-file", /regular file/iu],
  ] as const) {
    run.includePaths = ["first", sibling];
    run.filePaths = sibling === "was-file" ? ["first", sibling] : ["first"];
    await assert.rejects(inspect(run), error);
  }
});

test(
  "an unreadable directory preserves its diagnostic unless a sibling can be scanned",
  { skip: process.platform === "win32" || process.getuid?.() === 0 },
  async () => {
    const { run } = await fixtureRun();
    const denied = join(run.targetPath, "denied");
    await mkdir(denied, { recursive: true });
    await writeFile(join(run.targetPath, "ok"), "");
    await chmod(denied, 0);
    try {
      run.includePaths = ["denied"];
      await assert.rejects(inspect(run), /permission denied|EACCES/iu);
      run.includePaths.push("ok");
      await inspect(run);
    } finally {
      await chmod(denied, 0o700);
    }
  },
);

test(
  "a POSIX directory and entry retain their original filesystem bytes",
  { skip: process.platform === "win32" },
  async () => {
    const { run } = await fixtureRun();
    const name =
      process.platform === "darwin" ? Buffer.from("雪") : Buffer.from([0xff]);
    const directory = Buffer.concat([Buffer.from(run.targetPath + "/"), name]);
    await mkdir(directory, { recursive: true });
    await writeFile(Buffer.concat([directory, Buffer.from("/"), name]), "");
    run.includePaths = [decodePosixBytes(name)];
    await inspect(run);
  },
);

test(
  "Windows distinguishes a lone surrogate from its replacement character",
  { skip: process.platform !== "win32" },
  async () => {
    const { run } = await fixtureRun();
    await mkdir(run.targetPath);
    run.includePaths = ["selected-\ud800"];
    const selected = join(run.targetPath, run.includePaths[0]!);
    const replacement = join(run.targetPath, "selected-\ufffd");
    await mkdir(replacement);
    await writeFile(join(replacement, "source.ts"), "");
    assert.notEqual(selected, replacement);
    await assert.rejects(inspect(run), /invalid|ENOENT|inside repo|Unicode/iu);
  },
);

for (const stop of ["cancellation", "deadline"]) {
  test(
    `a blocked nested directory read cannot delay ${stop}`,
    { timeout: 15_000 },
    async (t) => {
      const fixture = await fixtureRun();
      const { run } = fixture;
      const blockedPath = join(run.targetPath, "nested");
      await mkdir(blockedPath, { recursive: true });
      const scripts = join(fixture.pluginRoot, "scripts");
      await mkdir(scripts, { recursive: true });
      const listener = createServer();
      t.after(() => {
        listener.close();
      });
      listener.listen(0, "127.0.0.1");
      await once(listener, "listening");
      const { port } = listener.address() as AddressInfo;
      const pidFile = join(dirname(run.targetPath), "helper.pid");
      const script = join(scripts, "blocked-target.mjs");
      // Pause only after the real target checker reaches the nested directory.
      await writeFile(
        script,
        `
        import fs from "node:fs";
        import {spawnSync} from "node:child_process";
        import {syncBuiltinESMExports} from "node:module";
        const open=fs.opendirSync;
        fs.opendirSync=(file,opts)=>{
          if(fs.realpathSync(file)===${JSON.stringify(blockedPath)}){
            fs.writeFileSync(${JSON.stringify(pidFile)},String(process.pid));
            spawnSync(process.execPath, ["-e", 'require("node:net").connect(${port},"127.0.0.1")']);
          }
          return open(file,opts);
        };
        syncBuiltinESMExports();
        await import(${JSON.stringify(bundledMcpServerUrl)});
      `,
      );
      const { checkFreshTarget: check } = await importSource(
        "src/deep-scan/engine.ts",
        { define: { __filename: JSON.stringify(script) } },
      );
      const executor = new FakeExecutor();
      const coordinator = createCoordinator(
        fixture,
        new FakeStore(run),
        executor,
        {
          discoveryTimeoutMs: 60_000,
          checkFreshTarget: (state, signal) => check(state, signal),
        },
      );
      const ready = once(listener, "connection", { signal: t.signal });
      if (stop === "deadline") t.mock.timers.enable({ apis: ["setTimeout"] });
      coordinator.start();
      try {
        const [witness] = await Promise.race([
          ready,
          coordinator
            .settled()
            .then((result: DeepScanRunState) =>
              assert.fail(
                result.error ?? "coordinator settled before enumeration",
              ),
            ),
        ]);
        // Terminating a child can reset its connection on Windows.
        witness.on("error", (error: NodeJS.ErrnoException) => {
          assert.equal(error.code, "ECONNRESET");
        });
        t.after(() => {
          witness.destroy();
        });
        const pid = Number(await readFile(pidFile, "utf8"));
        assert.ok(Number.isSafeInteger(pid) && pid > 0);
        if (stop === "deadline") {
          t.mock.timers.tick(60_000);
          t.mock.timers.reset();
        } else coordinator.cancel("fixture cancellation");
        const result = await coordinator.wait(undefined, 5_000);
        assert.equal(
          result?.status,
          stop === "deadline" ? "succeeded" : "canceled",
          result?.error,
        );
        assert.equal(
          result.terminalReason,
          stop === "deadline" ? "capped" : undefined,
        );
        assert.equal(executor.discoveryCalls, 0);
        await eventually(() => witness.destroyed);
        await eventually(() => {
          try {
            process.kill(pid, 0);
            return false;
          } catch (error) {
            return (error as NodeJS.ErrnoException).code === "ESRCH";
          }
        });
      } finally {
        t.mock.timers.reset();
        coordinator.cancel("fixture cleanup");
      }
    },
  );
}

test("legacy setup workers still require admission before the first discovery", async () => {
  const fixture = await fixtureRun();
  const { run } = fixture;
  await mkdir(run.targetPath);
  run.workers = [
    {
      id: "setup-1",
      kind: "setup",
      status: "succeeded",
      mergeState: "none",
      attempt: 0,
      promptPath: join(run.scanDir, "setup.md"),
      artifactDir: join(run.scanDir, "setup"),
    },
  ];
  const executor = new FakeExecutor();
  const result = await runCoordinator(fixture, new FakeStore(run), executor, {
    checkFreshTarget: inspect,
  });
  assert.equal(result?.status, "failed");
  assert.match(result.error, /target is empty/iu);
  assert.equal(executor.discoveryCalls, 0);
});

test("prior dispatch history bypasses fresh admission", async () => {
  const fixture = await fixtureRun({ maxDiscoveryRuns: 2 });
  fixture.run.dispatchedCount = 1;
  const store = new FakeStore(fixture.run);
  const executor = new FakeExecutor();
  const result = await runCoordinator(fixture, store, executor, {
    checkFreshTarget: async () => {
      assert.fail("re-entered admission after prior dispatch");
    },
  });
  assert.equal(result?.status, "succeeded", result?.error);
  assert.equal(executor.discoveryCalls, 1);
});

function check(targetPath: string, includePaths = ["."]) {
  return checkSelectedTargets({ targetPath, includePaths, filePaths: [] });
}
function git(root: string, ...args: string[]) {
  execFileSync("git", ["-C", root, ...args], { stdio: "pipe" });
}

test("metadata is ignored during discovery but explicit files remain eligible", async () => {
  const {
    run: { targetPath },
  } = await fixtureRun();
  const file = "nested/.svn/entries";
  await mkdir(dirname(join(targetPath, file)), { recursive: true });
  await writeFile(join(targetPath, file), "");
  assert.throws(() => check(targetPath), /target is empty/iu);
  check(targetPath, [file]);
  git(targetPath, "init", "-q");
  git(targetPath, "config", "core.ignorecase", "true");
  assert.throws(() => check(targetPath), /target is empty/iu);
  assert.throws(() => check(targetPath, ["nested/.svn"]), /target is empty/iu);
  if (existsSync(join(targetPath, "nested/.SVN")))
    assert.throws(
      () => check(targetPath, ["nested/.SVN"]),
      // POSIX scope validation can reject the alias before Git discovery.
      process.platform === "win32"
        ? /target is empty/iu
        : /target is empty|scope must be inside repo/iu,
    );
  check(targetPath, [file]);
});

test("a directory replacing an indexed file retains the checkout ignore rules", async () => {
  const {
    run: { targetPath },
  } = await fixtureRun();
  const file = join(targetPath, "item");
  await mkdir(targetPath);
  git(targetPath, "init", "-q");
  await writeFile(file, "");
  git(targetPath, "add", "item");
  await rm(file);
  await mkdir(file);
  await writeFile(join(targetPath, ".git", "info", "exclude"), "*.ignored\n");
  await writeFile(join(file, "cache.ignored"), "");
  for (const ignoreCase of ["false", "true"]) {
    git(targetPath, "config", "core.ignorecase", ignoreCase);
    for (const scope of [".", "item"])
      assert.throws(() => check(targetPath, [scope]), /target is empty/iu);
  }
  await writeFile(join(file, "source.ts"), "");
  check(targetPath);
  check(targetPath, ["item"]);
  assert.throws(
    () =>
      checkSelectedTargets({
        targetPath,
        includePaths: ["item"],
        filePaths: [],
        excludePaths: ["item/source.ts"],
      }),
    /target is empty/iu,
  );
});

async function gitlinkFixture(name = "nested") {
  const {
    run: { targetPath },
  } = await fixtureRun();
  const checkout = join(targetPath, name);
  const source = join(checkout, "src");
  await mkdir(source, { recursive: true });
  git(targetPath, "init", "-q");
  git(targetPath, "config", "core.ignorecase", "true");
  git(
    targetPath,
    "update-index",
    "--add",
    "--cacheinfo",
    `160000,${"1".repeat(40)},${name}`,
  );
  const file = join(source, "file.ts");
  await writeFile(file, "old");
  return { targetPath, checkout, source, file };
}

test("a case-only rename preserves a deinitialized gitlink even under a parent ignore", async () => {
  const { targetPath, checkout } = await gitlinkFixture();
  await rename(checkout, join(targetPath, "temp"));
  await rename(join(targetPath, "temp"), join(targetPath, "NESTED"));
  await writeFile(join(targetPath, ".git", "info", "exclude"), "NESTED/\n");
  for (const scope of ["NESTED", "NESTED/src", "."]) check(targetPath, [scope]);
});

test("a scoped gitlink survives a Unicode-to-ASCII ancestor rename", async () => {
  const { targetPath } = await gitlinkFixture("sd\u212a/Équipe");
  await rename(join(targetPath, "sd\u212a"), join(targetPath, "temp"));
  await rename(join(targetPath, "temp"), join(targetPath, "sdk"));
  await writeFile(join(targetPath, ".git", "info", "exclude"), "sdk/\n");
  check(targetPath, ["sdk/Équipe"]);
  check(targetPath, ["sdk/Équipe/src"]);
  const { checkoutSnapshot } = await importSource(
    "src/workbench/registration-target.ts",
  );
  const { inspectTarget } = await importSource(
    "src/workbench/setup-inspection.ts",
  );
  const snapshot = checkoutSnapshot(inspectTarget(join(targetPath, "sdk")));
  const before = await snapshot.digest();
  assert.ok(before);
  await writeFile(join(targetPath, "sdk/Équipe/src/file.ts"), "edited");
  const after = await snapshot.digest(before);
  assert.ok(after);
  assert.notEqual(before, after);
});

test("an ambiguous gitlink beneath a different scope cannot block snapshots", async (t) => {
  const { targetPath, checkout } = await gitlinkFixture("Src/Dep");
  const selected = join(targetPath, "src");
  if (existsSync(selected)) return t.skip("requires distinct case spellings");
  await mkdir(selected);
  await rename(checkout, join(targetPath, "Src/dep"));
  await mkdir(join(targetPath, "Src/DEP"));
  const { checkSubmodules } = await importSource(
    "src/workbench/checkout-digest.ts",
  );
  checkSubmodules("git", targetPath, "src");
  assert.throws(() => checkSubmodules("git", targetPath, "Src"), /ambiguous/iu);
  await mkdir(join(selected, "dep"));
  const other = join(targetPath, "Src");
  await chmod(other, 0);
  try {
    checkSubmodules("git", targetPath, "src/dep");
  } finally {
    await chmod(other, 0o700);
  }
});

test(
  "case-sensitive listings preserve untracked files below a searchable ancestor",
  { skip: process.platform === "win32" },
  async () => {
    const {
      run: { targetPath },
    } = await fixtureRun();
    await mkdir(targetPath);
    git(targetPath, "init", "-q");
    git(targetPath, "config", "core.ignorecase", "false");
    const parent = join(targetPath, "private");
    const target = join(parent, "Équipe");
    await mkdir(target, { recursive: true });
    await writeFile(join(target, "file.ts"), "source");
    const { gitSelection } = await importSource(
      "src/workbench/checkout-digest.ts",
    );
    await chmod(parent, 0o111);
    try {
      assert.ok(gitSelection("git", target).names.has("file.ts"));
    } finally {
      await chmod(parent, 0o700);
    }
  },
);

test("a symlink at the indexed spelling cannot suspend directory exclusions", async (t) => {
  const { targetPath, checkout } = await gitlinkFixture("DEP");
  const path = join(targetPath, "dep");
  if (existsSync(path)) return t.skip("requires distinct case spellings");
  await rename(checkout, path);
  await symlink(path, checkout, "dir");
  git(targetPath, "config", "core.ignorecase", "false");
  await writeFile(join(targetPath, ".git", "info", "exclude"), "dep/\n");
  assert.throws(() => check(targetPath, ["dep"]), /target is empty/iu);
  git(targetPath, "update-index", "--force-remove", "DEP");
  git(
    targetPath,
    "update-index",
    "--add",
    "--cacheinfo",
    `100644,${"1".repeat(40)},DEP/src/file.ts`,
  );
  for (const scope of ["dep", "dep/src"])
    assert.throws(() => check(targetPath, [scope]), /target is empty/iu);
});

test("snapshots cover admitted gitlink targets or reject a committed gitlink", async () => {
  const { targetPath, checkout, source, file } =
    await gitlinkFixture("deps/nested");
  const { checkoutSnapshot } = await importSource(
    "src/workbench/registration-target.ts",
  );
  const { inspectTarget } = await importSource(
    "src/workbench/setup-inspection.ts",
  );
  await writeFile(join(targetPath, ".git", "info", "exclude"), "*.ts\n");
  await writeFile(join(source, "README"), "visible");
  for (const path of [source, checkout]) {
    check(path);
    const snapshot = checkoutSnapshot(inspectTarget(path));
    assert.equal(snapshot.revision, "unversioned");
    const before = await snapshot.digest();
    assert.ok(before);
    await writeFile(file, "new");
    const after = await snapshot.digest(before);
    assert.ok(after);
    assert.notEqual(after, before);
    await writeFile(file, "old");
  }
  git(
    targetPath,
    "-c",
    "user.name=Fixture",
    "-c",
    "user.email=fixture@example.invalid",
    "commit",
    "--no-gpg-sign",
    "-qm",
    "gitlink",
  );
  check(source);
  await assert.rejects(
    checkoutSnapshot(inspectTarget(source)).digest(),
    /submodule contents/iu,
  );
  await rename(dirname(checkout), join(targetPath, "temp"));
  const parent = join(targetPath, "DEPS");
  await rename(join(targetPath, "temp"), parent);
  const renamed = join(parent, "nested");
  // A literal query can find other entries yet still miss the gitlink.
  const sibling = join(parent, "sibling");
  await mkdir(sibling);
  await writeFile(join(sibling, "tracked"), "");
  git(targetPath, "-c", "core.ignorecase=false", "add", "DEPS/sibling/tracked");
  assert.ok(await checkoutSnapshot(inspectTarget(sibling)).digest());
  for (const path of [targetPath, parent, renamed, join(renamed, "src")])
    await assert.rejects(
      checkoutSnapshot(inspectTarget(path)).digest(),
      /submodule contents/iu,
    );
});

for (const layout of ["single", "untracked", "gitlink"]) {
  test(`broken ${layout} checkout cannot turn ignored files into reviewable work`, async () => {
    const {
      run: { targetPath },
    } = await fixtureRun();
    const nested = layout !== "single";
    const checkout = nested ? join(targetPath, "nested") : targetPath;
    const source = join(checkout, "src");
    await mkdir(source, { recursive: true });
    git(targetPath, "init", "-q");
    if (nested) git(checkout, "init", "-q");
    if (layout === "gitlink") {
      git(
        checkout,
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.com",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "--allow-empty",
        "-qm",
        "nested",
      );
      git(targetPath, "add", "nested");
    }
    const metadata = join(checkout, ".git");
    await writeFile(join(metadata, "info", "exclude"), "*.ignored\n");
    await writeFile(join(source, "cache.ignored"), "");
    const scopes = nested ? [".", "nested", "nested/src"] : [".", "src"];
    for (const scope of scopes)
      assert.throws(() => check(targetPath, [scope]), /target is empty/iu);
    await writeFile(join(source, "file.ts"), "");
    for (const scope of scopes) check(targetPath, [scope]);
    await rm(join(source, "file.ts"));
    for (const name of ["index", "config", "HEAD"]) {
      const path = join(metadata, name);
      const previous = existsSync(path) ? await readFile(path) : undefined;
      if (name === "HEAD") await rm(path);
      else await writeFile(path, "[invalid");
      for (const scope of scopes)
        assert.throws(
          () => check(targetPath, [scope]),
          /git repository|index|config/iu,
        );
      await writeFile(join(targetPath, "ok"), "");
      check(targetPath, [".", "ok"]);
      if (nested) check(targetPath);
      await rm(join(targetPath, "ok"));
      if (previous) await writeFile(path, previous);
      else await rm(path);
    }
    if (layout === "gitlink") {
      await rename(metadata, join(targetPath, ".git", "nested-backup"));
      // A partially removed checkout can still carry local ignore rules.
      await mkdir(join(metadata, "info"), { recursive: true });
      await writeFile(join(metadata, "info", "exclude"), "*.ignored\n");
      for (const scope of scopes)
        assert.throws(() => check(targetPath, [scope]), /git/iu);
      await rm(metadata, { recursive: true });
      await rm(join(source, "cache.ignored"));
      for (const scope of scopes)
        assert.throws(() => check(targetPath, [scope]), /target is empty/iu);

      // Git lists the deinitialized gitlink itself as "./" when selected
      // directly. Its ordinary files must count at every scope.
      await writeFile(join(source, "file.ts"), "");
      for (const ignoreCase of ["false", "true"]) {
        git(targetPath, "config", "core.ignorecase", ignoreCase);
        for (const scope of scopes) check(targetPath, [scope]);
      }
      check(checkout);
      assert.throws(
        () =>
          checkSelectedTargets({
            targetPath,
            includePaths: ["nested"],
            filePaths: [],
            excludePaths: ["nested/src/file.ts"],
          }),
        /target is empty/iu,
      );
    }
  });
}

test(
  "a named pipe or socket cannot substitute for reviewable source",
  { skip: process.platform === "win32" },
  async (t) => {
    const {
      run: { targetPath },
    } = await fixtureRun();
    await mkdir(targetPath);
    const server = createServer();
    server.listen(join(targetPath, "socket"));
    await once(server, "listening");
    t.after(() => {
      server.close();
    });
    const source = join(targetPath, "source");
    execFileSync("mkfifo", [source]);
    assert.throws(() => check(targetPath), /target is empty/iu);
    await rm(source);
    git(targetPath, "init", "-q");
    await writeFile(source, "");
    git(targetPath, "add", "source");
    await rm(source);
    execFileSync("mkfifo", [source]);
    assert.throws(() => check(targetPath), /target is empty/iu);
    await writeFile(join(targetPath, "file.ts"), "");
    check(targetPath);
  },
);

test(
  "a partial Git listing preserves unreadable path diagnostics unless a sibling is usable",
  { skip: process.platform === "win32" || process.getuid?.() === 0 },
  async () => {
    const {
      run: { targetPath },
    } = await fixtureRun();
    const denied = join(targetPath, "denied");
    await mkdir(denied, { recursive: true });
    git(targetPath, "init", "-q");
    await writeFile(join(denied, "file.ts"), "");
    for (const tracked of [false, true]) {
      if (tracked) git(targetPath, "add", "denied/file.ts");
      await chmod(denied, 0);
      try {
        assert.throws(() => check(targetPath), /permission denied|EACCES/iu);
        await writeFile(join(targetPath, "file.ts"), "");
        check(targetPath);
        await rm(join(targetPath, "file.ts"));
      } finally {
        await chmod(denied, 0o700);
      }
    }
  },
);
