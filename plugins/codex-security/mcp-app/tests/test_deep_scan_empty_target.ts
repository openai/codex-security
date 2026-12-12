import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { chmod, mkdir, rm, symlink, watch, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { after, test } from "node:test";
import type { DeepScanRunState } from "../src/deep-scan/types.js";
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

const server = fileURLToPath(bundledMcpServerUrl);
const native = process.platform === "linux" && existsSync("/proc/self/fd");
const { checkFreshTarget } = await importSource("src/deep-scan/engine.ts", {
  define: { __filename: JSON.stringify(server) },
});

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
    const previous = process.env.NODE_OPTIONS;
    try {
      // Process startup overrides must not load code from the target.
      process.env.NODE_OPTIONS = "--require=./missing-target-preload.js";
      await inspect(run);
    } finally {
      if (previous === undefined) delete process.env.NODE_OPTIONS;
      else process.env.NODE_OPTIONS = previous;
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
      ["pipe", /Errno 20/],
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

  // A file counts even when normal source inventory would ignore it.
  await writeFile(join(right, ".gitignore"), "*");
  await inspect(run);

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
    const { decodePosixBytes } = await importSource(
      "src/helpers/posix-path.ts",
    );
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
      const markerDir = join(dirname(run.targetPath), "ready");
      await mkdir(markerDir);
      const script = join(scripts, "blocked-target.mjs");
      // Pause only after the real target checker reaches the nested directory.
      await writeFile(
        script,
        `
        import fs from "node:fs";
        import path from "node:path";
        import {syncBuiltinESMExports} from "node:module";
        const open=fs.opendirSync;
        fs.opendirSync=(file,opts)=>{
          if(fs.realpathSync(file)===${JSON.stringify(blockedPath)}){
            fs.writeFileSync(path.join(${JSON.stringify(markerDir)},String(process.pid)),"");
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,30_000);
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
      const watcher = watch(markerDir, { signal: t.signal });
      const ready = watcher.next();
      if (stop === "deadline") t.mock.timers.enable({ apis: ["setTimeout"] });
      coordinator.start();
      try {
        const marker = await Promise.race([
          ready,
          coordinator
            .settled()
            .then((result: DeepScanRunState) =>
              assert.fail(
                result.error ?? "coordinator settled before enumeration",
              ),
            ),
        ]);
        assert.ok(!marker.done && marker.value.filename);
        const pid = Number(marker.value.filename);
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
        await watcher.return?.();
      }
    },
  );
}

test("legacy setup workers still require admission before the first discovery", async () => {
  const fixture = await fixtureRun();
  const { run } = fixture;
  await mkdir(run.targetPath);
  run.persistedWorkers = [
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
