import { stringify as stringifyToml } from "smol-toml";
import assert from "node:assert/strict";
import { existsSync, promises as fs } from "node:fs";
import childProcess, { type SpawnOptions } from "node:child_process";
import {
  copyFile,
  mkdir,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { assertFlagPair, assertConfigOverrides } from "./assertions.ts";
import { readJson } from "./support/json.ts";
import {
  CodexSdkWorkerExecutor,
  type FakeCodexFixture,
  fakeCodexFixture,
  resolveCodexPath,
  workerRequest,
} from "./deep_scan_executor_fixture.ts";
import { trustedParentSandbox as parentSandbox } from "./support/fake-codex-fixture.ts";
import { replaceEnvironment, restoreEnv } from "./support/fake-codex-source.ts";

const changed = {
  name: "DeepScanNonRetryableError",
  message: /changed after this Deep Scan started/i,
};

export async function testExecutorExecutablePinning() {
  const originalSpawn = childProcess.spawn;
  const nativeScripts = new Map<string, string>();
  const nativeLaunches: string[] = [];
  if (process.platform === "win32") {
    // Windows needs Node to run the selected script fixture.
    childProcess.spawn = ((
      command: string,
      args: readonly string[] = [],
      options: SpawnOptions = {},
    ) => {
      const script = nativeScripts.get(command);
      if (script) nativeLaunches.push(command);
      return originalSpawn(
        script ? command : process.execPath,
        // Node resolves script entry points from ordinary drive or UNC paths.
        [script ?? fileURLToPath(pathToFileURL(command)), ...args],
        options,
      );
    }) as typeof childProcess.spawn;
    syncBuiltinESMExports();
  }
  try {
    await testWindowsExecutableSuffixes();
    for (const kind of ["project", "agent", "skill", "model", "tls"] as const)
      await testConfigCheckoutExcluded(kind);
    await testExecutorRetriesInitialMissingExecutable();
    await testExecutorPinsCodexExecutableAcrossWorkers();
    await testExecutorRejectsReplacementAfterPreflight();
    await testExecutorPinCancellation();
    await testConcurrentPinCancellation();
  } finally {
    childProcess.spawn = originalSpawn;
    syncBuiltinESMExports();
  }

  async function testConfigCheckoutExcluded(
    kind: "project" | "agent" | "skill" | "model" | "tls",
  ) {
    await withWorkerFixture(async (fixture, promptPath, workingDirectory) => {
      await writeFile(promptPath, "synthetic executable selection");
      const selected = path.join(fixture.root, "selected-checkout");
      const destination = path.join(fixture.root, "config-checkout");
      for (const checkout of [selected, destination]) {
        await mkdir(path.join(checkout, ".git"), { recursive: true });
        await mkdir(path.join(checkout, "config"));
        await mkdir(path.join(checkout, "bin"));
      }
      const sources = [selected, destination].map((dir) =>
        path.join(dir, "config", "settings.yaml"),
      );
      await writeFile(sources[1]!, "scan: {mode: deep}");
      const request = workerRequest(promptPath, workingDirectory);
      const trusted =
        process.platform === "win32"
          ? path.join(fixture.root, "trusted-codex.exe")
          : fixture.executablePath;
      if (process.platform === "win32") {
        await copyFile(process.execPath, trusted);
        nativeScripts.set(
          path.toNamespacedPath(trusted),
          fixture.executablePath,
        );
      }
      const name = path.basename(trusted);
      const previousPath = process.env.PATH;
      const previousConfigPath = process.env.CODEX_SECURITY_CONFIG_PATH;
      const previousHome = process.env.CODEX_HOME;
      try {
        if (kind !== "project") {
          const configs = {
            agent: {
              agents: Object.fromEntries(
                sources.map((file, index) => [
                  `agent${index}`,
                  { config_file: file },
                ]),
              ),
            },
            model: { model_catalog_json: sources[1]! },
            skill: {
              skills: { config: [{ path: selected }] },
              profile: "review",
              profiles: {
                review: { skills: { config: [{ path: sources[1]! }] } },
                unused: { model_catalog_json: trusted },
              },
            },
            tls: {
              otel: {
                exporter: {
                  "otlp-http": {
                    tls: {
                      "ca-certificate": sources[0],
                      "client-certificate": sources[1],
                    },
                  },
                },
              },
            },
          };
          const text = stringifyToml(configs[kind]);
          if (kind === "skill" || kind === "model") {
            // A native MCP launch can inherit the Codex home with no SDK snapshot.
            const home = path.join(
              kind === "model" ? selected : fixture.root,
              "codex-home",
            );
            await mkdir(home);
            await writeFile(path.join(home, "config.toml"), text);
            process.env.CODEX_HOME = home;
            delete process.env.CODEX_SECURITY_CONFIG_PATH;
          } else {
            const snapshot = path.join(fixture.root, "worker.toml");
            await writeFile(snapshot, text);
            process.env.CODEX_SECURITY_CONFIG_PATH = snapshot;
          }
        }
        if (kind === "project") {
          const standalone = path.join(
            path.dirname(trusted),
            "standalone.yaml",
          );
          await writeFile(standalone, "scan: {mode: deep}");
          sources.push(standalone);
          // The external launcher uses /usr/bin/env node for preflight and the worker.
          if (process.platform !== "win32")
            await writeFile(
              path.join(selected, "bin", "node"),
              "#!/bin/sh\nexit 23\n",
              { mode: 0o755 },
            );
        }
        const configSourcePaths = kind === "project" ? sources : undefined;
        for (const checkout of [selected, destination]) {
          const blocked = path.join(checkout, "bin", name);
          await copyFile(trusted, blocked);
          process.env.CODEX_CLI_PATH = blocked;
          const executor = new CodexSdkWorkerExecutor({
            parentSandbox,
            configSourcePaths,
          });
          await assert.rejects(
            executor.run(
              kind === "skill"
                ? { ...request, resumeThreadId: "fixture-thread-id" }
                : request,
            ),
            /protected scan or configuration checkout/,
          );
          await assert.rejects(readFile(fixture.preflightMarkerPath), {
            code: "ENOENT",
          });
        }
        process.env.CODEX_CLI_PATH = name;
        process.env.PATH = [
          ...[selected, destination].map((dir) => path.join(dir, "bin")),
          path.dirname(trusted),
          previousPath,
        ].join(path.delimiter);
        const executor = new CodexSdkWorkerExecutor({
          parentSandbox,
          configSourcePaths,
        });
        assert.equal(
          (await executor.run(request)).threadId,
          "fixture-thread-id",
        );
        const invocation = await readJson(fixture.markerPath);
        assert.equal(
          await realpath(invocation.executablePath),
          fixture.executablePath,
        );
        if (kind === "project") {
          await mkdir(path.join(path.dirname(trusted), ".git"));
          await assert.rejects(
            executor.run(request),
            /protected scan or configuration checkout/,
          );
        }
      } finally {
        restoreEnv("PATH", previousPath);
        restoreEnv("CODEX_SECURITY_CONFIG_PATH", previousConfigPath);
        restoreEnv("CODEX_HOME", previousHome);
      }
    });
  }

  async function testWindowsExecutableSuffixes() {
    await withWorkerFixture(async (fixture, promptPath, workingDirectory) => {
      const binaryPath = path.join(fixture.root, "bin", "custom-codex");
      await mkdir(path.dirname(binaryPath));
      await writeFile(`${binaryPath}.exe`, "synthetic executable", {
        mode: 0o755,
      });
      const resolveWindowsPath = (configured: string) =>
        resolveCodexPath(
          { CODEX_CLI_PATH: configured },
          "win32",
          process.arch,
          fixture.root,
        );
      const configuredPaths = [
        binaryPath,
        path.relative(fixture.root, binaryPath),
      ];
      for (const configured of configuredPaths) {
        assert.equal(resolveWindowsPath(configured), `${binaryPath}.exe`);
      }
      await writeFile(`${binaryPath}.com`, "synthetic executable", {
        mode: 0o755,
      });
      for (const configured of configuredPaths) {
        assert.equal(resolveWindowsPath(configured), `${binaryPath}.com`);
        assert.equal(resolveWindowsPath(`${configured}.`), `${binaryPath}.com`);
        assert.equal(
          resolveWindowsPath(`${configured}.exe`),
          `${binaryPath}.exe`,
        );
      }
      assert.equal(
        resolveWindowsPath(fixture.executablePath),
        fixture.executablePath,
      );
      const leadingDotPath = path.join(fixture.root, ".custom-codex");
      await writeFile(leadingDotPath, "synthetic executable", { mode: 0o755 });
      await writeFile(`${leadingDotPath}.com`, "synthetic executable", {
        mode: 0o755,
      });
      assert.equal(resolveWindowsPath(leadingDotPath), leadingDotPath);
      if (process.platform === "win32") {
        await rm(`${binaryPath}.com`);
        await copyFile(process.execPath, `${binaryPath}.exe`);
        const command = path.toNamespacedPath(`${binaryPath}.exe`);
        nativeScripts.set(command, fixture.executablePath);
        process.env.CODEX_CLI_PATH = binaryPath;

        const result = await new CodexSdkWorkerExecutor({ parentSandbox }).run(
          workerRequest(promptPath, workingDirectory),
        );
        assert.equal(result.threadId, "fixture-thread-id");
        assert.deepEqual(nativeLaunches, [command, command]);
      }
    });
  }

  async function testExecutorRetriesInitialMissingExecutable() {
    await withWorkerFixture(async (fixture, promptPath, workingDirectory) => {
      const checkout = path.join(fixture.root, "config-source");
      const source = path.join(checkout, "config", "settings.yaml");
      await mkdir(path.dirname(source), { recursive: true });
      await writeFile(source, "scan: {mode: deep}");
      const executor = new CodexSdkWorkerExecutor({
        parentSandbox,
        configSourcePaths: [source],
      });
      const request = workerRequest(promptPath, workingDirectory);
      const parkedExecutable = `${fixture.executablePath}.parked`;
      await rename(fixture.executablePath, parkedExecutable);
      await assert.rejects(executor.run(request), {
        name: "Error",
        code: "ENOENT",
      });
      // The source becomes a checkout between the first lookup and its retry.
      const gitMarker = path.join(checkout, ".git");
      const blocked = path.join(
        checkout,
        path.basename(fixture.executablePath),
      );
      await mkdir(gitMarker);
      await copyFile(parkedExecutable, blocked);
      process.env.CODEX_CLI_PATH = blocked;
      const protectedCheckout = /protected scan or configuration checkout/;
      await assert.rejects(executor.run(request), protectedCheckout);
      await rm(gitMarker, { recursive: true });
      await assert.rejects(executor.run(request), protectedCheckout);
      if (process.platform !== "win32") {
        // Both endpoints are external, but the checkout controls the middle link.
        const alias = path.join(fixture.root, "launcher");
        await rm(blocked);
        await symlink(parkedExecutable, blocked);
        await symlink(blocked, alias);
        process.env.CODEX_CLI_PATH = alias;
        await assert.rejects(executor.run(request), protectedCheckout);
      }
      await assert.rejects(readFile(fixture.preflightMarkerPath), {
        code: "ENOENT",
      });
      process.env.CODEX_CLI_PATH = fixture.executablePath;
      await rename(parkedExecutable, fixture.executablePath);
      assert.equal((await executor.run(request)).threadId, "fixture-thread-id");
    });
  }

  async function prepareScan(summary: string) {
    const fixture = await fakeCodexFixture();
    const { root, markerPath, preflightMarkerPath } = fixture;
    let executable = fixture.executablePath;
    let tools = process.env.PATH;
    const launcher = path.join(root, "launcher.txt");
    const prompt = path.join(root, "prompt");
    const config = path.join(root, "config.toml");
    const windows = process.platform === "win32";
    const text = windows ? "compare" : "CAPTURE_SYNTHETIC_RG";
    await writeFile(prompt, text);
    await writeFile(config, `model_reasoning_summary="${summary}"`);
    if (!windows) {
      const command = path.join(root, "codex");
      executable = path.join(root, "codex-alias ");
      tools = path.join(root, "tools");
      await mkdir(tools);
      const quote = (value: string) => `'${value.replaceAll("'", `'"'"'`)}'`;
      await writeFile(
        command,
        `#!/bin/sh\nprintf '%s' "$0" > ${quote(launcher)}\nexec ${quote(process.execPath)} ${quote(fixture.executablePath)} "$@"\n`,
        { mode: 0o755 },
      );
      await writeFile(
        path.join(tools, "rg"),
        `#!/bin/sh\nprintf '%s' ${quote(summary)}\n`,
        { mode: 0o755 },
      );
      await symlink(command, executable);
      assert.equal(
        resolveCodexPath({ PATH: root, CODEX_CLI_PATH: "codex " }),
        command,
      );
    }
    const executor = new CodexSdkWorkerExecutor({ parentSandbox });
    function run(turn: "new" | "resume" | "compare", selected: string) {
      const restore = replaceEnvironment({
        PATH: tools,
        CODEX_HOME: root,
        CODEX_CLI_PATH: selected,
        FAKE_CODEX_MARKER: markerPath,
        CODEX_SECURITY_CONFIG_PATH: config,
        CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: undefined,
      });
      try {
        if (turn === "compare")
          return executor.compareFindings(
            text,
            root,
            new AbortController().signal,
            { type: "object" },
          );
        return executor.run(
          workerRequest(prompt, root, {
            resumeThreadId: turn === "resume" ? "resumed" : undefined,
          }),
        );
      } finally {
        restore();
      }
    }
    async function check() {
      const preflight = await readJson(preflightMarkerPath);
      const worker = await readJson(markerPath);
      for (const child of [preflight, worker]) {
        assert.equal(
          await realpath(child.executablePath),
          fixture.executablePath,
        );
        assert.equal(child.codexHome, root);
        assertConfigOverrides(child.argv, { model_reasoning_summary: summary });
      }
      assertFlagPair(worker.argv, "--cd", root);
      if (!windows) {
        assert.equal(await readFile(launcher, "utf8"), executable);
        assert.equal(worker.bundledTool, summary);
        assert.equal(worker.runtimeEnvironment.PATH, tools);
        assert.equal(preflight.gitEnvironment.PATH, tools);
      }
      await rm(preflightMarkerPath);
      await rm(markerPath);
    }
    return { executable, preflightMarkerPath, markerPath, run, check };
  }

  async function testExecutorPinsCodexExecutableAcrossWorkers() {
    const one = await prepareScan("concise");
    const two = await prepareScan("none");
    await Promise.all([
      one.run("new", one.executable),
      two.run("new", two.executable),
    ]);
    await one.check();
    await two.check();
    // New caller environment points at the other scan. The pin still identifies the original binary.
    await Promise.all([
      one.run("resume", two.executable),
      two.run("compare", one.executable),
    ]);
    await one.check();
    await two.check();
    await writeFile(one.executable, "replacement");
    await rm(two.executable);
    for (const scan of [one, two]) {
      await assert.rejects(scan.run("new", scan.executable), changed);
      assert.equal(existsSync(scan.preflightMarkerPath), false);
      assert.equal(existsSync(scan.markerPath), false);
    }
  }

  async function testExecutorRejectsReplacementAfterPreflight() {
    const restore = replaceEnvironment({
      FAKE_CODEX_REPLACE_AFTER_PREFLIGHT: "1",
    });
    try {
      await withWorkerFixture(async (fixture, prompt, cwd) => {
        const executor = new CodexSdkWorkerExecutor({ parentSandbox });
        await assert.rejects(executor.run(workerRequest(prompt, cwd)), changed);
        assert.ok(existsSync(fixture.preflightMarkerPath));
        assert.equal(existsSync(fixture.markerPath), false);
      });
    } finally {
      restore();
    }
  }

  async function testExecutorPinCancellation() {
    for (const phase of ["binding", "after-preflight"]) {
      await withWorkerFixture(async (fixture, promptPath, workingDirectory) => {
        const controller = new AbortController();
        const reason = { message: "synthetic worker cancellation", phase };
        const originalStat = fs.stat;
        fs.stat = (async (...args: Parameters<typeof fs.stat>) => {
          const result = await originalStat(...args);
          if (
            args[0] === fixture.executablePath &&
            (phase === "binding" || existsSync(fixture.preflightMarkerPath))
          ) {
            controller.abort(reason);
          }
          return result;
        }) as typeof fs.stat;
        try {
          await assert.rejects(
            new CodexSdkWorkerExecutor({ parentSandbox }).run(
              workerRequest(promptPath, workingDirectory, {
                signal: controller.signal,
              }),
            ),
            (error) => error === reason,
          );
        } finally {
          fs.stat = originalStat;
        }
        assert.equal(
          existsSync(fixture.preflightMarkerPath),
          phase === "after-preflight",
        );
        assert.equal(existsSync(fixture.markerPath), false);
      });
    }
  }

  async function testConcurrentPinCancellation() {
    for (const canceled of ["owner", "waiter"]) {
      await withWorkerFixture(async (fixture, promptPath, workingDirectory) => {
        const owner = new AbortController();
        const waiter = new AbortController();
        const reason = new Error("canceled " + canceled);
        const entered = Promise.withResolvers<void>();
        const release = Promise.withResolvers<void>();
        const waiting = Promise.withResolvers<void>();
        const originalStat = fs.stat;
        const originalAdd = waiter.signal.addEventListener;
        let held = false;
        fs.stat = (async (...args: Parameters<typeof fs.stat>) => {
          const result = await originalStat(...args);
          if (args[0] === fixture.executablePath && !held) {
            held = true;
            entered.resolve();
            await release.promise;
          }
          return result;
        }) as typeof fs.stat;
        waiter.signal.addEventListener = function (
          ...args: Parameters<AbortSignal["addEventListener"]>
        ) {
          const result = originalAdd.apply(this, args);
          if (args[0] === "abort") waiting.resolve();
          return result;
        };
        const executor = new CodexSdkWorkerExecutor({ parentSandbox });
        const run = (signal?: AbortSignal) =>
          executor.run(
            workerRequest(
              promptPath,
              workingDirectory,
              signal ? { signal } : {},
            ),
          );
        const first = run(owner.signal);
        let second;
        try {
          await entered.promise;
          second = run(waiter.signal);
          await waiting.promise;
          (canceled === "owner" ? owner : waiter).abort(reason);
          await assert.rejects(
            canceled === "owner" ? first : second,
            (err) => err === reason,
          );
          release.resolve();
          const surviving = await (canceled === "owner" ? second : first);
          assert.equal(surviving.threadId, "fixture-thread-id");
          // Completing and then canceling the original caller cannot invalidate the pin.
          (canceled === "owner" ? waiter : owner).abort();
          assert.equal((await run()).threadId, "fixture-thread-id");
        } finally {
          release.resolve();
          owner.abort(reason);
          waiter.abort(reason);
          fs.stat = originalStat;
          waiter.signal.addEventListener = originalAdd;
          await Promise.allSettled([first, ...(second ? [second] : [])]);
        }
      });
    }
  }

  async function withWorkerFixture(
    action: (
      fixture: FakeCodexFixture,
      promptPath: string,
      workingDirectory: string,
    ) => Promise<void>,
  ) {
    const restore = replaceEnvironment({
      CODEX_CLI_PATH: undefined,
      FAKE_CODEX_MARKER: undefined,
    });
    try {
      const fixture = await fakeCodexFixture();
      process.env.CODEX_CLI_PATH = fixture.executablePath;
      const workingDirectory = path.join(fixture.root, "artifacts");
      await mkdir(workingDirectory);
      const prompt = path.join(fixture.root, "prompt.md");
      await writeFile(prompt, "worker prompt");
      await action(fixture, prompt, workingDirectory);
    } finally {
      restore();
    }
  }
}
