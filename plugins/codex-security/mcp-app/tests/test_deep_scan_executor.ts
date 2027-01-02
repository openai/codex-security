import {
  CodexSdkWorkerExecutor,
  resolveCodexPath,
  snapshotWorkerEnvironment,
  appendItemDiagnostic,
} from "./support/deep-scan-executor-module.ts";
import {
  temporaryDirectories,
  fakeCodexFixture,
  workerRequest,
  assertReadOnlyWorkerPolicy,
  assertWorkerPermissionProfile,
  captureWorkerLaunches,
  workerPermissionProfileOverride,
  assertWorkerSubagentPolicy,
} from "./deep_scan_executor_fixture.ts";
import {
  mockWorkerSpawn,
  testWorkerCancellation,
} from "./deep_scan_cancellation_cases.ts";
import {
  workerGitEnvironment,
  workerRuntimeEnvironment,
  workerScanEnvironment,
} from "./support/fake-codex-source.ts";
import {
  replaceEnvironment,
  saveEnvironment,
  setEnv,
} from "./support/environment.ts";
import {
  deniedWorkerPermissionProfile,
  emptyWorkerPermissionProfile,
  trustedParentSandbox,
  trustedParentSandboxWithDenials,
} from "./support/fake-codex-fixture.ts";
import { importSource, syncBuiltinMocks } from "./import-module.ts";
import os from "node:os";
import { resolveDeepWorkerParentSandbox } from "./support/parent-sandbox.ts";
import { readJson, writeJson } from "./support/json.ts";
import { randomUUID } from "node:crypto";
import { DEFAULT_DEEP_SCAN_SETTINGS } from "../src/deep-scan-settings.ts";
import { promises as fs, type PathLike, statSync } from "node:fs";
import {
  assertConfigOverrides,
  assertFlagPair,
  nativeConfigOverrides,
} from "./assertions.ts";
import { mock, test, type TestContext } from "node:test";
import { parse as parseToml, stringify as stringifyToml } from "smol-toml";
import assert from "node:assert/strict";
import childProcess, {
  spawnSync,
  type SpawnOptions,
  type ChildProcess,
} from "node:child_process";
import {
  copyFile,
  mkdtemp,
  mkdir,
  open,
  readFile,
  readdir,
  realpath,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import { createRequire, syncBuiltinESMExports } from "node:module";
import path from "node:path";
import { rootCertificates } from "node:tls";

import type {
  CodexWorkerDiagnostic,
  CodexWorkerRequest,
} from "../src/deep-scan/types.js";
import { testExecutorExecutablePinning } from "./deep_scan_executable_cases.ts";
import { testWorkerSelectedProfileFiles } from "./deep_scan_profile_file_cases.ts";
import { testDeepScanContextSnapshots } from "./deep_scan_context_snapshot_cases.ts";
import { testWorkerCyberAccessSettings } from "./deep_scan_worker_settings_cases.ts";

const sdkRequire = createRequire(import.meta.resolve("@openai/codex-sdk"));
const nativeLauncher = path.join(
  path.dirname(sdkRequire.resolve("@openai/codex/package.json")),
  "bin",
  "codex.js",
);
const failedArtifactTool = {
  type: "mcp_tool_call",
  server: "cs_artifacts",
  tool: "record_codex_security_scan_draft",
  status: "failed",
};

const inputError = `-32602: Input validation error: Invalid arguments for tool ${failedArtifactTool.tool}: invalid draft`;

function nativeError(message: string) {
  return { result: null, error: { message: `Mcp error: ${message}` } };
}

function resultWithText(text: string) {
  return { content: [{ type: "text", text }] };
}

const ipcFrameError =
  "code-mode delegate response exceeds the IPC frame limit: code-mode IPC frame length 76008279 exceeds 67108864 bytes";

try {
  await test("Deep worker lifecycle", async (t) => {
    await check(t, testWorkerCancellation, "worker cancellation");
    await check(t, testWorkerTerminalEvents);
    await check(t, testDraftSubmissionLimit);
    for (const mode of ["completed", "capped", "profiled cap"] as const) {
      await check(
        t,
        () => testWorkerShutdown(mode),
        `worker shutdown (${mode})`,
      );
    }
    if (process.platform !== "win32") {
      await check(t, testStreamTerminationWithoutTerminalEventFails);
    }
  });

  await test(
    "Deep worker runtime settings at the child-process boundary",
    testWorkerRuntimeSettings,
  );

  await test("a resumed worker removes only the inputs it created", async (t) => {
    const root = await temporaryDirectories.create("worker-inputs-");
    const scan = await configureScan(root, "snapshot");
    t.after(replaceEnvironment(scan.ambient));
    const inputs: PathLike[] = [];
    t.mock.method(fs, "open", async (...args: Parameters<typeof open>) => {
      if (args[1] === "wx") {
        inputs.push(args[0]);
        if (inputs.length === 2)
          await writeFile(args[0], "another worker", { flag: "wx" });
      }
      return open(...args);
    });

    await assert.rejects(scan.run(true), { code: "EEXIST" });
    assert.equal(inputs.length, 2);
    await assert.rejects(readFile(inputs[0]), { code: "ENOENT" });
    assert.equal(await readFile(inputs[1], "utf8"), "another worker");
  });

  await test("Deep worker runtime settings", async (t) => {
    await check(t, testManagedWorkerApprovals);
    await check(t, testLargeScopeTransport);
    await check(t, testOpenAiCredentialsReachWorker);
    await check(t, testExternalProviderCredentialsReachWorker);
    await check(t, testWorkerSelectedProfileFiles, "selected profile files");
    await check(t, testUnsupportedProviderSnapshotFailsBeforeLaunch);
    await check(t, testWorkerCyberAccessSettings, "cyber access settings");
    await check(t, testReportOnlyComparison);
    await check(t, testRuntimeSnapshotReadRetry);
    if (process.platform !== "win32") {
      await check(
        t,
        testDeepScanContextSnapshots,
        "isolated context snapshots",
      );
      await check(t, testMissingParentSandboxFailsBeforeWorkerLaunch);
      await check(t, testDisallowedWorkerProfileFailsBeforeWorkerLaunch);
      await check(t, testRuntimePermissionProfileFallbackStopsAndDiscards);
      await check(t, testSdkInvocationAndThreadCapture);
      await check(t, testBedrockCredentialsReachWorker);
    }
    await check(t, testExternalProviderCredentialsReachWorker);
  });

  await test("Deep worker executable selection", async (t) => {
    await check(t, testConfiguredExecutablePaths);
    await check(t, testExecutorExecutablePinning, "worker executable pinning");
    if (process.platform !== "win32") {
      await check(t, testPreflightBindsExecutableAndHomeBeforeChangingCwd);
    }
    await check(t, testWindowsAppsCodexFallsBackToRelocatedBinary);
    await check(
      t,
      () => testWindowsNpmPackageResolution(),
      "global Windows npm package resolution",
    );
    await check(
      t,
      () => testWindowsNpmPackageResolution("managed"),
      "managed Windows npm package resolution",
    );
    await check(t, testHoistedManagedWindowsPackages);
    if (process.platform === "win32") {
      await check(t, testWindowsLongExecutableLaunches);
      await check(t, testWindowsRootRelativePathsStayBoundToOriginalDrive);
      await check(t, testWindowsWorkerEnvironmentPreservesMixedCaseKeys);
      await check(t, testWindowsLauncherSkipsExtensionlessNpmShim);
    }
  });

  await test("Deep worker diagnostics", async (t) => {
    await check(t, testWorkerWriterPreflight);
    await check(t, testDraftCallTracking);
    await check(t, testFailedWorkerItems);
    await check(t, testCodeModeFrameDiagnosticBoundaries);
    if (process.platform !== "win32") {
      await check(t, testSetupExitDiagnosticsRemainRetryable);
      await check(t, testMalformedCommandEventsRemainRetryable);
      await check(t, testArtifactStartupTimeoutRemainsRetryable);
    }
  });
  await test("only fresh and resumed Rust discovery receives the registered method", async () => {
    await withWorkerFixture(async ({ root, markerPath }, prompt, output) => {
      await writeFile(prompt, "Review.");
      const skill = JSON.stringify(
        path.join(root, "skills", "unsafe-rust-review", "SKILL.md"),
      );
      for (const reviewMethod of [undefined, "rust"] as const) {
        const executor = new CodexSdkWorkerExecutor({
          parentSandbox: trustedParentSandbox,
          artifactContext: {
            pluginRoot: root,
            repoRoot: root,
            scanId: randomUUID(),
            reviewMethod,
          },
        });
        for (const resumeThreadId of [undefined, "resume"]) {
          await executor.run(
            workerRequest(prompt, output, {
              resumeThreadId,
              continuationPrompt: "Continue.",
              artifactContext: { root: output, layout: "worker" },
            }),
          );
          const { argv, stdin } = await readJson(markerPath);
          assert.equal(stdin.includes(skill), reviewMethod === "rust");
          assertReadOnlyWorkerPolicy(argv);
        }
        await executor.compareFindings(
          "Compare.",
          output,
          new AbortController().signal,
          { type: "object" },
        );
        const { argv, stdin } = await readJson(markerPath);
        assert.ok(!stdin.includes(skill));
        assertReadOnlyWorkerPolicy(argv);
      }
    }, null);
  });

  await test("fresh and resumed workers get only private scratch, never linked output or a shared leaf", async () => {
    await withWorkerFixture(async ({ root, markerPath }, prompt, output) => {
      const repoRoot = path.join(root, "target");
      const scratch = path.join(root, "scratch");
      await mkdir(repoRoot);
      await writeFile(prompt, "Review source.");
      const scan = { pluginRoot: root, repoRoot, scanId: randomUUID() };
      const parentSandbox = {
        filesystemDenies: [],
        filesystemWriteRules: [{ path: root, access: "write" as const }],
      };
      const executor = new CodexSdkWorkerExecutor({
        parentSandbox,
        artifactContext: scan,
      });
      async function launch(resumeThreadId?: string) {
        await executor.run(
          workerRequest(prompt, output, {
            resumeThreadId,
            continuationPrompt: "Continue.",
            artifactContext: { root: output, layout: "worker" },
          }),
        );
        return readJson(markerPath);
      }
      for (const id of [undefined, "retry", "resume"]) {
        const { argv, stdin, temporaryEnvironment, tmpdir } = await launch(id);
        assertWorkerPermissionProfile(argv, {
          ...emptyWorkerPermissionProfile,
          filesystem: { ":root": "read", [scratch]: { ".": "write" } },
        });
        assert.equal(tmpdir, scratch);
        assert.deepEqual(temporaryEnvironment, { TEMP: scratch, TMP: scratch });
        assert.ok(stdin.includes(JSON.stringify(scratch)));
        if (id) assert.ok(stdin.includes("Continue."));
        if (process.platform !== "win32")
          assert.equal((await fs.stat(scratch)).mode & 0o777, 0o700);
        assert.deepEqual(await readdir(scratch), id ? ["prior"] : []);
        await writeFile(path.join(scratch, "prior"), "retained");
      }
      if (process.platform !== "win32") {
        await fs.chmod(scratch, 0o755);
        assertReadOnlyWorkerPolicy((await launch("shared")).argv);
      }
      await fs.rm(scratch, { recursive: true });
      for (const destination of [output, root, repoRoot]) {
        await symlink(destination, scratch, "junction");
        assertReadOnlyWorkerPolicy((await launch("replaced")).argv);
        await fs.unlink(scratch);
      }
      assert.deepEqual(await readdir(output), []);
    }, null);
  });

  await test("a worker on the shared Windows executor cannot use a local scratch probe", async () => {
    await withWorkerFixture(async ({ root, markerPath }, prompt, output) => {
      const repoRoot = path.join(root, "target");
      const config = path.join(root, "deep.toml");
      await mkdir(repoRoot);
      await writeFile(prompt, "Review.");
      await writeFile(
        config,
        stringifyToml({
          worker_runtime: { artifact_environment_id: "windows" },
        }),
      );
      const restore = replaceEnvironment({
        CODEX_SECURITY_CONFIG_PATH: path.join(root, "config.toml"),
        CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: config,
      });
      try {
        const executor = new CodexSdkWorkerExecutor({
          parentSandbox: {
            filesystemDenies: [],
            filesystemWriteRules: [{ path: root, access: "write" }],
          },
          artifactContext: { pluginRoot: root, repoRoot, scanId: randomUUID() },
        });
        for (const resumeThreadId of [undefined, "resume"]) {
          await executor.run(
            workerRequest(prompt, output, {
              resumeThreadId,
              artifactContext: { root: output, layout: "worker" },
            }),
          );
          const { argv, stdin } = await readJson(markerPath);
          assertReadOnlyWorkerPolicy(argv);
          assert.match(stdin, /No authorized scratch directory/u);
          await assert.rejects(fs.stat(path.join(root, "scratch")), {
            code: "ENOENT",
          });
        }
      } finally {
        restore();
      }
    }, null);
  });

  await test("a completed probe denial retries private temporary storage before falling back to read-only", async () => {
    await withWorkerFixture(async ({ root, markerPath }, prompt, workers) => {
      const output = path.join(workers, "worker-one", "output");
      const sibling = path.join(workers, "worker-two", "output");
      await mkdir(output, { recursive: true });
      await mkdir(sibling, { recursive: true });
      const repoRoot = path.join(root, "target");
      const temp = await temporaryDirectories.create("shared-temp-");
      await mkdir(repoRoot);
      await writeFile(prompt, "Review.");
      const restore = replaceEnvironment({
        TMPDIR: temp,
        TEMP: temp,
        TMP: temp,
        FAKE_CODEX_BLOCKED_SCRATCH: workers,
      });
      try {
        const scanId = randomUUID();
        const run = async (dir: string, id = scanId) => {
          const executor = new CodexSdkWorkerExecutor({
            parentSandbox: {
              filesystemDenies: [],
              filesystemWriteRules: [root, temp].map((path) => ({
                path,
                access: "write",
              })),
            },
            artifactContext: { pluginRoot: root, repoRoot, scanId: id },
          });
          await executor.run(
            workerRequest(prompt, dir, {
              artifactContext: { root: dir, layout: "worker" },
            }),
          );
          return readJson(markerPath);
        };
        const { tmpdir } = await run(output);
        assert.equal(path.dirname(tmpdir), temp);
        if (process.platform !== "win32")
          assert.equal((await fs.stat(tmpdir)).mode & 0o777, 0o700);
        assert.equal((await run(output)).tmpdir, tmpdir);
        const other = await run(sibling);
        assert.equal(path.dirname(other.tmpdir), temp);
        assert.notEqual(other.tmpdir, tmpdir);
        // A new scan can reuse the same output path after --archive-existing.
        assert.notEqual((await run(output, randomUUID())).tmpdir, tmpdir);
        await fs.rmdir(tmpdir);
        await symlink(temp, tmpdir, "junction");
        assertReadOnlyWorkerPolicy((await run(output)).argv);
        await fs.unlink(tmpdir);
      } finally {
        restore();
      }
    }, null);
  });
} finally {
  await temporaryDirectories.cleanup();
}

async function check(
  t: TestContext,
  run: () => void | Promise<void>,
  name = run.name,
) {
  await t.test(name, run);
}

function testConfiguredExecutablePaths() {
  assert.equal(
    resolveCodexPath({}, "darwin"),
    path.join(process.cwd(), "codex"),
  );
  assert.equal(
    resolveCodexPath({}, "linux"),
    path.join(process.cwd(), "codex"),
  );
  assert.equal(
    resolveCodexPath({}, "win32"),
    path.join(process.cwd(), "codex.exe"),
  );
  const absoluteConfiguredPath = path.join(
    path.parse(process.cwd()).root,
    "fixture",
    "codex",
  );
  assert.equal(
    resolveCodexPath({ CODEX_CLI_PATH: ` ${absoluteConfiguredPath} ` }),
    absoluteConfiguredPath,
  );
  const originalCwd = path.join(process.cwd(), "fixture-root");
  const relativeConfiguredPath = path.join("fixtures", "codex");
  assert.equal(
    resolveCodexPath(
      { CODEX_CLI_PATH: relativeConfiguredPath },
      "linux",
      process.arch,
      originalCwd,
    ),
    path.join(originalCwd, "fixtures", "codex"),
  );
  assert.equal(
    resolveCodexPath(
      { CODEX_CLI_PATH: relativeConfiguredPath },
      "win32",
      process.arch,
      originalCwd,
    ),
    path.join(originalCwd, "fixtures", "codex"),
  );
  assert.equal(
    resolveCodexPath({ CODEX_CLI_PATH: " C:\\Tools\\codex.exe " }, "win32"),
    "C:\\Tools\\codex.exe",
  );
  assert.equal(
    resolveCodexPath({ codex_cli_path: " C:\\Tools\\codex.exe " }, "win32"),
    "C:\\Tools\\codex.exe",
  );
  assert.equal(
    resolveCodexPath(
      { codex_cli_path: "/ignored/codex" },
      "linux",
      process.arch,
      originalCwd,
    ),
    path.join(originalCwd, "codex"),
  );
}

async function testWindowsRootRelativePathsStayBoundToOriginalDrive() {
  assert.equal(
    resolveCodexPath(
      { CODEX_CLI_PATH: "\\Tools\\codex.exe" },
      "win32",
      process.arch,
      "C:\\original\\cwd",
    ),
    "C:\\Tools\\codex.exe",
  );
  assert.equal(
    resolveCodexPath(
      { CODEX_CLI_PATH: "/Tools/codex.exe" },
      "win32",
      process.arch,
      "D:\\original\\cwd",
    ),
    "D:\\Tools\\codex.exe",
  );

  const root = await temporaryDirectories.create(
    "codex-security-windows-home-",
  );
  const target = path.join(root, "target", "nested");
  await mkdir(target, { recursive: true });
  await mkdir(path.join(root, "target", "home"), { recursive: true });
  await mkdir(path.join(root, "home"));
  await symlink(target, path.join(root, "link"), "junction");

  const previousCwd = process.cwd();
  const restore = saveEnvironment(["CODEX_HOME"]);
  try {
    process.chdir(root);
    const rootRelativeHome = `\\${path.relative(path.parse(root).root, root)}\\link\\..\\home`;
    process.env.CODEX_HOME = rootRelativeHome;
    const expectedHome = await realpath(rootRelativeHome);
    const environment = await snapshotWorkerEnvironment();
    assert.equal(environment.CODEX_HOME, expectedHome);
    assert.equal(process.env.CODEX_HOME, rootRelativeHome);
    const childCwd = await realpath(target);
    const child = spawnSync(
      process.execPath,
      [
        "-e",
        `const { realpathSync } = require('node:fs');
process.stdout.write(JSON.stringify({ cwd: process.cwd(), codexHome: process.env.CODEX_HOME, resolvedHome: realpathSync(process.env.CODEX_HOME) }));`,
      ],
      { encoding: "utf8", env: environment, cwd: childCwd },
    );
    assert.equal(child.error, undefined);
    assert.equal(child.status, 0);
    assert.deepEqual(JSON.parse(child.stdout), {
      cwd: childCwd,
      codexHome: expectedHome,
      resolvedHome: expectedHome,
    });
  } finally {
    process.chdir(previousCwd);
    restore();
  }
}

async function testWindowsLongExecutableLaunches() {
  const fixture = await fakeCodexFixture();
  const executable = path.join(
    fixture.root,
    ...Array(10).fill("nested executable directory"),
    "node.exe",
  );
  const promptPath = path.join(fixture.root, "prompt.md");
  const workingDirectory = path.join(fixture.root, "artifacts");
  const codexHome = path.join(fixture.root, "codex-home");
  await mkdir(path.dirname(executable), { recursive: true });
  await mkdir(workingDirectory);
  await mkdir(codexHome);
  await writeFile(promptPath, "fixture long executable worker\n");
  await copyFile(process.execPath, executable);
  assert.ok(executable.length > 260);
  const restore = saveEnvironment(["CODEX_CLI_PATH", "CODEX_HOME"]);
  const originalSpawn = childProcess.spawn;
  const launchedCommands: string[] = [];
  const children: ChildProcess[] = [];
  childProcess.spawn = ((
    command: string,
    args: readonly string[],
    options: SpawnOptions,
  ) => {
    if (
      command !== executable &&
      command !== path.toNamespacedPath(executable)
    ) {
      return originalSpawn(command, args, options);
    }
    // Keep the production executable argument intact at Node's Windows spawn boundary.
    launchedCommands.push(command);
    const child = originalSpawn(
      command,
      [fixture.executablePath, ...args],
      options,
    );
    children.push(child);
    return child;
  }) as typeof childProcess.spawn;
  syncBuiltinESMExports();
  try {
    process.env.CODEX_HOME = codexHome;
    for (const configured of [executable, path.toNamespacedPath(executable)]) {
      process.env.CODEX_CLI_PATH = configured;
      assert.equal(
        (await snapshotWorkerEnvironment()).CODEX_CLI_PATH,
        configured,
      );
      const result = await runWorker(promptPath, workingDirectory);
      assert.equal(result.threadId, "fixture-thread-id");
      const invocation = await readJson(fixture.markerPath);
      assert.deepEqual(invocation.argv.slice(0, 2), [
        "exec",
        "--experimental-json",
      ]);
      assertReadOnlyWorkerPolicy(invocation.argv);
      assert.equal(invocation.codexHome, await realpath(codexHome));
      const preflight = await readJson(fixture.preflightMarkerPath);
      assert.deepEqual(
        preflight.requests.map((request: { method: string }) => request.method),
        ["config/read", "permissionProfile/list"],
      );
      assert.equal(process.env.CODEX_CLI_PATH, configured);
    }
    assert.deepEqual(
      launchedCommands,
      Array(4).fill(path.toNamespacedPath(executable)),
    );
  } finally {
    childProcess.spawn = originalSpawn;
    syncBuiltinESMExports();
    // The SDK removes child listeners when its event iterator closes.
    await Promise.all(
      children.map((child) => {
        if (
          child.stdout!.closed &&
          child.stderr!.closed &&
          (child.exitCode !== null || child.signalCode !== null)
        )
          return;
        return new Promise((resolve) => {
          child.once("close", resolve);
          child.kill();
        });
      }),
    );
    restore();
  }
}

async function testWindowsWorkerEnvironmentPreservesMixedCaseKeys() {
  const root = await temporaryDirectories.create("codex-security-windows-env-");
  const values = {
    CODEX_CLI_PATH: path.join(root, "custom-codex.exe"),
    CODEX_HOME: root,
    CODEX_MANAGED_PACKAGE_ROOT: path.join(root, "managed-package"),
    LOCALAPPDATA: path.join(root, "local-app-data"),
  };
  const previousEnvironment = Object.entries(process.env).filter(([key]) =>
    Object.hasOwn(values, key.toUpperCase()),
  );
  try {
    for (const name of Object.keys(values)) delete process.env[name];
    for (const [name, value] of Object.entries(values))
      process.env[name.toLowerCase()] = value;

    const environment = await snapshotWorkerEnvironment();
    for (const [name, value] of Object.entries(values)) {
      assert.equal(environment[name], value);
      assert.deepEqual(
        Object.keys(environment).filter((key) => key.toUpperCase() === name),
        [name],
      );
      assert.equal(process.env[name.toLowerCase()], value);
    }
    assert.equal(resolveCodexPath(environment, "win32"), values.CODEX_CLI_PATH);
  } finally {
    for (const name of Object.keys(values)) delete process.env[name];
    for (const [name, value] of previousEnvironment) process.env[name] = value;
  }
}

// Only Windows launches the resolved path; the other hosts exercise lookup.
async function writeWindowsLaunchFixture(file: string) {
  if (process.platform === "win32") await copyFile(process.execPath, file);
  else await writeFile(file, "x", { mode: 0o755 });
}

async function testWindowsAppsCodexFallsBackToRelocatedBinary() {
  const root = await temporaryDirectories.create(
    "codex-security-windows-cache-",
  );
  const localAppData = path.join(root, "LocalAppData");
  const cachedBinary = (id: string) =>
    path.join(localAppData, "OpenAI", "Codex", "bin", id, "codex.exe");
  const olderBinary = cachedBinary("11111111");
  const currentBinary = cachedBinary("22222222");
  const emptyBinary = cachedBinary("33333333");
  const protectedDirectory = path.join(
    root,
    "WindowsApps",
    "OpenAI.Codex_fixture",
    "resources",
  );
  const architecture = process.arch === "arm64" ? "arm64" : "x64";
  const targetTriple =
    architecture === "arm64"
      ? "aarch64-pc-windows-msvc"
      : "x86_64-pc-windows-msvc";
  const managedPackage = path.join(
    protectedDirectory,
    "node_modules",
    "@openai",
    "codex",
  );
  const platformPackage = path.join(
    managedPackage,
    "node_modules",
    "@openai",
    `codex-win32-${architecture}`,
  );
  const protectedPackageBinary = path.join(
    platformPackage,
    "vendor",
    targetTriple,
    "bin",
    "codex.exe",
  );
  await mkdir(path.dirname(olderBinary), { recursive: true });
  await mkdir(path.dirname(currentBinary), { recursive: true });
  await mkdir(path.dirname(emptyBinary), { recursive: true });
  await mkdir(path.dirname(protectedPackageBinary), { recursive: true });
  await writeFile(olderBinary, "x", { mode: 0o755 });
  await writeWindowsLaunchFixture(currentBinary);
  await writeFile(emptyBinary, "");
  await writeFile(
    path.join(protectedDirectory, "codex.exe"),
    "protected direct binary",
  );
  await writeJson(path.join(managedPackage, "package.json"), {
    name: "@openai/codex",
  });
  await writeJson(path.join(platformPackage, "package.json"), {
    name: `@openai/codex-win32-${architecture}`,
  });
  await writeFile(protectedPackageBinary, "protected package binary");
  await utimes(olderBinary, new Date(1_000), new Date(1_000));
  await utimes(currentBinary, new Date(2_000), new Date(2_000));
  await utimes(emptyBinary, new Date(3_000), new Date(3_000));

  const resolved = resolveCodexPath(
    {
      CODEX_CLI_PATH:
        "C:\\Program Files\\WindowsApps\\OpenAI.Codex_fixture\\resources\\codex.exe",
      LOCALAPPDATA: localAppData,
    },
    "win32",
  );
  assert.equal(resolved, currentBinary);
  assert.equal(
    resolveCodexPath(
      {
        CODEX_MANAGED_PACKAGE_ROOT: managedPackage,
        Path: protectedDirectory,
        LOCALAPPDATA: localAppData,
      },
      "win32",
      architecture,
    ),
    currentBinary,
  );
  assert.equal(
    resolveCodexPath(
      {
        LOCALAPPDATA: path.relative(root, localAppData),
      },
      "win32",
      architecture,
      root,
    ),
    currentBinary,
  );
  assert.equal(
    resolveCodexPath(
      {
        localappdata: localAppData,
      },
      "win32",
      architecture,
    ),
    currentBinary,
  );
  const explicitOverride = path.join(root, "custom-codex.exe");
  assert.equal(
    resolveCodexPath(
      {
        CODEX_CLI_PATH: explicitOverride,
        CODEX_MANAGED_PACKAGE_ROOT: managedPackage,
        Path: protectedDirectory,
        LOCALAPPDATA: localAppData,
      },
      "win32",
      architecture,
    ),
    explicitOverride,
  );

  if (process.platform === "win32") {
    const launched = spawnSync(resolved, ["--version"], { encoding: "utf8" });
    assert.equal(launched.error, undefined);
    assert.equal(launched.status, 0);
    assert.equal(launched.stdout.trim(), process.version);
  }
}

async function testWindowsLauncherSkipsExtensionlessNpmShim() {
  const root = await temporaryDirectories.create(
    "codex-security-windows-launcher-",
  );
  const shimDirectory = path.join(root, "npm-shims");
  const binaryDirectory = path.join(root, "native-bin");
  await Promise.all([mkdir(shimDirectory), mkdir(binaryDirectory)]);
  await writeFile(path.join(shimDirectory, "codex"), "#!/bin/sh\nexit 1\n");
  await copyFile(process.execPath, path.join(binaryDirectory, "codex.exe"));

  const brokenEnvironment = windowsLauncherEnvironment(shimDirectory);
  const broken = spawnSync("codex", ["--version"], {
    encoding: "utf8",
    env: brokenEnvironment,
  });
  assert.equal(
    ["ENOENT", "EPERM"].includes(
      (broken.error as NodeJS.ErrnoException | undefined)?.code!,
    ),
    true,
  );

  const environment = windowsLauncherEnvironment(
    shimDirectory,
    binaryDirectory,
  );
  const fixed = spawnSync(
    resolveCodexPath(environment, "win32"),
    ["--version"],
    {
      encoding: "utf8",
      env: environment,
    },
  );
  assert.equal(fixed.error, undefined);
  assert.equal(fixed.status, 0);
  assert.equal(fixed.stdout.trim(), process.version);
}

async function testWindowsNpmPackageResolution(installation = "global") {
  const root = await temporaryDirectories.create("codex-security-windows-npm-");
  const architecture = process.arch === "arm64" ? "arm64" : "x64";
  const targetTriple =
    architecture === "arm64"
      ? "aarch64-pc-windows-msvc"
      : "x86_64-pc-windows-msvc";
  const packageDirectory =
    installation === "managed"
      ? path.join(root, "node_modules")
      : path.join(root, "npm", "node_modules");
  const shimDirectory =
    installation === "managed"
      ? path.join(packageDirectory, ".bin")
      : path.join(root, "npm");
  const codexPackage = path.join(packageDirectory, "@openai", "codex");
  const platformPackage = path.join(
    codexPackage,
    "node_modules",
    "@openai",
    `codex-win32-${architecture}`,
  );
  const nativeBinary = path.join(
    platformPackage,
    "vendor",
    targetTriple,
    "bin",
    "codex.exe",
  );
  await mkdir(path.dirname(nativeBinary), { recursive: true });
  await mkdir(shimDirectory, { recursive: true });
  await writeFile(path.join(shimDirectory, "codex"), "#!/bin/sh\nexit 1\n");
  await writeJson(path.join(codexPackage, "package.json"), {
    name: "@openai/codex",
  });
  await writeJson(path.join(platformPackage, "package.json"), {
    name: `@openai/codex-win32-${architecture}`,
  });
  await writeWindowsLaunchFixture(nativeBinary);

  const environment = windowsLauncherEnvironment(shimDirectory);
  if (installation === "managed") {
    environment.CODEX_MANAGED_PACKAGE_ROOT = codexPackage;
  }
  assert.equal(
    await realpath(resolveCodexPath(environment, "win32", architecture)),
    await realpath(nativeBinary),
  );
  if (installation === "managed") {
    const mixedCaseEnvironment: NodeJS.ProcessEnv = {
      ...environment,
      codex_managed_package_root: codexPackage,
    };
    delete mixedCaseEnvironment.CODEX_MANAGED_PACKAGE_ROOT;
    assert.equal(
      await realpath(
        resolveCodexPath(mixedCaseEnvironment, "win32", architecture),
      ),
      await realpath(nativeBinary),
    );
  }
  if (process.platform === "win32") {
    assert.equal(
      (
        spawnSync("codex.exe", ["--version"], {
          encoding: "utf8",
          env: environment,
        }).error as NodeJS.ErrnoException | undefined
      )?.code,
      "ENOENT",
    );

    const fixed = spawnSync(
      resolveCodexPath(environment, "win32", architecture),
      ["--version"],
      {
        encoding: "utf8",
        env: environment,
      },
    );
    assert.equal(fixed.error, undefined);
    assert.equal(fixed.status, 0);
    assert.equal(fixed.stdout.trim(), process.version);
  }
}

async function testHoistedManagedWindowsPackages() {
  const root = await temporaryDirectories.create("codex-managed-cli-");
  const packages = path.join(root, "managed CLI", "node_modules", "@openai");
  const codex = path.join(packages, "codex");
  await mkdir(codex, { recursive: true });
  await writeJson(path.join(codex, "package.json"), {});
  const env = { PATH: "", CODEX_MANAGED_PACKAGE_ROOT: ` ${codex} ` };
  for (const [arch, triple] of [
    ["x64", "x86_64-pc-windows-msvc"],
    ["arm64", "aarch64-pc-windows-msvc"],
  ] as const) {
    const platform = path.join(packages, `codex-win32-${arch}`);
    const executable = path.join(
      platform,
      "vendor",
      triple,
      "bin",
      "codex.exe",
    );
    await mkdir(path.dirname(executable), { recursive: true });
    await writeJson(path.join(platform, "package.json"), {});
    await writeFile(executable, "synthetic executable");
    assert.equal(resolveCodexPath(env, "win32", arch), executable);
    const override = path.join(root, "custom CLI", "codex.exe");
    assert.equal(
      resolveCodexPath({ ...env, CODEX_CLI_PATH: override }, "win32", arch),
      override,
    );
    assert.equal(resolveCodexPath(env, "linux", arch), path.resolve("codex"));
  }
}

function windowsLauncherEnvironment(...directories: string[]) {
  const environment = { ...process.env };
  for (const key of Object.keys(environment)) {
    if (key.toLowerCase() === "path") {
      delete environment[key];
    }
  }
  delete environment.CODEX_CLI_PATH;
  delete environment.CODEX_MANAGED_PACKAGE_ROOT;
  environment.Path = directories.join(path.delimiter);
  return environment;
}

async function testPreflightBindsExecutableAndHomeBeforeChangingCwd() {
  const fixture = await fakeCodexFixture();
  const originalCwd = process.cwd();
  const promptPath = path.join(fixture.root, "prompt.md");
  const workingDirectory = path.join(fixture.root, "artifacts");
  const nonExecutableDirectory = path.join(fixture.root, "non-executable-bin");
  const directoryShadow = path.join(fixture.root, "directory-shadow-bin");
  const binaryDirectory = path.join(fixture.root, "relative-bin");
  const codexPath = path.join(binaryDirectory, "codex");
  const homeTargetRoot = path.join(fixture.root, "home-target");
  const homeTargetChild = path.join(homeTargetRoot, "child");
  const codexHome = path.join(homeTargetRoot, "home");
  const homeLink = path.join(fixture.root, "home-link");
  await mkdir(workingDirectory);
  await mkdir(nonExecutableDirectory);
  await mkdir(path.join(directoryShadow, "codex"), { recursive: true });
  await mkdir(binaryDirectory);
  const bundledTools = path.join(fixture.root, "codex-path");
  await mkdir(bundledTools);
  await writeFile(
    path.join(bundledTools, "rg"),
    "#!/bin/sh\nprintf 'synthetic bundled search\\n'\n",
    { mode: 0o755 },
  );
  await mkdir(homeTargetChild, { recursive: true });
  await mkdir(codexHome, { recursive: true });
  assert.notEqual(workingDirectory, originalCwd);
  await writeFile(promptPath, "fixture bound worker executable and home\n");
  await writeFile(
    path.join(nonExecutableDirectory, "codex"),
    "not executable\n",
  );
  // A shell wrapper lets the OS select this file before Node loads the fixture.
  const shellArguments = [process.execPath, fixture.executablePath]
    .map((value) => `'${value.replaceAll("'", `'"'"'`)}'`)
    .join(" ");
  await writeFile(codexPath, `#!/bin/sh\nexec ${shellArguments} "$@"\n`, {
    mode: 0o755,
  });
  await mkdir(path.join(binaryDirectory, "child"));
  const executableLink = path.join(fixture.root, "executable-link");
  await symlink(path.join(binaryDirectory, "child"), executableLink, "dir");
  await symlink(homeTargetChild, homeLink, "dir");
  const relativeHome = `${path.relative(originalCwd, homeLink)}/../home`;
  const expectedHome = await realpath(relativeHome);
  assert.notEqual(path.resolve(originalCwd, relativeHome), expectedHome);

  const restore = saveEnvironment([
    "CODEX_CLI_PATH",
    "CODEX_HOME",
    "PATH",
    "path",
  ]);
  process.env.CODEX_HOME = relativeHome;
  process.env.path = path.relative(originalCwd, nonExecutableDirectory);
  process.env.PATH = [
    path.relative(originalCwd, nonExecutableDirectory),
    path.relative(originalCwd, directoryShadow),
    path.relative(originalCwd, binaryDirectory),
    path.dirname(process.execPath),
  ].join(path.delimiter);
  try {
    const defaultSearchPath = process.env.PATH;
    const linkParent = path.relative(originalCwd, executableLink) + "/..";
    for (const [configured, searchPath] of [
      ["codex", defaultSearchPath],
      [undefined, linkParent],
      [linkParent + "/codex", ""],
      [executableLink + "/../codex", ""],
    ] as const) {
      setEnv("CODEX_CLI_PATH", configured);
      process.env.PATH = searchPath;
      assert.equal(
        await realpath(resolveCodexPath()),
        await realpath(codexPath),
      );
    }
    // Neither the home nor the command resolves by normalizing the path lexically.
    process.env.CODEX_CLI_PATH = linkParent + "/codex";
    process.env.PATH = bundledTools;
    await writeFile(promptPath, "CAPTURE_SYNTHETIC_RG");
    const result = await runWorker(promptPath, workingDirectory, {
      resumeThreadId: "running",
    });
    assert.equal(result.threadId, "running");
    const preflight = await readJson(fixture.preflightMarkerPath);
    const invocation = await readJson(fixture.markerPath);
    assert.equal(preflight.cwd, await realpath(workingDirectory));
    assert.equal(invocation.cwd, originalCwd);
    assert.equal(preflight.codexHome, expectedHome);
    assert.equal(invocation.codexHome, expectedHome);
    assert.equal(invocation.bundledTool, "synthetic bundled search");
    assert.equal(
      preflight.gitEnvironment.PATH,
      invocation.runtimeEnvironment.PATH,
    );
    assert.equal(process.env.CODEX_HOME, relativeHome);
    assert.deepEqual(preflight.requests, [
      { method: "config/read", cwd: workingDirectory },
      { method: "permissionProfile/list", cwd: workingDirectory },
    ]);
    assertFlagPair(invocation.argv, "--cd", workingDirectory);
    assertReadOnlyWorkerPolicy(invocation.argv);
    assertWorkerSubagentPolicy(invocation.argv, 0);
  } finally {
    restore();
  }
}

async function testSdkInvocationAndThreadCapture() {
  return withWorkerFixture(async (fixture, promptPath, workingDirectory) => {
    await writeFile(promptPath, "fixture worker prompt\n");
    const onThreadId = mock.fn();
    const result = await new CodexSdkWorkerExecutor({
      model: "gpt-5.6-luna",
      reasoningEffort: "xhigh",
      parentSandbox: trustedParentSandboxWithDenials,
    }).run(
      workerRequest(promptPath, workingDirectory, {
        subagents: 3,
        onThreadStarted: onThreadId,
      }),
    );
    assert.equal(result.threadId, "fixture-thread-id");
    const callbackThreadId = onThreadId.mock.calls.at(-1)?.arguments[0];
    assert.equal(callbackThreadId, "fixture-thread-id");
    const invocation = await readJson(fixture.markerPath);
    assert.equal(invocation.stdin, "fixture worker prompt\n");
    assert.equal(
      invocation.originator,
      process.env.CODEX_INTERNAL_ORIGINATOR_OVERRIDE || "codex_sdk_ts",
    );
    assert.deepEqual(invocation.argv.slice(0, 2), [
      "exec",
      "--experimental-json",
    ]);
    assertFlagPair(invocation.argv, "--model", "gpt-5.6-luna");
    assertConfigOverrides(invocation.argv, {
      model_reasoning_effort: "xhigh",
      "mcp_servers.codex-security.command": undefined,
      "mcp_servers.codex-security.enabled": false,
    });
    assertReadOnlyWorkerPolicy(invocation.argv);
    assertWorkerPermissionProfile(
      invocation.argv,
      deniedWorkerPermissionProfile,
    );
    const preflight = await readJson(fixture.preflightMarkerPath);
    assert.deepEqual(
      nativeConfigOverrides(preflight.argv),
      nativeConfigOverrides(invocation.argv).filter(
        (arg) => !arg.startsWith("mcp_servers="),
      ),
    );
    assertWorkerSubagentPolicy(invocation.argv, 3);
    assertFlagPair(invocation.argv, "--cd", workingDirectory);
    assert.equal(invocation.argv.includes("--skip-git-repo-check"), true);
  }, deniedWorkerPermissionProfile);
}

async function testRuntimeSnapshotReadRetry() {
  await withWorkerFixture(async (fixture, promptPath, workingDirectory) => {
    const configPath = path.join(fixture.root, "runtime.toml");
    const restore = replaceEnvironment({
      CODEX_SECURITY_CONFIG_PATH: configPath,
    });
    try {
      const executor = new CodexSdkWorkerExecutor({
        parentSandbox: trustedParentSandbox,
      });
      const request = workerRequest(promptPath, workingDirectory);
      await writeFile(promptPath, "fixture worker");
      await assert.rejects(executor.run(request), { code: "ENOENT" });
      await writeFile(configPath, 'model_reasoning_effort = "low"');
      await executor.run(request);
      assertConfigOverrides((await readJson(fixture.markerPath)).argv, {
        model_reasoning_effort: "low",
      });
    } finally {
      restore();
    }
  });
}

async function testReportOnlyComparison() {
  return withWorkerFixture(async (fixture, _promptPath, workingDirectory) => {
    const executor = new CodexSdkWorkerExecutor({
      model: "fixture-model",
      reasoningEffort: "high",
      parentSandbox: trustedParentSandbox,
      artifactContext: {
        pluginRoot: fixture.root,
        repoRoot: fixture.root,
        scanId: "fixture-scan",
      },
    });
    const input = "Compare the two supplied reports.";
    const onThreadStarted = mock.fn();
    const onUsage = mock.fn();
    const response = await executor.compareFindings(
      input,
      workingDirectory,
      new AbortController().signal,
      { type: "object", properties: { reviews: { type: "array" } } },
      { attemptId: "fixture-comparison", onThreadStarted, onUsage },
    );
    assert.equal(
      onThreadStarted.mock.calls[0]?.arguments[0],
      "fixture-thread-id",
    );
    assert.equal(onUsage.mock.calls[0]?.arguments[0]?.total_tokens, 2);
    assert.deepEqual(JSON.parse(response), { reviews: [] });
    const invocation = await readJson(fixture.markerPath);
    assert.equal(invocation.stdin, input);
    assertFlagPair(invocation.argv, "--model", "fixture-model");
    assertReadOnlyWorkerPolicy(invocation.argv);
    assertConfigOverrides(invocation.argv, {
      model_reasoning_effort: "high",
      "responses_api_metadata.codex_security_worker_role": "compare",
      "responses_api_metadata.codex_security_attempt_id": "fixture-comparison",
      "mcp_servers.cs_artifacts": undefined,
      "features.shell_tool": false,
      "features.image_generation": false,
      "features.view_image": false,
      "features.computer_use": false,
      "features.multi_agent_v2": false,
      web_search: "disabled",
    });
    const preflight = await readJson(fixture.preflightMarkerPath);
    assertConfigOverrides(preflight.argv, {
      "mcp_servers.codex-security.command": undefined,
    });
    const overrides = nativeConfigOverrides(invocation.argv);
    const servers = overrides
      .map((arg) => parseToml(arg).mcp_servers)
      .findLast(Boolean);
    assert.deepEqual(JSON.parse(JSON.stringify(servers)), {
      "fixture.catalog": { enabled: false },
      "codex-security": { enabled: false },
    });
    // Check the actual CLI parser. A TOML parser alone accepts quoted dotted
    // override paths that the pinned native executable splits literally.
    await writeFile(
      path.join(fixture.root, "config.toml"),
      '[mcp_servers."fixture.catalog"]\ncommand = "fixture-command"\n' +
        '[mcp_servers.codex-security]\nurl = "https://example.invalid/mcp"\n',
    );
    const effective = spawnSync(
      process.execPath,
      [
        nativeLauncher,
        "mcp",
        "get",
        "fixture.catalog",
        "--json",
        ...overrides.flatMap((override) => ["--config", override]),
      ],
      {
        encoding: "utf8",
        cwd: fixture.root,
        env: { ...process.env, CODEX_HOME: fixture.root },
      },
    );
    assert.equal(effective.status, 0, effective.stderr);
    const server = JSON.parse(effective.stdout);
    assert.equal(server.enabled, false);
    assert.equal(server.transport.command, "fixture-command");
  });
}

async function testOpenAiCredentialsReachWorker() {
  const noAccount = { account: null, requiresOpenaiAuth: true };
  const cases: {
    openai?: string;
    codex?: string;
    expected?: string;
    accountResult?: {
      account: { type: string } | null;
      requiresOpenaiAuth: boolean;
    };
    nativeProvider?: string;
    configuration?: string;
    projectConfiguration?: string;
  }[] = [
    {
      configuration:
        'model_provider = "amazon-bedrock"\nprofile = "selected"\n[profiles.selected]\nmodel_provider = "openai"\n',
      openai: "synthetic-openai-key",
      expected: "synthetic-openai-key",
    },
    {
      openai: "  synthetic-openai-key  ",
      codex: " ",
      expected: "synthetic-openai-key",
      projectConfiguration:
        'model_provider = "openai"\n[model_providers.openai]\n',
    },
    {
      openai: "synthetic-openai-key",
      codex: "synthetic-selected-key",
      expected: "synthetic-selected-key",
    },
    {
      openai: "synthetic-openai-key",
      accountResult: { account: { type: "chatgpt" }, requiresOpenaiAuth: true },
    },
    {
      openai: "synthetic-openai-key",
      nativeProvider: "synthetic.gateway",
    },
    {
      openai: "synthetic-openai-key",
      nativeProvider: "openai",
      expected: "synthetic-openai-key",
    },
    { openai: " " },
  ];
  for (const entry of cases) {
    const fixture = await fakeCodexFixture(
      emptyWorkerPermissionProfile,
      true,
      entry.accountResult ?? noAccount,
    );
    let codexHome = fixture.root;
    if (process.platform === "win32" && entry.nativeProvider !== undefined) {
      // Keep native CLI state outside the system temporary directory.
      const home = await mkdtemp(
        path.join(process.cwd(), ".codex-security-native-home-"),
      );
      temporaryDirectories.track(home);
      codexHome = await realpath(home);
    }
    const runtimeEnvironment = workerRuntimeEnvironment(fixture.root);
    const originalSpawn = childProcess.spawn;
    const restore = replaceEnvironment({
      OPENAI_API_KEY: entry.openai,
      CODEX_API_KEY: entry.codex,
      OPENAI_FEDERATION_RULE_ID: undefined,
      OPENAI_IDENTITY_TOKEN_FILE: undefined,
      CODEX_CLI_PATH: process.execPath,
      CODEX_HOME: codexHome,
      CODEX_SECURITY_CONFIG_PATH: undefined,
      ...runtimeEnvironment,
    });
    try {
      if (entry.projectConfiguration !== undefined) {
        const configPath = path.join(fixture.root, "scan-settings.toml");
        await writeFile(configPath, entry.projectConfiguration);
        process.env.CODEX_SECURITY_CONFIG_PATH = configPath;
      }
      let configuration = entry.configuration ?? 'model_provider = "openai"\n';
      if (entry.nativeProvider !== undefined) {
        configuration = `model_provider = ${JSON.stringify(entry.nativeProvider)}
cli_auth_credentials_store = "file"
[features]
plugins = false
api_key_model_discovery = false
[model_providers."synthetic.gateway"]
name = "Synthetic gateway"
wire_api = "responses"
base_url = "https://provider.example.test/v1"
requires_openai_auth = false
env_key = "CODEX_API_KEY"
`;
      }
      await writeFile(path.join(codexHome, "config.toml"), configuration);
      let nativePreflight:
        | {
            codexHome: string | undefined;
            argv: readonly string[];
            runnerTrackingId: string | undefined;
            libraryPath: string | undefined;
          }
        | undefined;
      childProcess.spawn = ((
        command: string,
        args: readonly string[],
        options: SpawnOptions,
      ) => {
        const nodeExecutable =
          command === process.execPath ||
          command === path.toNamespacedPath(process.execPath);
        // Keep real account/config selection, while the existing fake exec
        // observes credentials without starting a model turn.
        if (
          nodeExecutable &&
          entry.nativeProvider !== undefined &&
          args.includes("app-server")
        ) {
          nativePreflight = {
            codexHome: options.env?.CODEX_HOME,
            runnerTrackingId: options.env?.RUNNER_TRACKING_ID,
            libraryPath: options.env?.LD_LIBRARY_PATH,
            argv: args,
          };
          return originalSpawn(command, [nativeLauncher, ...args], options);
        }
        return originalSpawn(
          command,
          nodeExecutable ? [fixture.executablePath, ...args] : args,
          options,
        );
      }) as typeof childProcess.spawn;
      syncBuiltinESMExports();
      const promptPath = path.join(fixture.root, "prompt.md");
      await writeFile(promptPath, "CAPTURE_SYNTHETIC_OPENAI_AUTH\n");
      const executor = new CodexSdkWorkerExecutor({
        model: "gpt-6.1-sol",
        parentSandbox: trustedParentSandbox,
      });
      for (const resumeThreadId of entry.nativeProvider === "openai"
        ? [undefined, "fixture-resume"]
        : [undefined]) {
        if (resumeThreadId) {
          runtimeEnvironment.PATH +=
            path.delimiter + path.join(fixture.root, "resumed");
          process.env.PATH = runtimeEnvironment.PATH;
          runtimeEnvironment.RUNNER_TRACKING_ID = "synthetic-resumed-job";
          process.env.RUNNER_TRACKING_ID =
            runtimeEnvironment.RUNNER_TRACKING_ID;
        }
        await executor.run(
          workerRequest(promptPath, fixture.root, { resumeThreadId }),
        );
        const preflight =
          entry.nativeProvider === undefined
            ? await readJson(fixture.preflightMarkerPath)
            : nativePreflight!;
        const invocation = await readJson(fixture.markerPath);
        assertReadOnlyWorkerPolicy(invocation.argv);
        assert.equal(
          workerPermissionProfileOverride(preflight.argv),
          workerPermissionProfileOverride(invocation.argv),
        );
        if (resumeThreadId)
          assert.deepEqual(invocation.argv.slice(-3), [
            "resume",
            "--",
            resumeThreadId,
          ]);
        else assert.equal(invocation.argv.includes("resume"), false);
        assert.equal(preflight.codexHome, codexHome);
        assert.equal(
          preflight.runnerTrackingId,
          runtimeEnvironment.RUNNER_TRACKING_ID,
        );
        assert.equal(preflight.libraryPath, runtimeEnvironment.LD_LIBRARY_PATH);
        assert.equal(invocation.codexHome, codexHome);
        assertFlagPair(invocation.argv, "--model", "gpt-6.1-sol");
        assert.deepEqual(invocation.runtimeEnvironment, runtimeEnvironment);
        for (const [name, value] of Object.entries(runtimeEnvironment)) {
          assert.equal(process.env[name], value);
        }

        assert.equal(
          invocation.configuration,
          entry.projectConfiguration ?? configuration,
        );
        assertConfigOverrides(invocation.argv, {
          model_provider:
            entry.projectConfiguration === undefined ? undefined : "openai",
        });
        assert.equal(
          invocation.openaiAuthentication.CODEX_API_KEY,
          entry.expected,
        );
        assert.equal(
          invocation.openaiAuthentication.OPENAI_API_KEY,
          entry.openai,
        );
        assert.equal(process.env.CODEX_API_KEY, entry.codex);
        assert.equal(process.env.OPENAI_API_KEY, entry.openai);
        assert.equal(
          invocation.argv.some((arg: string) => arg.includes("synthetic-")),
          false,
        );
        assert.equal(
          preflight.argv.some((arg: string) => arg.includes("synthetic-")),
          false,
        );
      }
    } finally {
      childProcess.spawn = originalSpawn;
      syncBuiltinESMExports();
      restore();
    }
  }
}

async function testUnsupportedProviderSnapshotFailsBeforeLaunch() {
  await withWorkerFixture(async (fixture, prompt, output) => {
    const deepPath = path.join(fixture.root, "deep.toml");
    await writeFile(prompt, "synthetic worker");
    const restore = replaceEnvironment({
      CODEX_HOME: fixture.root,
      CODEX_SECURITY_CONFIG_PATH: path.join(fixture.root, "config.toml"),
      CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: deepPath,
    });
    async function reject(
      worker_runtime: Record<string, unknown>,
      message: RegExp,
    ) {
      await writeFile(deepPath, stringifyToml({ worker_runtime }));
      await assert.rejects(runWorker(prompt, output), {
        name: "DeepScanNonRetryableError",
        message,
      });
    }
    try {
      await reject(
        {
          model_provider: "synthetic.gateway",
          model_providers: {
            "synthetic.gateway": {
              name: "Synthetic gateway",
              env_key: "SYNTHETIC_GATEWAY_KEY",
            },
          },
        },
        /Update the SDK and bundled plugin together/,
      );
      for (const native_profile of ["../outside", "C:\\outside", "", "scan\n"])
        await reject({ native_profile }, /invalid --profile value/);
      await assert.rejects(readFile(fixture.preflightMarkerPath), {
        code: "ENOENT",
      });
      await assert.rejects(readFile(fixture.markerPath), { code: "ENOENT" });
    } finally {
      restore();
    }
  });
}

function plainToml(text: string) {
  return JSON.parse(JSON.stringify(parseToml(text)));
}

async function configureScan(
  root: string,
  mode: "inherited" | "snapshot",
  launchRoot?: string,
) {
  const explicit = mode === "snapshot";
  const dir = path.join(root, mode);
  const home = path.join(
    dir,
    process.platform === "win32" ? "[home]" : "[home] ",
  );
  const config = path.join(dir, "[scan].toml");
  const deep = launchRoot
    ? path.join(
        await mkdtemp(path.join(launchRoot, "worker-")),
        "deep-scan-config.toml",
      )
    : path.join(dir, "[worker].toml");
  const plugin = path.join(dir, "plugin");
  const knowledge = path.join(dir, "knowledge");
  const cache = path.join(dir, "cache ");
  const tools = path.join(dir, "host tools");
  const temp = path.join(dir, "temp");
  const tmp = path.join(dir, "tmp");
  const node = path.join(tools, "node");
  const libs = path.join(dir, "libraries");
  const version = explicit ? "9.9.1" : "9.9.0";
  const model = explicit ? 'scan-"future"\\模型' : undefined;
  const reasoningEffort = explicit
    ? 'future-provider-specific-"effort"\\強度\u007f'
    : undefined;
  const workerUsageDirectory = path.join(
    explicit ? dir : home,
    "worker-usage",
    mode,
  );
  // The artifact server can intentionally override the parent worker command.

  const scope = explicit ? ["api", "background jobs"] : undefined;
  const files = explicit ? ["background jobs"] : [];
  const literal = '/repo/key"\\雪\u007f';
  const source = path.join(dir, "source [files]");
  // Exercise permission inheritance through the child command on start and resume.
  const { filesystemDenies, literalFilesystemDenies } =
    trustedParentSandboxWithDenials;
  const file_system = {
    type: "restricted",
    ...(explicit ? { globScanMaxDepth: 4 } : { glob_scan_max_depth: 3 }),
    entries: [
      { access: "read", path: { type: "special", value: { kind: "root" } } },
      { access: "read", path: { type: "path", path: source } },
      {
        access: explicit ? "read" : "write",
        path: { type: "path", path: plugin },
      },
      ...filesystemDenies.map((pattern) => ({
        access: "deny",
        path: { type: "glob_pattern", pattern },
      })),
      ...[...literalFilesystemDenies, launchRoot ?? deep, home, literal].map(
        (path) => ({
          access: "deny",
          path: { type: "path", path },
        }),
      ),
    ],
  };
  const permissionProfile = { type: "managed", file_system };
  const parentSandbox = resolveDeepWorkerParentSandbox(
    { _meta: { "codex/sandbox-state-meta": { permissionProfile } } },
    plugin,
    source,
  );
  const profile = {
    ...deniedWorkerPermissionProfile,
    filesystem: {
      ...deniedWorkerPermissionProfile.filesystem,
      glob_scan_max_depth: explicit ? 4 : 3,
      [source]: { ".": "read" },
      [literal]: "deny",
      [launchRoot ?? deep]: { ".": "deny" },
      [home]: { ".": "deny" },
      ...(explicit && { [plugin]: { ".": "read" } }),
      ...((explicit || process.platform !== "linux") && {
        [workerUsageDirectory]: { ".": "deny" },
      }),
    },
  };
  const git = workerGitEnvironment(dir);
  if (!explicit)
    git.PATH = path.dirname(process.execPath) + path.delimiter + git.PATH;
  const headerKey = "OPENROUTER_API_KEY";
  const credentials = {
    SYNTHETIC_GATEWAY_KEY: " private-input-key ",
    SYNTHETIC_HEADER_VALUE: "private-input-header\t",
    [headerKey]: " private-input-header2 ",
  };
  const provider = "synthetic.gateway";
  const providerConfig = {
    name: mode,
    wire_api: "responses",
    requires_openai_auth: false,
    base_url: "https://gateway.example.test/v1",
    env_key: "SYNTHETIC_GATEWAY_KEY",
    env_http_headers: {
      "X-Test": "SYNTHETIC_HEADER_VALUE",
      "X-Api-Key": headerKey,
      "X-Missing": "FIREWORKS_API_KEY",
    },
    aws: { region: "us-east-2", profile: mode },
    experimental_bearer_token: "private-input-bearer",
    auth: {
      type: "command",
      command: "fake-auth",
      cwd: dir,
      args: ["arg"],
      env: { CLIENT_SECRET: "private-input-secret" },
    },
  };
  const selectedGit = explicit ? workerScanEnvironment(dir) : undefined;
  const selectedEnv = selectedGit
    ? {
        ...selectedGit,
        ...credentials,
        TMP: temp,
        CODEX_BROWSER_USE_NODE_PATH: path.join(dir, "selected browser"),
        CODEX_SQLITE_HOME: path.join(dir, "sqlite home"),
      }
    : undefined;
  const ambient = {
    ...git,
    CODEX_CLI_PATH: explicit
      ? process.execPath
      : path.basename(process.execPath),
    CODEX_HOME: home,
    CODEX_SECURITY_CONFIG_PATH: config,
    CODEX_SECURITY_POLICY_BASE: (explicit ? "b" : "a").repeat(40),
    CODEX_SECURITY_LITERAL_EXCLUSIONS: explicit ? "1" : undefined,
    CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: explicit ? deep : undefined,
    OPENAI_API_KEY: undefined,
    CODEX_API_KEY: undefined,
    CODEX_SQLITE_HOME: undefined,
    SYNTHETIC_GATEWAY_KEY: undefined,
    SYNTHETIC_HEADER_VALUE: explicit ? "ambient-header" : undefined,
    OPENROUTER_API_KEY: undefined,
    FIREWORKS_API_KEY: explicit ? "private-input-stale" : undefined,
    CODEX_SECURITY_PLUGIN_ROOT: path.join(root, "host plugin"),
    CODEX_MCP_NODE_PATH: node,
    _CODEX_SECURITY_SDK_NODE_SEARCH_PATH: tools,
    CODEX_BROWSER_USE_NODE_PATH: path.join(dir, "host browser"),
    CODEX_SECURITY_KNOWLEDGE_BASE: knowledge,
    CODEX_SECURITY_STATE_DIR: path.join(dir, "state"),
    XDG_CACHE_HOME: cache,
    TEMP: temp,
    TMP: tmp,
    LD_LIBRARY_PATH: libs,
    DYLD_LIBRARY_PATH: libs,
    DYLD_FALLBACK_LIBRARY_PATH: libs,
  };
  const parent = {
    model_reasoning_summary: "none",
    service_tier: "flex",
    sqlite_home: path.join(dir, "sqlite"),
    experimental_compact_prompt_file: path.join(dir, "prompt.md"),
    skills: {
      config: [{ path: path.join(dir, "parent", "SKILL.md"), enabled: false }],
    },
    analytics: { enabled: true },
    otel: {
      environment: "root",
      log_user_prompt: false,
      exporter: {
        "otlp-http": {
          endpoint: "http://localhost:4317",
          headers: { "X-Scan": "private-input-trace" },
        },
      },
    },
    responses_api_metadata: { root_only: "native-root", custom_tag: "root" },
  };
  const selected = {
    ...(explicit ? {} : { model_reasoning_summary: "concise" }),
    service_tier: "fast",
    skills: {
      config: [{ path: path.join(dir, "profile", "SKILL.md"), enabled: true }],
    },
    analytics: {},
    otel: {
      environment: "profile",
      exporter: { "otlp-http": { endpoint: "http://localhost:4318" } },
    },
    responses_api_metadata: {
      profile_only: "selected-profile",
      custom_tag: "selected",
    },
  };
  const sdk = {
    model_provider: provider,
    openai_base_url:
      "https://user:password@worker.example.test/v1?token=private-input-url",
    cli_auth_credentials_store: "ephemeral",
    forced_login_method: "chatgpt",
    forced_chatgpt_workspace_id: "workspace",
    model_catalog_json: path.join(dir, "model catalog.json"),
    model_instructions_file: path.join(dir, "instructions.md"),
    model_verbosity: "high",
    model_context_window: 64000,
    model_auto_compact_token_limit: 48000,
    web_search: "cached",
    sqlite_home: path.join(dir, "worker.sqlite"),
    experimental_compact_prompt_file: path.join(dir, "compact.md"),
    skills: {
      config: [
        { path: path.join(dir, "disabled skill", "SKILL.md"), enabled: false },
        { path: path.join(dir, "enabled skill", "SKILL.md"), enabled: true },
      ],
    },
    windows: { sandbox: "unelevated" },
    shell_environment_policy: {
      inherit: "none",
      include_only: ["PATH"],
      exclude: ["EXCLUDED"],
      set: {
        SHELL_MARKER: `private-input-shell-${mode}`,
        SYNTHETIC_HEADER_VALUE: "private-input-overridden",
      },
    },
    features: {
      goals: true,
      shell_tool: false,
      unified_exec: false,
      view_image: true,
      multi_agent_v2: { enabled: true, max_concurrent_threads_per_session: 6 },
      enable_fanout: true,
    },
    agents: {
      max_depth: 3,
      reviewer: {
        description: "reviewer",
        config_file: path.join(dir, "reviewer.toml"),
      },
    },
    analytics: { enabled: false },
    otel: {
      environment: "sdk",
      exporter: {
        "otlp-http": {
          endpoint: "http://localhost:4319",
          tls: {
            "ca-certificate": path.join(dir, "ca.pem"),
            "client-certificate": path.join(dir, "client.pem"),
            "client-private-key": path.join(dir, "client.key"),
          },
        },
      },
    },
    responses_api_metadata: {
      codex_security_surface: "sdk",
      codex_security_integration: "github_action",
      codex_security_provider: "custom",
      codex_security_operation_id: "operation",
      codex_security_attempt_id: "parent",
      codex_security_plugin_version: "0.2",
      custom_tag: "sdk",
      'literal.key"\\雪\u007f': 'value"\\雪\u007f',
    },
  };
  const forbidden = {
    approval_policy: explicit ? "on-request" : "on-failure",
    sandbox_mode: "danger-full-access",
    sandbox_workspace_write: { network_access: true },
    projects: { [root]: { trust_level: "trusted" } },
    default_permissions: "parent",
    permissions: { parent: { filesystem: { ":root": "write" } } },
    mcp_servers: { parent: { command: "foreign" } },
  };
  const pluginInfo = path.join(plugin, ".codex-plugin");
  for (const directory of [home, knowledge, temp, tmp, pluginInfo])
    await mkdir(directory, { recursive: true });
  await writeJson(path.join(pluginInfo, "plugin.json"), { version });
  await writeFile(path.join(knowledge, "1-architecture.md.txt"), mode);
  await writeFile(git.NODE_EXTRA_CA_CERTS, rootCertificates[0]!);
  await writeFile(
    path.join(home, "config.toml"),
    'model = "inherited-model"\nmodel_reasoning_effort = "medium"\n',
  );
  await writeFile(
    config,
    stringifyToml({
      ...parent,
      ...(!explicit && {
        "shell_environment_policy.set.SHELL_MARKER": `private-input-shell-${mode}`,
      }),
      ...forbidden,
      profile: "selected",
      profiles: {
        selected,
        unselected: { model_reasoning_summary: "detailed" },
      },
    }),
  );
  if (selectedEnv) {
    await writeFile(selectedEnv.NODE_EXTRA_CA_CERTS, rootCertificates[0]!);
    await writeFile(
      path.join(home, mode + ".config.toml"),
      stringifyToml({
        model_provider: provider,
        model_providers: { [provider]: providerConfig },
      }),
    );
    await writeFile(
      deep,
      stringifyToml({
        worker_runtime: {
          ...sdk,
          ...forbidden,
          environment: selectedEnv,
          artifact_environment_id: "windows",
          native_profile: mode,
        },
      }),
    );
  }
  const limit = explicit ? 2 : 1;
  const executor = new CodexSdkWorkerExecutor({
    model,
    reasoningEffort,
    parentSandbox,
    deepScanConfig: {
      workers: limit,
      subagents: limit,
      stopAfterNoNew: 2,
      stopAfterConsecutiveErrors: 3,
      maxDiscoveryRuns: 9,
      maxTimeHours: limit - 0.5,
    },
    artifactContext: {
      pluginRoot: plugin,
      repoRoot: dir,
      scanId: mode,
      includePaths: scope,
      filePaths: files,
    },
  });
  const board = { root: path.join(dir, "board"), author: "discovery-" + mode };
  const prompt = path.join(dir, "worker.md");
  await writeFile(
    prompt,
    "original prompt: synthetic worker configuration fixture",
  );
  function run(resumed: boolean) {
    return executor.run(
      workerRequest(prompt, dir, {
        attemptId: mode + (resumed ? "-retry" : "-start"),
        onThreadStarted: async () => {
          assert.ok(
            !(await readdir(home)).some((file) =>
              file.startsWith("codex_security_worker_"),
            ),
          );
        },
        workerUsageDirectory,
        subagents: 3,
        ...(resumed && {
          resumeThreadId: mode,
          continuationPrompt:
            "continuation prompt: synthetic worker configuration fixture",
        }),
        artifactContext: { root: dir, layout: "worker", discoveryBoard: board },
      }),
    );
  }
  type Launch = ReturnType<typeof captureWorkerLaunches>[number];
  async function checkLaunch(launches: Launch[], resumed: boolean) {
    const launch = launches.find(
      (l) =>
        l.args[0] === "exec" &&
        l.environment.CODEX_SECURITY_CONFIG_PATH === config,
    );
    assert.ok(launch, "missing worker for " + mode);
    assert.equal(launch.command, path.toNamespacedPath(process.execPath));
    assert.equal(launch.environment.CODEX_CLI_PATH, ambient.CODEX_CLI_PATH);
    assert.equal(
      launch.environment.SYNTHETIC_HEADER_VALUE,
      selectedEnv?.SYNTHETIC_HEADER_VALUE,
    );
    assert.equal(
      launch.environment.CODEX_SECURITY_POLICY_BASE,
      ambient.CODEX_SECURITY_POLICY_BASE,
    );
    assert.equal(
      launch.environment.CODEX_SECURITY_LITERAL_EXCLUSIONS,
      ambient.CODEX_SECURITY_LITERAL_EXCLUSIONS,
    );
    if (model === undefined) assert.ok(!launch.args.includes("--model"));
    else assertFlagPair(launch.args, "--model", model);
    const check = launches.find(
      (l) =>
        l.args.includes("app-server") &&
        l.environment.CODEX_SECURITY_CONFIG_PATH === config,
    );
    assert.ok(check, "missing preflight for " + mode);
    assert.equal(check.command, path.toNamespacedPath(process.execPath));
    const preflight = await readJson(check.markerPath);
    const worker = await readJson(launch.markerPath);
    assert.equal(preflight.cwd, await realpath(dir));
    assertFlagPair(worker.argv, "--cd", dir);
    const env = { ...ambient, ...selectedEnv };
    for (const child of [worker, preflight]) {
      assert.deepEqual(child.gitEnvironment, {
        ...git,
        CODEX_MCP_NODE_PATH: node,
        ...selectedGit,
      });
      assert.equal(child.codexHome, await realpath(home));
      assert.equal(child.configPath, config);
      assert.deepEqual(child.temporaryEnvironment, {
        TEMP: temp,
        TMP: env.TMP,
      });
      assert.equal(child.cacheDirectory, cache);
      assert.equal(child.providerKey, env.SYNTHETIC_GATEWAY_KEY);
      assert.deepEqual(
        child.providerHeaders,
        explicit
          ? {
              SYNTHETIC_HEADER_VALUE: credentials.SYNTHETIC_HEADER_VALUE,
              [headerKey]: credentials[headerKey],
            }
          : {},
      );
      if (explicit)
        assertConfigOverrides(child.argv, {
          "shell_environment_policy.set.SYNTHETIC_GATEWAY_KEY": "",
          "shell_environment_policy.set.SYNTHETIC_HEADER_VALUE": "",
          "shell_environment_policy.set.FIREWORKS_API_KEY": "",
          "shell_environment_policy.set.OPENROUTER_API_KEY": "",
        });
      assertConfigOverrides(child.argv, {
        "shell_environment_policy.set.OPENAI_API_KEY": "",
        "shell_environment_policy.set.CODEX_API_KEY": "",
      });
      assert.doesNotMatch(JSON.stringify(child.argv), /private-input-/);
    }
    assert.equal(preflight.stateDirectory, ambient.CODEX_SECURITY_STATE_DIR);
    for (const key of [
      "LD_LIBRARY_PATH",
      "DYLD_LIBRARY_PATH",
      "DYLD_FALLBACK_LIBRARY_PATH",
      "CODEX_SECURITY_STATE_DIR",
      "CODEX_BROWSER_USE_NODE_PATH",
    ] as const)
      assert.equal(worker.runtimeEnvironment[key], env[key], key);
    assert.equal(
      launch.environment.CODEX_SECURITY_PLUGIN_ROOT,
      explicit ? plugin : ambient.CODEX_SECURITY_PLUGIN_ROOT,
    );
    assert.equal(
      launch.environment._CODEX_SECURITY_SDK_NODE_SEARCH_PATH,
      tools,
    );
    assert.equal(launch.environment.CODEX_API_KEY, undefined);
    assert.equal(launch.environment.CODEX_SQLITE_HOME, env.CODEX_SQLITE_HOME);
    assert.deepEqual(worker.knowledgeDocuments, {
      "1-architecture.md.txt": mode,
    });
    assert.deepEqual(plainToml(worker.deepConfig).deep_scan, {
      workers: limit,
      subagents: limit,
      stop_after_no_new: 2,
      stop_after_consecutive_errors: 3,
      max_discovery_runs: 9,
      max_time_hours: limit - 0.5,
    });
    assert.ok(path.isAbsolute(worker.deepConfigPath));
    assert.notEqual(worker.deepConfigPath, deep);
    await assert.rejects(readFile(worker.deepConfigPath), { code: "ENOENT" });
    if (resumed)
      assert.deepEqual(worker.argv.slice(-3), ["resume", "--", mode]);
    else assert.ok(!worker.argv.includes("resume"));
    assert.ok(
      worker.stdin.includes(JSON.stringify(path.join(plugin, "skills"))),
    );
    assert.ok(
      worker.stdin.includes(
        resumed ? "continuation prompt" : "original prompt",
      ),
    );
    assertReadOnlyWorkerPolicy(worker.argv);
    assertWorkerPermissionProfile(worker.argv, profile);
    const overrides = (args: string[]) =>
      plainToml(
        nativeConfigOverrides(args)
          .filter((arg) => !arg.startsWith("agents.max_threads="))
          .join("\n"),
      );
    assertConfigOverrides(worker.argv, { "agents.max_threads": 3 });
    assertConfigOverrides(preflight.argv, { "agents.max_threads": 3 });
    const {
      model_providers,
      mcp_servers: checked,
      ...before
    } = overrides(preflight.argv);
    const { mcp_servers, ...runtime } = overrides(worker.argv);
    assert.deepEqual(before, runtime);
    assert.deepEqual(checked, { cs_artifacts: mcp_servers.cs_artifacts });
    assert.deepEqual(preflight.requests.at(-1), {
      method: "mcpServerStatus/list",
      serverName: "cs_artifacts",
      detail: "toolsAndAuthOnly",
    });
    const overlay = worker.argv[worker.argv.indexOf("--profile") + 1];
    assert.match(overlay, /^codex_security_worker_/);
    const name = overlay + ".config.toml";
    assert.equal(
      worker.profileFile,
      path.join(await realpath(launchRoot ? path.dirname(deep) : home), name),
    );
    await assert.rejects(fs.lstat(path.join(home, name)), { code: "ENOENT" });
    await assert.rejects(fs.lstat(worker.profileFile), { code: "ENOENT" });
    Object.assign(runtime, plainToml(worker.profileContents));
    if (explicit) {
      assert.deepEqual(model_providers, {
        [provider]: {
          name: mode,
          wire_api: "responses",
          requires_openai_auth: false,
        },
      });
      assert.deepEqual(plainToml(worker.profileContents).model_providers, {
        [provider]: providerConfig,
      });
    } else assert.equal(model_providers, undefined);
    const input = explicit ? sdk : {};
    const metadata = explicit
      ? sdk.responses_api_metadata
      : {
          ...parent.responses_api_metadata,
          ...selected.responses_api_metadata,
        };
    const expected = {
      ...parent,
      ...selected,
      analytics: parent.analytics,
      shell_environment_policy: {
        set: { SHELL_MARKER: `private-input-shell-${mode}` },
      },
      otel: {
        ...parent.otel,
        environment: "profile",
        exporter: {
          "otlp-http": {
            endpoint: "http://localhost:4318",
            headers: { "X-Scan": "private-input-trace" },
          },
        },
      },
      projects: undefined,
      profile: undefined,
      model_catalog_json: undefined,
      model_instructions_file: undefined,
      sandbox_mode: undefined,
      model_provider: undefined,
      model_reasoning_effort: reasoningEffort,
      ...input,
      features: {
        ...(explicit && sdk.features),
        multi_agent_v2: {
          enabled: false,
          max_concurrent_threads_per_session: 4,
        },
      },
      agents: explicit ? sdk.agents : undefined,
      responses_api_metadata: {
        codex_security_surface: "plugin",
        codex_security_plugin_version: version,
        codex_security_operation_id: mode,
        codex_security_scan_mode: "deep",
        codex_security_command: "scan",
        ...metadata,
        codex_security_attempt_id: mode + (resumed ? "-retry" : "-start"),
        ...(explicit && { codex_security_parent_attempt_id: "parent" }),
        codex_security_worker_role: "discovery",
      },
    };
    for (const [name, value] of Object.entries(expected))
      assert.deepEqual(runtime[name], value, mode + " " + name);
    assert.deepEqual(Object.keys(mcp_servers).sort(), [
      "codex-security",
      "cs_artifacts",
    ]);
    assert.equal(mcp_servers["codex-security"].enabled, false);
    const writer = mcp_servers.cs_artifacts;
    assert.equal(writer.environment_id, explicit ? "windows" : undefined);
    assert.equal(writer.cwd, explicit ? plugin : undefined);
    assert.equal(runtime.artifact_environment_id, undefined);
    assert.equal(writer.command, process.execPath);
    assert.deepEqual(writer.args, [
      path.join(plugin, "mcp", "server.mjs"),
      "--artifact-writer",
      "--stdio",
    ]);
    assert.equal(writer.required, true);
    assert.equal(writer.startup_timeout_sec, 180);
    assert.equal(writer.tool_timeout_sec, 86400);
    assert.equal(writer.env.CODEX_SECURITY_PLUGIN_ROOT, plugin);
    assert.equal(writer.env.CODEX_SECURITY_ARTIFACT_LAYOUT, "worker");
    assert.equal(
      writer.env.CODEX_SECURITY_DRAFT_ATTEMPT,
      worker.deepConfigPath,
    );
    assert.equal(writer.env.CODEX_SECURITY_DISCOVERY_BOARD_ROOT, board.root);
    assert.equal(writer.env.CODEX_SECURITY_DISCOVERY_WORKER, board.author);
    assert.equal(writer.env.CODEX_SECURITY_INCLUDE_PATHS_JSON, undefined);
    const file = writer.env.CODEX_SECURITY_INCLUDE_PATHS_FILE;
    if (scope) {
      assert.ok(path.isAbsolute(file));
      assert.deepEqual(worker.scopeInput.paths, scope);
      assert.deepEqual(worker.scopeInput.filePaths, files);
      await assert.rejects(readFile(file), { code: "ENOENT" });
    } else assert.equal(file, undefined);
    return overlay;
  }
  return {
    ambient,
    run,
    checkLaunch,
    profile,
    config,
    async compare(launches: Launch[]) {
      await executor.compareFindings(
        "Compare the supplied reports.",
        dir,
        new AbortController().signal,
        { type: "object" },
        { workerUsageDirectory },
      );
      const launch = launches.find((l) => l.args[0] === "exec");
      assert.ok(launch);
      const invocation = await readJson(launch.markerPath);
      const overrides = nativeConfigOverrides(invocation.argv);
      const overlay = plainToml(invocation.profileContents);
      const selected = {
        ...overlay,
        ...plainToml(overrides.join("\n")),
      };
      assert.deepEqual(
        overlay.shell_environment_policy,
        sdk.shell_environment_policy,
      );
      assertConfigOverrides(invocation.argv, {
        "shell_environment_policy.set.SYNTHETIC_HEADER_VALUE": "",
      });
      for (const name of [
        "analytics",
        "cli_auth_credentials_store",
        "forced_login_method",
        "forced_chatgpt_workspace_id",
        "openai_base_url",
        "otel",
        "skills",
        "model_catalog_json",
      ] as const)
        assert.deepEqual(selected[name], sdk[name], name);
      assert.deepEqual(selected.agents.reviewer, sdk.agents.reviewer);
    },
    async changeConfig() {
      await writeFile(config, 'service_tier = "changed"\n');
      await writeFile(deep, '[worker_runtime]\nmodel_provider = "changed"\n');
    },
  };
}

async function testWindowsWorkerProfilePermissions() {
  const { writeWorkerProfile } = await importSource(
    "src/deep-scan/artifacts.ts",
  );
  const home = await temporaryDirectories.create("worker-profile-");
  const icacls = path.join(process.env.SystemRoot!, "System32", "icacls.exe");
  childProcess.execFileSync(icacls, [home, "/grant", "*S-1-1-0:(OI)(CI)R"]);
  async function dacl(file: string) {
    const saved = path.join(home, "acl.txt");
    childProcess.execFileSync(icacls, [file, "/save", saved, "/q"]);
    return (await readFile(saved, "utf16le")).trim().split("\n").at(-1)!;
  }
  const control = path.join(home, "control");
  await writeFile(control, "public", { mode: 0o600 });
  assert.match(await dacl(control), /;;;WD\)/);
  const profile = path.join(home, "worker.config.toml");
  const content = 'marker = "synthetic-café"\n';
  await writeWorkerProfile(profile, content);
  const permissions = await dacl(profile);
  assert.match(permissions, /^D:P/);
  assert.doesNotMatch(permissions, /;;;WD\)/);
  assert.equal(await readFile(profile, "utf8"), content);
}

async function testWorkerRuntimeSettings(t: TestContext) {
  if (process.platform === "win32") await testWindowsWorkerProfilePermissions();
  const fixture = await fakeCodexFixture(deniedWorkerPermissionProfile, true, {
    account: null,
    requiresOpenaiAuth: false,
  });
  const account = {
    ...os.userInfo(),
    homedir: path.join(fixture.root, "[user]"),
  };
  t.mock.method(os, "userInfo", () => account);
  syncBuiltinMocks(t);
  // The directory may have been created with different casing on NTFS.
  const launchRoot = path.join(
    account.homedir,
    process.platform === "win32"
      ? ".CODEX-SECURITY-LAUNCHES"
      : ".codex-security-launches",
  );
  await mkdir(launchRoot, { recursive: true, mode: 0o700 });
  const scans = [
    await configureScan(fixture.root, "inherited"),
    await configureScan(fixture.root, "snapshot", launchRoot),
  ];
  const pinned = path.join(scans[1].ambient.CODEX_HOME, "snapshot.config.toml");
  const originalProfile = await readFile(pinned, "utf8");
  const original = childProcess.spawn;
  const launches = captureWorkerLaunches(
    original,
    fixture,
    (config) => scans.find((scan) => scan.config === config)!.profile,
  );
  const restore = replaceEnvironment(scans[0].ambient);
  try {
    const profiles = new Set<string>();
    for (const resumed of [false, true]) {
      launches.length = 0;
      await Promise.all(
        scans.map((scan) => {
          // Each launch captures its own process environment before its first await.
          for (const [name, value] of Object.entries(scan.ambient))
            setEnv(name, value);
          return scan.run(resumed);
        }),
      );
      for (const scan of scans)
        profiles.add(await scan.checkLaunch(launches, resumed));
      for (const [name, value] of Object.entries(scans[1].ambient))
        assert.equal(process.env[name], value, name);
      if (!resumed) await Promise.all(scans.map((scan) => scan.changeConfig()));
    }
    assert.equal(profiles.size, 4);
    launches.length = 0;
    await scans[1].compare(launches);
    for (const launch of launches)
      assert.doesNotMatch(JSON.stringify(launch.args), /private-input-/);

    const spawn = childProcess.spawn;
    for (const [failure, expected] of [
      ["launch", /synthetic worker launch failure/],
      ["crash", /Codex Exec exited with/],
      [
        "cleanup",
        { name: "DeepScanNonRetryableError", message: /locked marker/ },
      ],
    ] as const) {
      if (failure === "cleanup") {
        const rm = fs.rm;
        t.mock.method(fs, "rm", async (...args: Parameters<typeof rm>) => {
          if (path.basename(String(args[0])).startsWith("limits-"))
            throw Object.assign(new Error("locked marker"), { code: "EACCES" });
          return rm(...args);
        });
      }
      let temporaryProfile: string | undefined;
      childProcess.spawn = ((
        command: string,
        args: readonly string[],
        options: SpawnOptions,
      ) => {
        if (args[0] !== "exec") return spawn(command, args, options);
        const name = args[args.indexOf("--profile") + 1];
        assert.match(name, /^codex_security_worker_/);
        temporaryProfile = path.join(
          options.env!.CODEX_HOME!,
          name + ".config.toml",
        );
        if (process.platform !== "win32")
          assert.equal(statSync(temporaryProfile).mode & 0o777, 0o600);
        if (failure !== "crash")
          throw new Error("synthetic worker launch failure");
        const child = spawn(command, args, options);
        child.kill("SIGKILL");
        return child;
      }) as typeof childProcess.spawn;
      syncBuiltinESMExports();
      await assert.rejects(scans[1].run(true), expected);
      assert.ok(temporaryProfile);
      await assert.rejects(fs.lstat(temporaryProfile), { code: "ENOENT" });
      const snapshot = scans[1].ambient.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH!;
      assert.deepEqual(await readdir(path.dirname(snapshot)), [
        path.basename(snapshot),
      ]);
      assert.equal(await readFile(pinned, "utf8"), originalProfile);
    }
  } finally {
    childProcess.spawn = original;
    syncBuiltinESMExports();
    restore();
  }
}

async function testBedrockCredentialsReachWorker() {
  const fixture = await fakeCodexFixture();
  const mcpConfig = await readJson(import.meta.dirname, "../../.mcp.json");
  const awsNames: string[] = mcpConfig.mcpServers[
    "codex-security"
  ].env_vars.filter((name: string) => name.startsWith("AWS_"));
  const oidcNames = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_REGION",
  ];
  for (const name of [
    ...oidcNames,
    "AWS_BEARER_TOKEN_BEDROCK",
    "AWS_PROFILE",
    "AWS_ROLE_ARN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
  ])
    assert.ok(awsNames.includes(name), name);
  const codexHome = path.join(fixture.root, "private profile home");
  const nativeProfile = "bedrock";
  const providerConfig = {
    aws: {
      region: "eu-west-1",
      profile: "synthetic-bedrock",
    },
  };
  await mkdir(codexHome);
  await writeFile(
    path.join(codexHome, `${nativeProfile}.config.toml`),
    stringifyToml({
      mcp_servers: {
        "profile.catalog": { url: "https://fixture.invalid/mcp" },
      },
      model_providers: { "amazon-bedrock": providerConfig },
    }),
  );
  const configPath = path.join(fixture.root, "bedrock.toml");
  await writeFile(
    configPath,
    'model_provider = "amazon-bedrock"\nmodel_reasoning_summary = "none"\n',
  );
  const deepConfigPath = path.join(fixture.root, "bedrock-workers.toml");
  await writeFile(
    deepConfigPath,
    stringifyToml({
      worker_runtime: {
        model_provider: "amazon-bedrock",
        model_reasoning_summary: "none",
        native_profile: nativeProfile,
      },
    }),
  );
  const restore = replaceEnvironment({
    ...Object.fromEntries(awsNames.map((name) => [name, undefined])),
    OPENAI_API_KEY: undefined,
    CODEX_API_KEY: undefined,
    CODEX_HOME: codexHome,
    CODEX_SECURITY_CONFIG_PATH: configPath,
    CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: deepConfigPath,
    CODEX_CLI_PATH: fixture.executablePath,
    FAKE_CODEX_BEDROCK_ENV_KEYS: JSON.stringify(awsNames),
  });
  try {
    const promptPath = path.join(fixture.root, "prompt.md");
    const workingDirectory = path.join(fixture.root, "artifacts");
    await mkdir(workingDirectory);
    await writeFile(
      promptPath,
      "CAPTURE_SYNTHETIC_BEDROCK_AUTH\nCAPTURE_SYNTHETIC_OPENAI_AUTH\n",
    );
    const executor = new CodexSdkWorkerExecutor({
      parentSandbox: trustedParentSandbox,
    });
    for (const resumeThreadId of [undefined, "fixture-bedrock-resume"]) {
      // Start with session credentials and add the other manifest sources on resume.
      const names = resumeThreadId ? awsNames : oidcNames;
      const awsEnvironment = Object.fromEntries(
        names.map((name) => [
          name,
          `synthetic-${name}-${resumeThreadId ?? "initial"}`,
        ]),
      );
      Object.assign(process.env, awsEnvironment);
      const result = await executor.run(
        workerRequest(promptPath, workingDirectory, { resumeThreadId }),
      );
      assert.equal(result.threadId, resumeThreadId ?? "fixture-thread-id");
      const invocation = await readJson(fixture.markerPath);
      assert.deepEqual(invocation.bedrockAuthentication, awsEnvironment);
      assert.deepEqual(invocation.openaiAuthentication, {});
      assertFlagPair(invocation.argv, "--profile", nativeProfile);
      assert.deepEqual(
        JSON.parse(
          JSON.stringify(parseToml(invocation.profileContents).model_providers),
        ),
        { "amazon-bedrock": providerConfig },
      );
      assert.equal(
        invocation.argv.includes("resume"),
        resumeThreadId !== undefined,
      );
      assertConfigOverrides(invocation.argv, {
        "mcp_servers.codex-security.enabled": false,
        model_provider: "amazon-bedrock",
        model_reasoning_summary: "none",
      });
    }
    await executor.compareFindings(
      "Compare the supplied reports.",
      workingDirectory,
      new AbortController().signal,
      { type: "object", properties: { reviews: { type: "array" } } },
    );
    const comparison = await readJson(fixture.markerPath);
    const servers = nativeConfigOverrides(comparison.argv)
      .map((arg) => parseToml(arg).mcp_servers)
      .findLast(Boolean);
    assert.deepEqual(JSON.parse(JSON.stringify(servers))["profile.catalog"], {
      enabled: false,
    });
  } finally {
    restore();
  }
}

async function testExternalProviderCredentialsReachWorker() {
  for (const [provider, key, headerKey] of [
    ["openrouter", "OPENROUTER_API_KEY", "CODEX_API_KEY"],
    ["fireworks", "FIREWORKS_API_KEY", "OPENAI_API_KEY"],
  ] as const) {
    const verifyCredentials: Parameters<typeof withWorkerFixture>[0] = async (
      fixture,
      promptPath,
      workingDirectory,
    ) => {
      const configPath = path.join(fixture.root, "provider.toml");
      const deepPath = path.join(fixture.root, "workers.toml");
      const profile = `scan-${provider}`;
      const selectedKey = `synthetic-${provider}-scan-key`;
      const accountHeaders = { [headerKey]: "private-scan-header" };
      const settings = {
        model_provider: provider,
        native_profile: profile,
        environment: { [key]: selectedKey, ...accountHeaders },
      };
      await writeFile(configPath, stringifyToml({ model_provider: provider }));
      await writeFile(deepPath, stringifyToml({ worker_runtime: settings }));
      await writeFile(
        path.join(fixture.root, `${profile}.config.toml`),
        stringifyToml({
          model_provider: provider,
          model_providers: {
            [provider]: {
              name: provider,
              base_url: `https://${provider}.example.test/v1`,
              wire_api: "responses",
              // The snapshot can spell the key differently on Windows. A
              // header named OPENAI_API_KEY must never become CODEX_API_KEY.
              env_key: process.platform === "win32" ? key.toLowerCase() : key,
              ...(headerKey === "OPENAI_API_KEY"
                ? { requires_openai_auth: true }
                : {}),
              env_http_headers: { "X-Scan-Header": headerKey },
            },
          },
        }),
      );
      const prompt = "CAPTURE_SYNTHETIC_OPENAI_AUTH";
      await writeFile(promptPath, prompt);
      const restore = replaceEnvironment({
        CODEX_HOME: fixture.root,
        CODEX_SECURITY_CONFIG_PATH: configPath,
        CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: deepPath,
        OPENAI_API_KEY: undefined,
        CODEX_API_KEY: undefined,
        OPENROUTER_API_KEY: undefined,
        FIREWORKS_API_KEY: undefined,
        SYNTHETIC_GATEWAY_KEY: undefined,
      });
      try {
        const executor = new CodexSdkWorkerExecutor({
          parentSandbox: trustedParentSandbox,
        });
        for (const turn of ["fresh", "resumed", "compare"]) {
          process.env[key] = "changed-ambient-key";
          process.env[headerKey] = "changed-ambient-header";
          if (turn === "compare") {
            await executor.compareFindings(
              prompt,
              workingDirectory,
              new AbortController().signal,
              { type: "object" },
            );
          } else {
            await executor.run(
              workerRequest(promptPath, workingDirectory, {
                resumeThreadId: turn === "resumed" ? "prior" : undefined,
              }),
            );
          }
          const { argv, providerHeaders, providerKey, openaiAuthentication } =
            await readJson(fixture.markerPath);
          if (turn === "resumed")
            assert.deepEqual(argv.slice(-3), ["resume", "--", "prior"]);
          assert.equal(providerHeaders[key], selectedKey);
          assert.equal(providerKey, undefined);
          assert.deepEqual(openaiAuthentication, accountHeaders);
          assertFlagPair(argv, "--profile", profile);
          assertConfigOverrides(argv, {
            model_provider: provider,
            "mcp_servers.codex-security.enabled": false,
            "responses_api_metadata.codex_security_worker_role":
              turn === "compare" ? "compare" : "discovery",
          });

          if (turn === "fresh") {
            settings.environment = { [key]: "changed-snapshot-key" };
            await writeFile(
              deepPath,
              stringifyToml({ worker_runtime: settings }),
            );
          }
        }
      } finally {
        restore();
      }
    };
    await withWorkerFixture(verifyCredentials, undefined, true, {
      account: null,
      requiresOpenaiAuth: headerKey === "OPENAI_API_KEY",
    });
  }
}

async function testLargeScopeTransport() {
  const { parseDeepScan }: typeof import("../src/deep-scan/response.js") =
    await importSource("src/deep-scan/response.ts");
  return withWorkerFixture(async (fixture, prompt, output) => {
    const paths = Array.from(
      { length: 16384 },
      (_, i) => "background jobs/café-" + i + "-" + "a".repeat(110),
    );
    const files = paths.filter((_, i) => i % 2 === 0);
    const excluded = paths.slice(0, 1024);
    assert.ok(Buffer.byteLength(JSON.stringify(excluded)) > 128 * 1024);
    const { scanId, scope, includePaths, filePaths, excludePaths } =
      parseDeepScan({
        deepScan: {
          scanId: randomUUID(),
          status: "running",
          scope: ".",
          scanDir: fixture.root,
          targetPath: fixture.root,
          includePaths: paths,
          filePaths: files,
          excludePaths: excluded,
          dispatchedCount: 0,
          noNewStreak: 0,
          config: {
            workers: 1,
            subagents: 0,
            stopAfterNoNew: 1,
            maxDiscoveryRuns: 1,
          },
        },
      });
    const executor = new CodexSdkWorkerExecutor({
      parentSandbox: trustedParentSandbox,
      artifactContext: {
        pluginRoot: fixture.root,
        repoRoot: fixture.root,
        scope,
        scanId,
        includePaths,
        filePaths,
        excludePaths,
      },
    });
    const { renderDiscoveryPrompt } = await importSource(
      "src/deep-scan/templates.ts",
    );
    await writeFile(
      prompt,
      renderDiscoveryPrompt({
        scanId,
        scope,
        includePaths,
        excludePaths,
        pluginRoot: fixture.root,
        targetPath: fixture.root,
        workerLabel: "discovery-0001",
        subagents: 0,
      }),
    );
    const config = path.join(fixture.root, "restricted.toml");
    await writeFile(
      config,
      '[shell_environment_policy]\ninclude_only = ["PATH"]\n',
    );
    const restore = replaceEnvironment({
      CODEX_HOME: fixture.root,
      CODEX_SECURITY_CONFIG_PATH: config,
    });
    try {
      for (const resumed of [false, true]) {
        await executor.run(
          workerRequest(prompt, output, {
            ...(resumed && {
              resumeThreadId: "scope",
              continuationPrompt: "Continue the review.",
            }),
            artifactContext: { root: output, layout: "worker" },
          }),
        );
        const { scopeInput, scanExclusions, argv, stdin, profileContents } =
          await readJson(fixture.markerPath);
        const settings = {
          ...plainToml(profileContents ?? ""),
          ...plainToml(nativeConfigOverrides(argv).join("\n")),
        };
        assert.deepEqual(settings.shell_environment_policy.include_only, [
          "PATH",
        ]);
        assert.deepEqual(scopeInput.paths, paths);
        assert.deepEqual(scopeInput.filePaths, files);
        assert.deepEqual(scopeInput.excludePaths, excluded);
        assert.equal(JSON.parse(scanExclusions).file, scopeInput.file);
        assert.ok(stdin.includes(JSON.stringify(scopeInput.file)));
        assert.doesNotMatch(stdin, /background jobs\/café-/);
        assert.doesNotMatch(argv.join(" "), /background jobs\/café-/);
        assert.ok(path.isAbsolute(scopeInput.file));
        await assert.rejects(readFile(scopeInput.file), { code: "ENOENT" });
      }
    } finally {
      restore();
    }
  });
}

function writerFixture(
  root: string,
  prompt: string,
  output: string,
  model?: string,
) {
  const executor = new CodexSdkWorkerExecutor({
    deepScanConfig: {
      ...DEFAULT_DEEP_SCAN_SETTINGS,
      stopAfterConsecutiveErrors: 2,
    },
    model,
    parentSandbox: trustedParentSandbox,
    artifactContext: { pluginRoot: root, repoRoot: root, scanId: randomUUID() },
  });
  return (resumeThreadId?: string, continuationPrompt?: string) =>
    executor.run(
      workerRequest(prompt, output, {
        artifactContext: { root: output, layout: "worker" },
        resumeThreadId,
        continuationPrompt,
      }),
    );
}

async function testManagedWorkerApprovals() {
  await withWorkerFixture(async (fixture, prompt, output) => {
    const config = path.join(fixture.root, "scan.toml");
    await writeFile(
      config,
      'approval_policy="on-request"\napprovals_reviewer="auto_review"',
    );
    await writeFile(prompt, "synthetic worker");
    const restore = replaceEnvironment({
      CODEX_SECURITY_CONFIG_PATH: config,
      CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: undefined,
      FAKE_CODEX_REQUIREMENTS: "null",
      FAKE_CODEX_MODEL: "provider/inherited",
    });
    const run = writerFixture(fixture.root, prompt, output);
    const explicit = writerFixture(
      fixture.root,
      prompt,
      output,
      "provider/override",
    );
    const user = { allowedApprovalsReviewers: ["user"] };
    const managed = { allowedApprovalPolicies: ["on-request"] };
    const autoReview = (model: string) => ({
      ...managed,
      autoReview: { requiredOnModels: [model] },
    });
    try {
      for (const [launch, id, requirements] of [
        [
          run,
          "saved",
          { ...managed, allowedApprovalsReviewers: ["auto_review"] },
        ],
        [run, undefined, autoReview("inherited")],
        [explicit, "saved", autoReview("override")],
        [run, undefined, { allowedApprovalPolicies: ["untrusted"] }],
      ] as const) {
        process.env.FAKE_CODEX_REQUIREMENTS = JSON.stringify(requirements);
        await assert.rejects(launch(id), {
          name: "DeepScanNonRetryableError",
          message: /approval_policy.*approvals_reviewer.*Standard scan/,
        });
      }
      await assert.rejects(readFile(fixture.markerPath), { code: "ENOENT" });

      const bothPolicies = {
        ...user,
        allowedApprovalPolicies: ["on-request", "never"],
      };
      for (const [launch, id, requirements, policy, reviewer] of [
        [run, undefined, null, "never", "auto_review"],
        [run, "saved", bothPolicies, "never", "user"],
        [run, "saved", managed, "on-request", "user"],
        [
          run,
          undefined,
          { ...autoReview("override"), ...user },
          "on-request",
          "user",
        ],
        [explicit, "saved", autoReview("inherited"), "on-request", "user"],
      ] as const) {
        process.env.FAKE_CODEX_REQUIREMENTS = JSON.stringify(requirements);
        await launch(id);
        const { argv } = await readJson(fixture.markerPath);
        if (id) assert.deepEqual(argv.slice(-3), ["resume", "--", id]);
        if (launch === explicit)
          assertFlagPair(argv, "--model", "provider/override");
        else assert.ok(!argv.includes("--model"));
        assert.deepEqual(
          nativeConfigOverrides(argv)
            .filter((flag) => flag.startsWith("approval"))
            .sort(),
          [`approval_policy="${policy}"`, `approvals_reviewer="${reviewer}"`],
        );
        assertWorkerPermissionProfile(argv, emptyWorkerPermissionProfile);
      }
      const warn = (field: string, value: string) => {
        const message = `Configured value for \`${field}\` is disallowed by requirements; falling back to required value ${value}. Details: synthetic policy`;
        return writeFile(
          prompt,
          "STREAM_EVENTS\n" + JSON.stringify([{ type: "error", message }]),
        );
      };
      await warn("approvals_reviewer", "AutoReview");
      process.env.FAKE_CODEX_REQUIREMENTS = JSON.stringify(managed);
      await assert.rejects(
        run("saved"),
        /discarded.*\nConfigured value for `approvals_reviewer`/,
      );
      process.env.FAKE_CODEX_REQUIREMENTS = "null";
      await run(); // A different reviewer cannot approve requests under never.
      await warn("approval_policy", "OnRequest");
      await assert.rejects(
        run(),
        /discarded.*\nConfigured value for `approval_policy`/,
      );
    } finally {
      restore();
    }
  });
}

async function testWorkerWriterPreflight() {
  await withWorkerFixture(async (fixture, prompt, output) => {
    const run = writerFixture(fixture.root, prompt, output);
    await writeFile(prompt, "synthetic worker");
    const writer = { name: "cs_artifacts", tools: {}, toolsError: null };
    const unrelated = {
      name: "other",
      tools: { record_codex_security_scan_draft: {} },
    };
    for (const [catalog, resumeThreadId, transient] of [
      [[], undefined, false],
      [[unrelated, { ...writer, tools: { other_tool: {} } }], "resumed", false],
      [[{ ...writer, toolsError: "connection timed out" }], "resumed", true],
    ] as const) {
      const restore = replaceEnvironment({
        FAKE_CODEX_WRITER_CATALOG: JSON.stringify(catalog),
      });
      try {
        await assert.rejects(run(resumeThreadId), (error: Error) => {
          assert.equal(
            error.name,
            transient ? "Error" : "DeepScanNonRetryableError",
          );
          assert.match(
            error.message,
            transient
              ? /cs_artifacts.*connection timed out/
              : /cs_artifacts\.record_codex_security_scan_draft/,
          );
          assert.doesNotMatch(error.message, /Codex disabled/);
          return true;
        });
        await assert.rejects(readFile(fixture.markerPath), { code: "ENOENT" });
      } finally {
        restore();
      }
    }
  });
}

async function testDraftCallTracking() {
  await withWorkerFixture(async (fixture, prompt, output) => {
    const run = writerFixture(fixture.root, prompt, output);
    await writeFile(prompt, "original prompt");
    const call = (status: string, server = "cs_artifacts") => ({
      type: status === "in_progress" ? "item.started" : "item.completed",
      item: { ...failedArtifactTool, id: "draft", server, status },
    });
    for (const [events, expected] of [
      [[call("failed")], "failed"],
      [[call("completed", "foreign")], "unobserved"],
      [[call("in_progress")], "in_progress"],
      [[call("failed"), call("completed")], "completed"],
    ] as const) {
      const input = "STREAM_EVENTS\n" + JSON.stringify(events);
      const result = await run("resumed", input);
      assert.equal(result.threadId, "resumed");
      assert.equal(result.draftCall, expected);
    }
  });
}

function testFailedWorkerItems() {
  const diagnostics: CodexWorkerDiagnostic[] = [];
  for (const [server, tool, error, result, expected] of [
    [
      "cs_artifacts",
      "record_codex_security_scan_draft",
      null,
      { isError: true, content: [{ type: "text", text: "provider detail" }] },
      "provider detail",
    ],
    [
      "cs_artifacts",
      "additional_codex_security_worker_tool",
      { message: "transport failure" },
      null,
      "transport failure",
    ],
    [
      "codex_security_artifacts",
      "record_codex_security_discovery_candidates",
      null,
      null,
      "Codex worker artifact tool record_codex_security_discovery_candidates failed.",
    ],
  ] as const) {
    appendItemDiagnostic(diagnostics, {
      type: "mcp_tool_call",
      status: "failed",
      server,
      tool,
      error,
      result,
      arguments: { token: "synthetic-input-only" },
    });
    assert.deepEqual(diagnostics.pop(), {
      code: "artifact_tool_failed",
      message: expected,
    });
  }
  appendItemDiagnostic(diagnostics, { type: "file_change", status: "failed" });
  assert.deepEqual(diagnostics, [
    { code: "file_change_failed", message: "Codex worker file change failed." },
  ]);
}

function testCodeModeFrameDiagnosticBoundaries() {
  for (const item of [
    { type: "error", message: ipcFrameError },
    { ...failedArtifactTool, error: { message: ipcFrameError } },
    {
      ...failedArtifactTool,
      server: "foreign_server",
      error: { message: ipcFrameError },
    },
    { ...failedArtifactTool, result: resultWithText(ipcFrameError) },
  ]) {
    const diagnostics: CodexWorkerDiagnostic[] = [];
    appendItemDiagnostic(diagnostics, failedArtifactTool);
    appendItemDiagnostic(diagnostics, item);
    appendItemDiagnostic(diagnostics, failedArtifactTool);
    assert.deepEqual(diagnostics, [
      {
        code: "artifact_tool_failed",
        message:
          "Codex worker artifact tool record_codex_security_scan_draft failed.",
      },
      { code: "artifact_tool_failed", message: ipcFrameError },
    ]);
  }
  for (const message of [
    `private source: ${ipcFrameError}`,
    `${ipcFrameError} private output`,
    `${ipcFrameError}\n`,
    JSON.stringify({ error: ipcFrameError }),
    ipcFrameError.replace("76008279", "unknown"),
    "private path /customer/repo: IPC frame limit exceeded",
  ]) {
    const diagnostics: CodexWorkerDiagnostic[] = [];
    appendItemDiagnostic(diagnostics, { type: "error", message });
    appendItemDiagnostic(diagnostics, {
      ...failedArtifactTool,
      result: resultWithText(message),
    });
    assert.deepEqual(diagnostics, [
      { code: "worker_error", message },
      { code: "artifact_tool_failed", message },
    ]);
  }
  for (const item of [
    {
      ...failedArtifactTool,
      server: "foreign_server",
      result: resultWithText(ipcFrameError),
    },
    {
      ...failedArtifactTool,
      server: "foreign_server",
      error: { message: "Synthetic unrelated transport failure" },
    },
    {
      type: "command_execution",
      status: "failed",
      aggregated_output: ipcFrameError,
    },
    { type: "agent_message", text: ipcFrameError },
    { type: "unknown", status: "failed", error: { message: ipcFrameError } },
  ]) {
    const diagnostics: CodexWorkerDiagnostic[] = [];
    appendItemDiagnostic(diagnostics, item);
    assert.deepEqual(diagnostics, []);
  }
}

async function testStreamTerminationWithoutTerminalEventFails() {
  await assert.rejects(
    runFixtureWorker("INCOMPLETE_STREAM", 3),
    /before turn\.completed.*fixture stream interrupted/i,
  );
}

async function testWorkerShutdown(
  mode: "completed" | "capped" | "profiled cap",
) {
  const profiled = mode !== "capped";
  const capped = mode !== "completed";
  const fixture = await fakeCodexFixture();
  const deep = path.join(fixture.root, "worker.toml");
  await writeFile(
    deep,
    '[worker_runtime]\nnative_profile = "completion_fixture"\n',
  );
  await writeFile(
    path.join(fixture.root, "completion_fixture.config.toml"),
    'model_provider = "openai"\n',
  );
  const prompt = path.join(fixture.root, "prompt.md");
  const hang = "COMPLETE_THEN_HANG_IGNORE_TERMINATION";
  const schemaError = profiled
    ? nativeError(inputError)
    : { result: resultWithText(`MCP error ${inputError}`) };
  const failure = {
    type: "item.completed",
    item: { ...failedArtifactTool, ...schemaError },
  };
  await writeFile(
    prompt,
    capped
      ? `STREAM_EVENTS ${hang}\n${JSON.stringify([failure, failure])}`
      : hang,
  );
  const restore = replaceEnvironment({
    CODEX_HOME: fixture.root,
    CODEX_SECURITY_CONFIG_PATH: path.join(fixture.root, "config.toml"),
    CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: profiled ? deep : undefined,
  });
  let worker: ChildProcess | undefined;
  const restoreSpawn = mockWorkerSpawn(fixture.executablePath, (child) => {
    worker = child;
  });
  const deadline = Promise.withResolvers<never>();
  const timer = setTimeout(
    () => deadline.reject(new Error("worker did not settle")),
    10_000,
  );
  const controller = new AbortController();
  const execution = capped
    ? writerFixture(fixture.root, prompt, fixture.root)()
    : runWorker(prompt, fixture.root, {
        resumeThreadId: "resumed",
        signal: controller.signal,
      });
  try {
    const result = await Promise.race([execution, deadline.promise]);
    controller.abort("canceled siblings");
    assert.ok(worker);
    assert.notEqual(worker.exitCode ?? worker.signalCode, null);
    if (process.platform !== "win32")
      assert.equal(worker.signalCode, "SIGKILL");
    const { argv } = await readJson(fixture.markerPath);
    if (profiled) assertFlagPair(argv, "--profile", "completion_fixture");
    else assert.ok(!argv.includes("--profile"));
    if (capped) {
      assert.equal(result.draftSubmissionFailure, "rejected");
      return;
    }
    assert.equal(result.threadId, "resumed");
    assert.equal(result.usage?.cache_write_input_tokens, 0);
    assert.equal(result.usage?.cache_write_input_tokens_reported, false);
    assert.equal(result.usage?.input_tokens, 2);
    assert.equal(result.usage?.total_tokens, 4);
  } finally {
    clearTimeout(timer);
    controller.abort();
    worker?.kill("SIGKILL");
    await execution.catch(() => {});
    restoreSpawn();
    restore();
  }
}

async function testArtifactStartupTimeoutRemainsRetryable() {
  await assert.rejects(
    runFixtureWorker("ARTIFACT_MCP_STARTUP_TIMEOUT"),
    (error: Error) =>
      error.name === "Error" &&
      error.message.includes("cs_artifacts: request timed out"),
  );
}

async function testSetupExitDiagnosticsRemainRetryable() {
  for (const [prompt, code] of [
    ["CONFIG_ERROR", 2],
    ["THREAD_START_CONFIG_ERROR", 1],
  ] as const) {
    await assert.rejects(
      runFixtureWorker(prompt),
      (error: Error) =>
        error.name === "Error" &&
        error.message.startsWith(`Codex Exec exited with code ${code}:`),
      prompt,
    );
  }
}

async function testMalformedCommandEventsRemainRetryable() {
  const output = "Request blocked by cyberPolicy.";
  await withWorkerFixture(async (_fixture, promptPath, workingDirectory) => {
    await writeFile(
      promptPath,
      `MALFORMED_COMMAND_EVENT\n${JSON.stringify(output)}\n`,
    );
    const onThreadId = mock.fn();
    await assert.rejects(
      runWorker(promptPath, workingDirectory, {
        onThreadStarted: onThreadId,
      }),
      (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
        error?.name === "Error" &&
        error.cause instanceof SyntaxError &&
        error.message.startsWith("Failed to parse item: ") &&
        error.message.includes('"id":"fixture-command"') &&
        error.message.includes(JSON.stringify(output)),
      `Malformed command output must remain retryable: ${output}`,
    );
    const threadId = onThreadId.mock.calls.at(-1)?.arguments[0];
    assert.equal(threadId, "fixture-thread-id");
  });
}

async function testMissingParentSandboxFailsBeforeWorkerLaunch() {
  await withWorkerFixture(async (fixture, prompt, output) => {
    await assert.rejects(
      new CodexSdkWorkerExecutor().run(workerRequest(prompt, output)),
      {
        name: "DeepScanNonRetryableError",
        message: /verified parent sandbox metadata/i,
      },
    );
    await assert.rejects(readFile(fixture.preflightMarkerPath), {
      code: "ENOENT",
    });
    await assert.rejects(readFile(fixture.markerPath), { code: "ENOENT" });
  });
}

async function testDisallowedWorkerProfileFailsBeforeWorkerLaunch() {
  return withWorkerFixture(
    async (fixture, promptPath, workingDirectory) => {
      await writeFile(promptPath, "fixture blocked worker prompt\n");

      await assert.rejects(
        runWorker(promptPath, workingDirectory),
        (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
          error?.name === "DeepScanNonRetryableError" &&
          error.message.includes("codex_security_deep_scan_worker") &&
          error.message.includes("[allowed_permission_profiles]") &&
          error.message.includes("codex_security_deep_scan_worker = true") &&
          error.message.includes("Deep Scan did not run."),
      );
      await assert.rejects(
        readFile(fixture.markerPath, "utf8"),
        (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
          error?.code === "ENOENT",
      );
    },
    emptyWorkerPermissionProfile,
    false,
  );
}

async function testRuntimePermissionProfileFallbackStopsAndDiscards() {
  for (const marker of [
    "PERMISSION_PROFILE_FALLBACK_ITEM",
    "PERMISSION_PROFILE_FALLBACK_EVENT",
  ]) {
    await withWorkerFixture(async (fixture, promptPath, workingDirectory) => {
      await writeFile(promptPath, `${marker}\n`);

      await assert.rejects(
        runWorker(promptPath, workingDirectory),
        (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
          error?.name === "DeepScanNonRetryableError" &&
          error.message.includes("worker was stopped") &&
          error.message.includes("results were discarded") &&
          !error.message.includes("did not run"),
      );
      const invocation = await readJson(fixture.markerPath);
      assert.equal(invocation.stdin, `${marker}\n`);
    });
  }
}

function runWorker(
  promptPath: string,
  workingDirectory: string,
  options: Partial<CodexWorkerRequest> = {},
) {
  return new CodexSdkWorkerExecutor({
    parentSandbox: trustedParentSandbox,
  }).run(workerRequest(promptPath, workingDirectory, options));
}

async function runFixtureWorker(prompt: string, subagents = 0) {
  return withWorkerFixture(async (_fixture, promptPath, workingDirectory) => {
    await writeFile(promptPath, `${prompt}\n`);
    return await runWorker(promptPath, workingDirectory, { subagents });
  });
}

async function withWorkerFixture<Result>(
  action: (
    fixture: Awaited<ReturnType<typeof fakeCodexFixture>>,
    promptPath: string,
    workingDirectory: string,
  ) => Promise<Result>,
  ...options: Parameters<typeof fakeCodexFixture>
) {
  const fixture = await fakeCodexFixture(...options);
  const restoreSpawn = mockWorkerSpawn(fixture.executablePath);
  try {
    const promptPath = path.join(fixture.root, "prompt.md");
    const workingDirectory = path.join(fixture.root, "artifacts");
    await mkdir(workingDirectory);
    return await action(fixture, promptPath, workingDirectory);
  } finally {
    restoreSpawn();
  }
}

async function testDraftSubmissionLimit() {
  const saved = { ...failedArtifactTool, status: "completed" };
  const rejected = {
    ...failedArtifactTool,
    result: {
      ...resultWithText("Invalid input at threatModel"),
      structured_content: { code: "invalid_worker_draft" },
    },
  };
  await withWorkerFixture(async ({ root }, prompt, output) => {
    let index = 0;
    async function run(...items: object[]) {
      const file = prompt + ++index;
      const events = items.map((item) => ({ type: "item.completed", item }));
      await writeFile(
        file,
        "STREAM_EVENTS COMPLETE_THEN_HANG\n" + JSON.stringify(events),
      );
      return writerFixture(root, file, output)();
    }
    const [failed, successful, transient] = await Promise.all([
      run(rejected, { ...saved, tool: "read_deep_scan_peer_notes" }, rejected),
      run(rejected, saved, rejected, { ...rejected, server: "other" }),
      run(rejected, {
        ...failedArtifactTool,
        error: { message: "Disconnected" },
      }),
    ]);
    for (const response of [
      { result: {} },
      { result: resultWithText("Injected checkpoint write failure") },
      nativeError(inputError.replace(failedArtifactTool.tool, "other")),
      nativeError(inputError.replace("-32602", "-32603")),
    ]) {
      const item = { ...failedArtifactTool, ...response };
      assert.equal(
        (await run(rejected, item)).draftSubmissionFailure,
        "transport",
      );
    }
    assert.equal(failed.draftSubmissionFailure, "rejected");
    assert.equal(failed.draftCall, "failed");
    assert.equal(failed.usage, undefined);
    assert.equal(successful.usage?.total_tokens, 2);
    assert.equal(
      failed.diagnostics?.at(-1)?.message,
      "Invalid input at threatModel",
    );
    assert.equal(successful.draftSubmissionFailure, undefined);
    assert.equal(transient.draftSubmissionFailure, "transport");
    assert.deepEqual(
      transient.diagnostics?.slice(-2).map((d) => d.message),
      ["Invalid input at threatModel", "Disconnected"],
    );
  });
}

async function testWorkerTerminalEvents() {
  const quota = "Quota exceeded. Check your plan and billing details.";
  const policy = "Request blocked by cyberPolicy.";
  const refusal = "The input was rejected by the content policy.";
  const namespace =
    "private source\nbwrap: Creating new namespace failed: nesting depth or /proc/sys/user/max_user_namespaces exceeded (ENOSPC)";
  const retry = "Reconnecting... 2/5 (stream disconnected before completion)";
  const onNonRetryableError = mock.fn();
  const item = (id: string, fields: Record<string, unknown>) => ({
    type: "item.completed",
    item: { id, ...fields },
  });
  const tool = (server: string) =>
    item(server, {
      type: "mcp_tool_call",
      status: "failed",
      server,
      tool: "record_codex_security_scan_draft",
      arguments: { secret: "private token" },
      result: null,
      error: { message: server + " disconnected" },
    });
  await withWorkerFixture(async (fixture, prompt, output) => {
    const events = [
      { type: "error", message: retry },
      { type: "error", message: quota },
      { type: "error", message: refusal },
      item("reply", { type: "agent_message", text: policy }),
      item("command", {
        type: "command_execution",
        status: "failed",
        command: "private command",
        exit_code: 1,
        aggregated_output: namespace,
      }),
      tool("cs_artifacts"),
      tool("foreign"),
      { type: "error", message: ipcFrameError },
      item("nested", {
        type: "error",
        message: ipcFrameError.replace("76008279", "76008280"),
      }),
    ];
    await writeFile(
      prompt,
      "STREAM_EVENTS NULL_USAGE\n" + JSON.stringify(events),
    );
    const result = await runWorker(prompt, output, { onNonRetryableError });
    assert.equal(onNonRetryableError.mock.callCount(), 0);
    assert.equal(result.threadId, "fixture-thread-id");
    assert.deepEqual(result.diagnostics, [
      { code: "worker_error", message: retry },
      { code: "worker_error", message: quota },
      { code: "worker_error", message: refusal },
      { code: "sandbox_namespace_exhausted", message: namespace },
      { code: "artifact_tool_failed", message: "cs_artifacts disconnected" },
      { code: "artifact_tool_failed", message: ipcFrameError },
      {
        code: "artifact_tool_failed",
        message: ipcFrameError.replace("76008279", "76008280"),
      },
    ]);
    const response = "Synthetic provider response";
    const outcome = (codexErrorInfo: unknown, message = response) => ({
      error: { message, codexErrorInfo },
    });
    const cyber = outcome("cyberPolicy");
    for (const [message, permanent, resumeThreadId, turn] of [
      [policy, true, undefined],
      [policy + " ", true, undefined],
      ["Error running remote compact task: " + refusal + "\r\n", true, "prior"],
      ["Command failed: " + refusal + "\n", false, "prior"],
      ["Error running remote compact task: " + refusal, true, "prior"],
      ["Error running remote compact task: " + quota, true, "prior"],
      ["429 Too Many Requests: " + policy, false, "prior"],
      [response, true, undefined, cyber],
      [response, true, "prior", { ...outcome("bioPolicy"), id: "current" }],
      [response, true, "prior", outcome("misalignmentPolicyViolation")],
      [response, true, "prior", outcome("inferenceHookDenied")],
      [response, true, "prior", outcome("unauthorized")],
      [
        response,
        false,
        "prior",
        outcome({ httpConnectionFailed: { httpStatusCode: 401 } }),
      ],
      [response, false, "prior", { ...cyber, id: "earlier" }],
      [response, false, "prior", { ...cyber, startedAt: 1 }],
      [response, false, "prior", outcome("cyberPolicy", "Other")],
      [response, false, undefined, outcome("other")],
    ] as const) {
      const stream = [];
      if (turn) {
        await writeFile(
          fixture.preflightMarkerPath + ".turn",
          JSON.stringify({ status: "failed", ...turn }),
        );
        stream.push({
          type: "turn.started",
          ...("id" in turn && { turn_id: "current" }),
        });
      }
      stream.push({ type: "turn.failed", error: { message } });
      await writeFile(prompt, "STREAM_EVENTS\n" + JSON.stringify(stream));
      onNonRetryableError.mock.resetCalls();
      await assert.rejects(
        runWorker(prompt, output, { onNonRetryableError, resumeThreadId }),
        { name: permanent ? "DeepScanNonRetryableError" : "Error", message },
      );
      assert.deepEqual(
        onNonRetryableError.mock.calls.map(
          ({ arguments: [error] }) => error.message,
        ),
        permanent ? [message] : [],
      );
    }
  });
}
