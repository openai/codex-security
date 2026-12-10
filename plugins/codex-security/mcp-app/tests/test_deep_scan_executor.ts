import {
  CodexSdkWorkerExecutor,
  launchWorker,
  resolveCodexPath,
  snapshotWorkerEnvironment,
  parseDeepScan,
  temporaryDirectories,
  withWorkerFixture,
  mockWorkerSpawn,
  fakeCodexFixture,
  workerRequest,
  assertReadOnlyWorkerPolicy,
  assertWorkerPermissionProfile,
  assertWorkerSubagentPolicy,
} from "./deep_scan_executor_fixture.ts";
import { testWorkerCancellation } from "./deep_scan_cancellation_cases.ts";
import {
  workerRuntimeEnvironment,
  replaceEnvironment,
  restoreEnv,
} from "./support/fake-codex-source.ts";
import {
  deniedWorkerPermissionProfile,
  emptyWorkerPermissionProfile,
  trustedParentSandbox,
  trustedParentSandboxWithDenials,
} from "./support/fake-codex-fixture.ts";
import { readJson, writeJson } from "./support/json.ts";
import { randomUUID } from "node:crypto";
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
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import { createRequire, syncBuiltinESMExports } from "node:module";
import path from "node:path";

import type { CodexWorkerRequest } from "../src/deep-scan/types.js";
import { testExecutorExecutablePinning } from "./deep_scan_executable_cases.ts";
import {
  testWorkerSelectedProfileFiles,
  testArtifactPolicy,
  testSelectedOperatorProfile,
  testPrivateProviderSnapshot,
} from "./deep_scan_profile_file_cases.ts";
import { testDeepScanContextSnapshots } from "./deep_scan_context_snapshot_cases.ts";
import { testWorkerCyberAccessSettings } from "./deep_scan_worker_settings_cases.ts";

type Architecture = "arm64" | "x64";
const architecture: Architecture = process.arch === "arm64" ? "arm64" : "x64";
const triples = {
  arm64: "aarch64-pc-windows-msvc",
  x64: "x86_64-pc-windows-msvc",
};

const sdkRequire = createRequire(import.meta.resolve("@openai/codex-sdk"));
const nativeLauncher = path.join(
  path.dirname(sdkRequire.resolve("@openai/codex/package.json")),
  "bin",
  "codex.js",
);
const previousMarker = process.env.FAKE_CODEX_MARKER;
type WorkerEvent = Record<string, unknown>;
const completedItem = (item: WorkerEvent) => ({ type: "item.completed", item });
const streamError = (message: string) => ({ type: "error", message });
const failedTool = {
  type: "mcp_tool_call",
  server: "cs_artifacts",
  status: "failed",
  tool: "record_codex_security_scan_draft",
  arguments: { token: "synthetic-input-only" },
};

const ipcFrameError =
  "code-mode delegate response exceeds the IPC frame limit: code-mode IPC frame length 76008279 exceeds 67108864 bytes";

try {
  await test("Deep worker lifecycle", async (t) => {
    await check(t, testWorkerCancellation, "worker cancellation");
    await check(t, testWorkerTerminalEvents);
    await check(t, testCompletedWorkerSettlesWithoutWaitingForProcessExit);

    if (process.platform !== "win32") {
      await check(t, testStreamTerminationWithoutTerminalEventFails);
    }
  });

  await test("Deep worker runtime settings", async (t) => {
    await check(t, testLargeScopeTransport);
    await check(t, testArtifactPolicy);
    await check(t, testSelectedOperatorProfile);
    await check(t, testPrivateProviderSnapshot);
    await check(t, testBedrockCredentialsReachWorker);
    await check(t, testOpenAiCredentialsReachWorker);
    await check(t, testNativeAccountSelection);
    await check(t, testWorkerPythonEnvironment);
    await check(
      t,
      testWorkerSelectedProfileFiles,
      "concurrent worker configuration and resume",
    );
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
    }
  });

  await test("Deep worker executable selection", async (t) => {
    await check(t, testConfiguredExecutablePaths);
    await check(t, testExecutorExecutablePinning, "worker executable pinning");
    if (process.platform !== "win32") {
      await check(t, testPreflightBindsExecutableAndHomeBeforeChangingCwd);
    }
    await check(
      t,
      testWindowsCachedExecutable,
      "cache selection skips protected WindowsApps executables",
    );
    await check(
      t,
      testWindowsPackageSelection,
      "explicit, managed and PATH-selected executables on Windows",
    );
    if (process.platform === "win32") {
      await check(t, testWindowsLongExecutableLaunches);
      await check(t, testWindowsRootRelativePathsStayBoundToOriginalDrive);
      await check(t, testWindowsWorkerEnvironmentPreservesMixedCaseKeys);
    }
  });

  await test("Deep worker diagnostics", async (t) => {
    await check(t, testWorkerDiagnostics);
    await check(t, testCodeModeFrameDiagnosticBoundaries);
    if (process.platform !== "win32") {
      await check(t, testSetupExitDiagnosticsRemainRetryable);
      await check(t, testMalformedCommandEventsRemainRetryable);
      await check(t, testArtifactStartupTimeoutRemainsRetryable);
    }
  });
} finally {
  restoreEnv("FAKE_CODEX_MARKER", previousMarker);
  await temporaryDirectories.cleanup();
}

async function check(
  t: TestContext,
  run: (t: TestContext) => void | Promise<void>,
  name = run.name,
) {
  await t.test(name, run);
}

function testConfiguredExecutablePaths() {
  const cwd = path.join(process.cwd(), "fixture-root");
  const relative = path.join("fixtures", "codex");
  const lookup = (env: NodeJS.ProcessEnv, platform: NodeJS.Platform) =>
    resolveCodexPath(env, platform, process.arch, cwd);
  assert.equal(
    lookup({ codex_cli_path: "/ignored/codex" }, "linux"),
    path.join(cwd, "codex"),
  );
  assert.equal(lookup({}, "win32"), path.join(cwd, "codex.exe"));
  for (const platform of ["darwin", "win32"] as const)
    assert.equal(
      lookup({ CODEX_CLI_PATH: " " + relative + " " }, platform),
      path.join(cwd, relative),
    );
  assert.equal(
    lookup({ codex_cli_path: " C:\\Tools\\codex.exe " }, "win32"),
    "C:\\Tools\\codex.exe",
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
  const previousCodexHome = process.env.CODEX_HOME;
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
    restoreEnv("CODEX_HOME", previousCodexHome);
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
  const previousCodexPath = process.env.CODEX_CLI_PATH;
  const previousCodexHome = process.env.CODEX_HOME;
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
    restoreEnv("CODEX_CLI_PATH", previousCodexPath);
    restoreEnv("CODEX_HOME", previousCodexHome);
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

async function npmPackage(prefix: string, arch: Architecture, hoisted = false) {
  const packages = path.join(prefix, "node_modules", "@openai");
  const managed = path.join(packages, "codex");
  const directory = hoisted
    ? packages
    : path.join(managed, "node_modules", "@openai");
  const platform = path.join(directory, "codex-win32-" + arch);
  const binary = path.join(
    platform,
    "vendor",
    triples[arch],
    "bin",
    "codex.exe",
  );
  await mkdir(managed, { recursive: true });
  await mkdir(path.dirname(binary), { recursive: true });
  await writeJson(path.join(managed, "package.json"), {
    name: "@openai/codex",
  });
  await writeJson(path.join(platform, "package.json"), {
    name: "@openai/codex-win32-" + arch,
  });
  await writeFile(binary, "native executable", { mode: 0o755 });
  return { managed, binary };
}

async function assertWindowsLaunch(env: NodeJS.ProcessEnv, expected: string) {
  if (process.platform === "win32") await copyFile(process.execPath, expected);
  const command = resolveCodexPath(env, "win32", architecture);
  assert.equal(command, expected);
  if (process.platform === "win32") {
    const { error, status, stdout } = spawnSync(command, ["--version"], {
      encoding: "utf8",
      env,
    });
    assert.ifError(error);
    assert.equal(status, 0);
    assert.equal(stdout.trim(), process.version);
  }
}

async function testWindowsCachedExecutable() {
  const root = await temporaryDirectories.create(
    "codex-security-windows-cache-",
  );
  const cache = path.join(root, "LocalAppData");
  const cacheDir = path.join(cache, "OpenAI", "Codex", "bin");
  const protectedDir = path.join(root, "WindowsApps", "OpenAI.Codex_fixture");
  const { managed } = await npmPackage(protectedDir, architecture);
  const blocked = path.join(protectedDir, "codex.exe");
  await writeFile(blocked, "protected executable", { mode: 0o755 });
  const env = {
    CODEX_CLI_PATH: blocked,
    CODEX_MANAGED_PACKAGE_ROOT: managed,
    Path: protectedDir,
    localappdata: cache,
  };
  const resolve = () => resolveCodexPath(env, "win32", architecture, root);
  assert.equal(resolve(), path.join(root, "codex.exe"));
  async function entry(id: string, modified: number, bytes = "codex") {
    const file = path.join(cacheDir, id, "codex.exe");
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, bytes);
    await utimes(file, modified, modified);
    return file;
  }
  const earlier = await entry("ffffffff", 1);
  const newest = await entry("00000000", 2);
  await entry("33333333", 3, "");
  await entry("invalid-entry", 4);
  await entry("8888888", 4);
  await mkdir(path.join(cacheDir, "99999999"));
  await mkdir(path.join(cacheDir, "55555555", "codex.exe"), {
    recursive: true,
  });
  assert.equal(resolve(), newest);
  await utimes(earlier, 3, 3);
  assert.equal(resolve(), earlier);
  await utimes(earlier, 1, 1);
  const tied = await entry("ABCDEF12", 2);
  assert.equal(
    resolveCodexPath(
      { ...env, localappdata: path.relative(root, cache) },
      "win32",
      architecture,
      root,
    ),
    tied,
  );
  await assertWindowsLaunch(env, tied);
}

async function testWindowsPackageSelection() {
  const root = await temporaryDirectories.create("codex-security-windows-npm-");
  const npm = path.join(root, "global");
  const managed = path.join(root, "managed CLI");
  const shim = path.join(root, "shim");
  const direct = path.join(root, "bin", "codex.exe");
  await mkdir(path.dirname(direct));
  await mkdir(path.join(shim, "codex.exe"), { recursive: true });
  await writeFile(path.join(shim, "codex"), "#!/bin/sh\nexit 1\n");
  await writeFile(direct, "direct executable", { mode: 0o755 });
  const nested = await npmPackage(npm, architecture);
  const installed = {
    x64: await npmPackage(managed, "x64", true),
    arm64: await npmPackage(managed, "arm64", true),
  };
  const paths = (...entries: string[]) => entries.join(path.delimiter);
  const env = { Path: paths(shim, npm, path.dirname(direct)) };
  await assertWindowsLaunch(env, nested.binary);
  const directFirst = { Path: paths(shim, path.dirname(direct), npm) };
  await assertWindowsLaunch(directFirst, direct);
  const selected = {
    ...directFirst,
    codex_managed_package_root: " " + installed.x64.managed + " ",
  };
  for (const arch of ["arm64", "x64"] as const)
    assert.equal(
      resolveCodexPath(selected, "win32", arch),
      installed[arch].binary,
    );
  await assertWindowsLaunch(selected, installed[architecture].binary);
  assert.equal(resolveCodexPath(selected, "win32", "ia32"), direct);
  assert.equal(
    resolveCodexPath(selected, "linux"),
    path.join(process.cwd(), "codex"),
  );
  const explicit = path.join(root, "operator", "codex.exe");
  assert.equal(
    resolveCodexPath({ ...selected, CODEX_CLI_PATH: explicit }, "win32"),
    explicit,
  );
  const resolve = (command: string) =>
    resolveCodexPath(
      { ...env, CODEX_CLI_PATH: command },
      "win32",
      architecture,
      root,
    );
  assert.equal(resolve("codex.exe"), nested.binary);
  assert.equal(resolve("Codex"), nested.binary);
  await writeFile(nested.binary, "");
  assert.equal(resolve("codex"), direct);
  const custom = path.join(path.dirname(direct), "custom.exe");
  await writeFile(custom, "custom executable", { mode: 0o755 });
  assert.equal(resolve("custom"), custom);
  assert.equal(resolve("custom.exe"), custom);
}

async function testPreflightBindsExecutableAndHomeBeforeChangingCwd() {
  const fixture = await fakeCodexFixture();
  const cwd = process.cwd();
  const originalHome = process.env.CODEX_HOME;
  const { root, executablePath } = fixture;
  const workingDirectory = path.join(root, "artifacts");
  const promptPath = path.join(root, "prompt.md");
  const bin = path.join(root, "bin");
  const command = path.join(bin, "codex");
  const tools = path.join(root, "codex-path");
  const shadow = path.join(root, "shadow");
  const nested = path.join(bin, "child");
  const alias = path.join(root, "alias");
  const home = path.join(bin, "home");
  for (const directory of [
    workingDirectory,
    tools,
    path.join(shadow, "codex"),
    nested,
    home,
  ])
    await mkdir(directory, { recursive: true });
  const args = [process.execPath, executablePath].map(
    (value) => "'" + value.replaceAll("'", "'\\''") + "'",
  );
  await writeFile(command, "#!/bin/sh\nexec " + args.join(" ") + ' "$@"\n', {
    mode: 0o755,
  });
  await writeFile(
    path.join(tools, "rg"),
    "#!/bin/sh\nprintf 'bundled search\\n'\n",
    { mode: 0o755 },
  );
  await writeFile(path.join(tools, "codex"), "non-executable");
  await symlink(nested, alias, "dir");
  await writeFile(promptPath, "CAPTURE_SYNTHETIC_RG");
  // Lexically collapsing alias/.. would move the lookup above bin.
  const parent = path.relative(cwd, alias) + "/..";
  const relativeHome = parent + "/home";
  const explicit = parent + "/codex";
  const search = [tools, path.relative(cwd, shadow), parent].join(
    path.delimiter,
  );
  for (const configured of ["codex", alias + "/../codex", bin + "/./codex"]) {
    assert.equal(
      await realpath(
        resolveCodexPath({ CODEX_CLI_PATH: configured, PATH: search }),
      ),
      command,
    );
  }
  assert.equal(
    await realpath(resolveCodexPath({ PATH: alias + "/.." })),
    command,
  );
  for (const selection of [
    { configured: undefined, searchPath: search, resumeThreadId: undefined },
    {
      configured: explicit,
      searchPath: tools,
      resumeThreadId: "resumed-thread",
    },
  ]) {
    const { configured, searchPath, resumeThreadId } = selection;
    const sdk = new CodexSdkWorkerExecutor({
      parentSandbox: trustedParentSandbox,
    });
    const { result, probe, exec } = await launchWorker(
      sdk,
      workerRequest(promptPath, workingDirectory, { resumeThreadId }),
      {
        CODEX_CLI_PATH: configured,
        CODEX_HOME: relativeHome,
        PATH: searchPath,
        path: shadow,
      },
    );
    assert.equal(result.threadId, resumeThreadId ?? "fixture-thread-id");
    assert.equal(process.env.CODEX_HOME, originalHome);
    assert.equal(probe.cwd, workingDirectory);
    assert.equal(exec.cwd, cwd);
    assert.equal(exec.bundledTool, "bundled search");
    for (const child of [probe, exec]) {
      assert.equal(child.codexHome, home);
      assert.equal(child.path, searchPath);
    }
    assert.deepEqual(probe.requests, [
      { method: "config/read", cwd: workingDirectory },
      { method: "permissionProfile/list", cwd: workingDirectory },
    ]);
    assert.deepEqual(exec.argv.slice(0, 2), ["exec", "--experimental-json"]);
    assertFlagPair(exec.argv, "--cd", workingDirectory);
    assertReadOnlyWorkerPolicy(exec.argv);
  }
}
async function testSdkInvocationAndThreadCapture() {
  return withWorkerFixture(async (fixture, promptPath, workingDirectory) => {
    assert.equal(workingDirectory.startsWith("/repo/"), false);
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
    const savedPath = process.env.CODEX_SECURITY_CONFIG_PATH;
    process.env.CODEX_SECURITY_CONFIG_PATH = configPath;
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
      restoreEnv("CODEX_SECURITY_CONFIG_PATH", savedPath);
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
  const cases = [
    {
      unselectedProvider: true,
      openai: " synthetic-ambient ",
      codex: " ",
      expected: "synthetic-ambient",
    },
    {
      openai: "synthetic-ambient",
      codex: "synthetic-selected",
      expected: "synthetic-selected",
    },
    { openai: "synthetic-ambient", account: { type: "apiKey" } },
    { openai: "synthetic-ambient", account: { type: "chatgpt" } },
    { openai: "synthetic-ambient", requiresOpenaiAuth: false },
    { openai: " " },
  ];
  for (const entry of cases) {
    await withWorkerFixture(
      async ({ root }, prompt, output) => {
        await writeFile(prompt, "Review.");
        const config = path.join(root, "parent.toml");
        const deep = path.join(root, "worker.toml");
        if (entry.unselectedProvider) {
          // A configured key belongs only to its provider. It cannot suppress the default account fallback.
          await writeFile(config, "");
          await writeFile(
            path.join(root, "private.config.toml"),
            '[model_providers.other]\nname="Other"\nwire_api="responses"\nenv_key="UNSELECTED_KEY"\n',
          );
          await writeFile(
            deep,
            '[worker_runtime]\nnative_profile="private"\n[worker_runtime.environment]\nUNSELECTED_KEY="unused"\n',
          );
        }
        const executor = new CodexSdkWorkerExecutor({
          parentSandbox: trustedParentSandbox,
        });
        const { exec, probe } = await launchWorker(
          executor,
          workerRequest(prompt, output),
          {
            CODEX_HOME: root,
            CODEX_SECURITY_CONFIG_PATH: entry.unselectedProvider
              ? config
              : undefined,
            CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: entry.unselectedProvider
              ? deep
              : undefined,
            OPENAI_API_KEY: entry.openai,
            CODEX_API_KEY: entry.codex,
          },
        );
        assert.equal(exec.environment.CODEX_API_KEY, entry.expected);
        assert.equal(exec.environment.OPENAI_API_KEY, entry.openai);
        assert.equal(probe.environment.CODEX_API_KEY, entry.codex);
        for (const child of [probe, exec])
          assert.doesNotMatch(
            child.argv.join(" "),
            /synthetic-(ambient|selected)/,
          );
      },
      undefined,
      true,
      {
        account: entry.account ?? null,
        requiresOpenaiAuth: entry.requiresOpenaiAuth ?? true,
      },
    );
  }
}

async function testNativeAccountSelection() {
  const fixture = await fakeCodexFixture();
  let home = fixture.root;
  if (process.platform === "win32") {
    // Keep native CLI state outside the system temporary directory.
    const directory = await mkdtemp(
      path.join(process.cwd(), ".codex-security-native-home-"),
    );
    temporaryDirectories.track(directory);
    home = await realpath(directory);
  }
  const config = path.join(home, "scan.toml");
  await writeFile(
    path.join(home, "config.toml"),
    `model_provider = "synthetic.gateway"
cli_auth_credentials_store = "file"
[features]
plugins = false
api_key_model_discovery = false
[model_providers."synthetic.gateway"]
name = "Gateway"
wire_api = "responses"
base_url = "https://provider.example.test/v1"
requires_openai_auth = false
env_key = "CODEX_API_KEY"
`,
  );
  await writeFile(
    config,
    'model_provider = "openai"\n[model_providers.openai]\n',
  );
  const prompt = path.join(home, "prompt.md");
  await writeFile(prompt, "Review.");
  // Read the account and effective config using the actual native app-server.
  // A fake exec observes the resulting key without sending a model request.
  const restoreSpawn = mockWorkerSpawn((args) =>
    args.includes("app-server") ? nativeLauncher : fixture.executablePath,
  );
  try {
    for (const project of [undefined, config]) {
      const restore = replaceEnvironment({
        CODEX_HOME: home,
        CODEX_SECURITY_CONFIG_PATH: project,
        CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: undefined,
        OPENAI_FEDERATION_RULE_ID: undefined,
        OPENAI_IDENTITY_TOKEN_FILE: undefined,
        CODEX_API_KEY: undefined,
        OPENAI_API_KEY: "synthetic-ambient",
        FAKE_CODEX_CAPTURE_VARIABLES: JSON.stringify([
          "CODEX_API_KEY",
          "OPENAI_API_KEY",
        ]),
      });
      try {
        const executor = new CodexSdkWorkerExecutor({
          parentSandbox: trustedParentSandbox,
        });
        await executor.run(workerRequest(prompt, home));
        const exec = await readJson(fixture.markerPath);
        assert.equal(
          exec.environment.CODEX_API_KEY,
          project ? "synthetic-ambient" : undefined,
        );
        assert.equal(exec.environment.OPENAI_API_KEY, "synthetic-ambient");
        assertConfigOverrides(exec.argv, {
          model_provider: project ? "openai" : undefined,
        });
        assert.equal(process.env.CODEX_API_KEY, undefined);
      } finally {
        restore();
      }
    }
  } finally {
    restoreSpawn();
  }
}

async function testWorkerPythonEnvironment() {
  await withWorkerFixture(async ({ root }, prompt, output) => {
    let virtualenv: string | undefined;
    if (process.platform !== "win32") {
      virtualenv = path.join(root, "venv");
      const created = spawnSync(
        "python3",
        ["-m", "venv", "--without-pip", virtualenv],
        {
          encoding: "utf8",
          env: {
            PATH: process.env.PATH,
            LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH,
          },
        },
      );
      assert.equal(created.status, 0, created.stderr);
    }
    await writeFile(
      prompt,
      virtualenv ? "CAPTURE_SYNTHETIC_PYTHON" : "Review.",
    );
    const runtime = workerRuntimeEnvironment(root, virtualenv);
    const executor = new CodexSdkWorkerExecutor({
      parentSandbox: trustedParentSandbox,
    });
    for (const resumeThreadId of [undefined, "previous"]) {
      const environment = {
        ...runtime,
        PATH: resumeThreadId
          ? runtime.PATH + path.delimiter + path.join(root, "resumed")
          : runtime.PATH,
        RUNNER_TRACKING_ID: resumeThreadId ? "resumed-job" : "initial-job",
      };
      const { probe, exec } = await launchWorker(
        executor,
        workerRequest(prompt, output, { resumeThreadId }),
        environment,
      );
      assert.deepEqual(probe.environment, environment);
      assert.deepEqual(exec.environment, environment);
      if (virtualenv) {
        assert.equal(exec.pythonPrefix, virtualenv);
        assert.equal(exec.pythonLibraryPath, environment.LD_LIBRARY_PATH);
      }
    }
  });
}

async function testUnsupportedProviderSnapshotFailsBeforeLaunch() {
  const fixture = await fakeCodexFixture();
  const configPath = path.join(fixture.root, "config.toml");
  const deepPath = path.join(fixture.root, "deep.toml");
  const promptPath = path.join(fixture.root, "prompt.md");
  await writeFile(configPath, "");
  await writeFile(promptPath, "synthetic provider upgrade fixture");
  await writeFile(
    deepPath,
    stringifyToml({
      worker_runtime: {
        model_provider: "synthetic.gateway",
        model_providers: {
          "synthetic.gateway": {
            name: "Synthetic gateway",
            env_key: "SYNTHETIC_GATEWAY_KEY",
          },
        },
      },
    }),
  );
  const saved = [
    "CODEX_SECURITY_CONFIG_PATH",
    "CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH",
  ].map((name) => [name, process.env[name]] as const);
  try {
    process.env.CODEX_SECURITY_CONFIG_PATH = configPath;
    process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH = deepPath;
    await assert.rejects(
      runWorker(promptPath, fixture.root),
      (error: Error) =>
        error.name === "DeepScanNonRetryableError" &&
        error.message.includes("Update the SDK and bundled plugin together"),
    );
    await assert.rejects(
      readFile(fixture.preflightMarkerPath),
      (error: NodeJS.ErrnoException) => error.code === "ENOENT",
    );
    for (const nativeProfile of ["../outside", "C:\\outside", "", "scan\n"]) {
      await writeFile(
        deepPath,
        stringifyToml({ worker_runtime: { native_profile: nativeProfile } }),
      );
      await assert.rejects(
        runWorker(promptPath, fixture.root),
        (error: Error) =>
          error.name === "DeepScanNonRetryableError" &&
          error.message.includes("invalid --profile value"),
      );
    }
    await assert.rejects(
      readFile(fixture.preflightMarkerPath),
      (error: NodeJS.ErrnoException) => error.code === "ENOENT",
    );
  } finally {
    for (const [name, value] of saved) restoreEnv(name, value);
  }
}

async function testBedrockCredentialsReachWorker() {
  await withWorkerFixture(async ({ root }, prompt, output) => {
    const manifest = await readJson(import.meta.dirname, "../../.mcp.json");
    const names: string[] = manifest.mcpServers[
      "codex-security"
    ].env_vars.filter((name: string) => name.startsWith("AWS_"));
    const bearer = Object.fromEntries(
      names.map((key) => [key, "synthetic-bearer-" + key]),
    );
    const session = {
      AWS_ACCESS_KEY_ID: "synthetic-access",
      AWS_SECRET_ACCESS_KEY: "synthetic-secret",
      AWS_SESSION_TOKEN: "synthetic-session",
      AWS_REGION: "eu-central-1",
    };
    const credentials = Object.fromEntries(
      names.map((key) => [key, undefined]),
    );
    const profile = stringifyToml({
      model_providers: {
        "amazon-bedrock": { aws: { region: "eu-west-1", profile: "private" } },
      },
    });
    const config = path.join(root, "bedrock.toml");
    const deep = path.join(root, "workers.toml");
    await writeFile(path.join(root, "bedrock.config.toml"), profile);
    await writeFile(config, 'model_provider = "amazon-bedrock"\n');
    await writeFile(deep, '[worker_runtime]\nnative_profile = "bedrock"\n');
    await writeFile(prompt, "Review.");
    const executor = new CodexSdkWorkerExecutor({
      parentSandbox: trustedParentSandbox,
    });
    // Credentials can rotate from a bearer token to a short-lived AWS session between turns.
    for (const [keys, resumeThreadId] of [
      [bearer, undefined],
      [session, "previous"],
    ] as const) {
      const { exec, probe } = await launchWorker(
        executor,
        workerRequest(prompt, output, { resumeThreadId }),
        {
          ...credentials,
          ...keys,
          CODEX_HOME: root,
          CODEX_SECURITY_CONFIG_PATH: config,
          CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: deep,
          CODEX_API_KEY: undefined,
          OPENAI_API_KEY: undefined,
        },
      );
      for (const child of [probe, exec]) {
        assert.partialDeepStrictEqual(child.environment, keys);
        if (resumeThreadId)
          assert.equal(child.environment.AWS_BEARER_TOKEN_BEDROCK, undefined);
        assert.equal(child.environment.CODEX_API_KEY, undefined);
        assert.equal(child.environment.OPENAI_API_KEY, undefined);
      }
      assertFlagPair(exec.argv, "--profile", "bedrock");
      assert.equal(exec.profileContents, profile);
      assertConfigOverrides(exec.argv, { model_provider: "amazon-bedrock" });
    }
  });
}

async function testLargeScopeTransport() {
  await withWorkerFixture(async ({ root }, prompt, output) => {
    await writeFile(prompt, "Review scope.");
    const paths = Array.from(
      { length: 16384 },
      (_, i) => "background jobs/café-" + i + "-" + "a".repeat(110),
    );
    const filePaths = paths.filter((_, i) => i % 2 === 0);
    // Execute two runs sharing the prompt directory, with a scope larger than an OS command line.
    await Promise.all(
      [
        {
          includePaths: paths,
          filePaths,
          excludePaths: ["examples"],
          resumeThreadId: "previous",
        },
        { includePaths: ["other"], filePaths: [], excludePaths: undefined },
      ].map(
        async ({ includePaths, filePaths, excludePaths, resumeThreadId }) => {
          const scanId = randomUUID();
          const run = parseDeepScan({
            deepScan: {
              scanId,
              status: "running",
              targetPath: root,
              scope: ".",
              includePaths,
              filePaths,
              excludePaths,
              scanDir: output,
              config: {
                workers: 1,
                subagents: 0,
                stopAfterNoNew: 1,
                maxDiscoveryRuns: 1,
              },
              dispatchedCount: 0,
              noNewStreak: 0,
            },
          });
          const executor = new CodexSdkWorkerExecutor({
            parentSandbox: trustedParentSandbox,
            artifactContext: {
              pluginRoot: root,
              repoRoot: run.targetPath,
              scanId: run.scanId,
              scope: run.scope,
              includePaths: run.includePaths,
              filePaths: run.filePaths,
              excludePaths: excludePaths && run.excludePaths,
            },
          });
          const { exec, servers } = await launchWorker(
            executor,
            workerRequest(prompt, output, {
              attemptId: scanId,
              resumeThreadId,
              artifactContext: { root: output, layout: "worker" },
            }),
            { CODEX_HOME: root },
          );
          const env = servers.cs_artifacts.env;
          assert.equal(env.CODEX_SECURITY_INCLUDE_PATHS_JSON, undefined);
          const file = env.CODEX_SECURITY_INCLUDE_PATHS_FILE;
          assert.equal(path.dirname(file), root);
          assert.deepEqual(exec.scopeInput, {
            file,
            paths: includePaths,
            filePaths,
            excludePaths: excludePaths ?? [],
          });
          assert.deepEqual(JSON.parse(exec.scanExclusions), excludePaths ?? []);
          await assert.rejects(readFile(file), { code: "ENOENT" });
        },
      ),
    );
  });
}

function runEvents(
  events: WorkerEvent[],
  options: Partial<CodexWorkerRequest> = {},
  turn?: WorkerEvent,
) {
  return withWorkerFixture(async (fixture, prompt, output) => {
    if (turn) {
      await writeJson(fixture.preflightMarkerPath + ".turn", {
        status: "failed",
        ...turn,
      });
      events = [
        { type: "turn.started", ...("id" in turn && { turn_id: "current" }) },
        ...events,
      ];
    }
    await writeFile(
      prompt,
      "FIXTURE_EVENTS_NULL_USAGE\n" + JSON.stringify(events),
    );
    return runWorker(prompt, output, options);
  });
}

async function testWorkerDiagnostics() {
  const retry =
    "Reconnecting... 2/5 (stream disconnected before completion: websocket closed by server before response.completed)";
  const namespace =
    "private source text\nbwrap: Creating new namespace failed: nesting depth or /proc/sys/user/max_user_namespaces exceeded (ENOSPC)";
  const command = {
    type: "command_execution",
    status: "failed",
    command: "synthetic-command-only",
  };
  const transport =
    "--provider-error transport closed sk-proj-synthetic-secret /private/customer/path";
  const detail = "private output sk-proj-synthetic-secret";
  const result = await runEvents([
    streamError(retry),
    completedItem({ ...command, aggregated_output: namespace }),
    completedItem(command),
    completedItem({ type: "file_change", status: "failed" }),
    completedItem({
      ...failedTool,
      tool: "additional_worker_tool",
      error: { message: transport },
      result: {
        content: [
          { type: "image", text: "ignore" },
          { type: "text", text: "" },
          { type: "text", text: detail },
          { type: "text", text: transport },
        ],
      },
    }),
    completedItem({
      ...failedTool,
      server: "codex_security_artifacts",
      tool: "legacy",
    }),
    completedItem({
      ...failedTool,
      tool: "rejected",
      result: { isError: true },
    }),
    completedItem({ ...failedTool, tool: "disconnected", error: {} }),
    completedItem({
      ...failedTool,
      server: "foreign",
      error: { message: "foreign failure" },
    }),
    completedItem({
      ...failedTool,
      status: "completed",
      error: { message: "completed tool" },
    }),
  ]);
  assert.deepEqual(result.diagnostics, [
    { code: "worker_error", message: retry },
    { code: "sandbox_namespace_exhausted", message: namespace },
    { code: "file_change_failed", message: "Codex worker file change failed." },
    { code: "artifact_tool_failed", message: transport },
    { code: "artifact_tool_failed", message: detail },
    {
      code: "artifact_tool_failed",
      message: "Codex worker artifact tool legacy failed.",
    },
    {
      code: "artifact_tool_failed",
      message: "Codex worker artifact tool rejected returned an error.",
    },
    {
      code: "artifact_tool_failed",
      message: "Codex worker artifact tool disconnected transport failed.",
    },
  ]);
  assert.doesNotMatch(JSON.stringify(result), /synthetic-(input|command)-only/);
}

async function testCodeModeFrameDiagnosticBoundaries() {
  const streamFrame = ipcFrameError;
  const itemFrame = ipcFrameError.replace("76008279", "76008280");
  const transportFrame = ipcFrameError.replace("76008279", "76008281");
  const ignoredFrame = ipcFrameError.replace("76008279", "76008282");
  const foreign = { ...failedTool, server: "foreign" };
  const ordinary = [
    "private source: " + ipcFrameError,
    ipcFrameError + " private output",
    ipcFrameError + "\n",
    ipcFrameError.replace("76008279", "unknown"),
  ];
  const result = await runEvents([
    streamError(streamFrame),
    completedItem(streamError(itemFrame)),
    completedItem({ ...foreign, error: { message: transportFrame } }),
    completedItem({
      ...foreign,
      result: { content: [{ type: "text", text: ignoredFrame }] },
    }),
    completedItem({ type: "agent_message", text: ignoredFrame }),
    completedItem({
      type: "command_execution",
      status: "failed",
      aggregated_output: ignoredFrame,
    }),
    completedItem({
      type: "unknown",
      status: "failed",
      error: { message: ignoredFrame },
    }),
    ...ordinary.map(streamError),
  ]);
  assert.deepEqual(result.diagnostics, [
    { code: "artifact_tool_failed", message: streamFrame },
    { code: "artifact_tool_failed", message: itemFrame },
    { code: "artifact_tool_failed", message: transportFrame },
    ...ordinary.map((message) => ({ code: "worker_error", message })),
  ]);
}

async function testStreamTerminationWithoutTerminalEventFails() {
  await assert.rejects(
    runFixtureWorker("INCOMPLETE_STREAM", 3),
    /before turn\.completed.*fixture stream interrupted/i,
  );
}

async function testCompletedWorkerSettlesWithoutWaitingForProcessExit() {
  for (const profile of [false, true]) {
    const fixture = await fakeCodexFixture();
    const prompt = path.join(fixture.root, "prompt.md");
    await writeFile(
      prompt,
      profile ? "COMPLETE_THEN_HANG_IGNORE_TERMINATION" : "COMPLETE_THEN_HANG",
    );
    const config = path.join(fixture.root, "config.toml");
    const deep = path.join(fixture.root, "workers.toml");
    if (profile) {
      await writeFile(
        path.join(fixture.root, "private.config.toml"),
        'model_provider = "openai"\n',
      );
      await writeFile(deep, '[worker_runtime]\nnative_profile = "private"\n');
    }
    const resumeThreadId = profile ? "previous" : undefined;
    const restore = replaceEnvironment({
      CODEX_HOME: fixture.root,
      CODEX_SECURITY_CONFIG_PATH: config,
      CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: profile ? deep : undefined,
    });
    const controller = new AbortController();
    let worker: ChildProcess | undefined;
    let workerSignal: AbortSignal | undefined;
    const restoreSpawn = mockWorkerSpawn(
      fixture.executablePath,
      (child, _args, options) => {
        worker = child;
        workerSignal = options.signal;
      },
    );
    const deadline = Promise.withResolvers<never>();
    const timeout = setTimeout(
      () =>
        deadline.reject(
          new Error("worker did not settle after turn.completed"),
        ),
      10_000,
    );
    const run = runWorker(prompt, fixture.root, {
      signal: controller.signal,
      resumeThreadId,
    });
    try {
      const result = await Promise.race([run, deadline.promise]);
      assert.equal(result.threadId, resumeThreadId ?? "fixture-thread-id");
      assert.partialDeepStrictEqual(result.usage, {
        cache_write_input_tokens: 0,
        cache_write_input_tokens_reported: false,
        input_tokens: profile ? 2 : 1,
        total_tokens: profile ? 4 : 2,
      });
      const { argv } = await readJson(fixture.markerPath);
      assert.equal(argv.includes("--profile"), profile);
      controller.abort("coordinator canceled its remaining workers");
      assert.equal(workerSignal?.aborted, false);
      assert.equal(worker?.killed, true);
      if (
        !profile &&
        worker!.exitCode === null &&
        worker!.signalCode === null
      ) {
        // The SDK removes child listeners on iterator cleanup, so subscribe after it returns.
        const exited = new Promise<void>((resolve) =>
          worker!.once("exit", () => resolve()),
        );
        await Promise.race([exited, deadline.promise]);
      }
    } finally {
      clearTimeout(timeout);
      controller.abort("completed worker fixture cleanup");
      if (worker?.exitCode === null && worker.signalCode === null)
        worker.kill("SIGKILL");
      await run.catch(() => {});
      restoreSpawn();
      restore();
    }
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
  const output =
    "config parser handles unknown keys: authentication required. Request blocked by cyberPolicy.";
  await withWorkerFixture(async (fixture, promptPath, workingDirectory) => {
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
  const fixture = await fakeCodexFixture();
  const previousPath = process.env.CODEX_CLI_PATH;
  process.env.CODEX_CLI_PATH = fixture.executablePath;
  try {
    await assert.rejects(
      new CodexSdkWorkerExecutor().run(
        workerRequest(
          path.join(fixture.root, "missing-prompt.md"),
          path.join(fixture.root, "artifacts"),
        ),
      ),
      (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
        error?.name === "DeepScanNonRetryableError" &&
        /verified parent sandbox metadata/i.test(error.message),
    );
    await assert.rejects(
      readFile(fixture.markerPath, "utf8"),
      (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
        error?.code === "ENOENT",
    );
  } finally {
    restoreEnv("CODEX_CLI_PATH", previousPath);
  }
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
  return withWorkerFixture(async (fixture, promptPath, workingDirectory) => {
    await writeFile(promptPath, `${prompt}\n`);
    return await runWorker(promptPath, workingDirectory, { subagents });
  });
}

async function testWorkerTerminalEvents() {
  const quota = "Quota exceeded. Check your plan and billing details.";
  const content = "The input was rejected by the content policy.";
  const refusal = "Request blocked by cyberPolicy.";
  const onNonRetryableError = mock.fn();
  const result = await runEvents(
    [
      streamError(quota),
      streamError(content),
      completedItem({ id: "refusal", type: "agent_message", text: refusal }),
    ],
    { onNonRetryableError },
  );
  assert.deepEqual(result.diagnostics, [
    { code: "worker_error", message: quota },
    { code: "worker_error", message: content },
  ]);
  assert.equal(result.usage, null);
  assert.equal(onNonRetryableError.mock.callCount(), 0);

  const response = "Synthetic provider response";
  const outcome = (codexErrorInfo: string, message = response) => ({
    error: { message, codexErrorInfo },
  });
  const cyber = outcome("cyberPolicy");
  for (const [message, permanent, resumeThreadId, turn] of [
    [refusal, true, undefined],
    [refusal + " ", true, undefined],
    ["Error running remote compact task: " + content + "\r\n", true, "prior"],
    ["Command failed: " + content + "\n", false, "prior"],
    ["Error running remote compact task: " + content, true, "prior"],
    ["Error running remote compact task: " + quota, true, "prior"],
    ["429 Too Many Requests: " + refusal, false, "prior"],
    [response, true, undefined, cyber],
    [response, true, "prior", { ...outcome("bioPolicy"), id: "current" }],
    [response, true, "prior", outcome("misalignmentPolicyViolation")],
    [response, false, "prior", { ...cyber, id: "earlier" }],
    [response, false, "prior", { ...cyber, startedAt: 1 }],
    [response, false, "prior", outcome("cyberPolicy", "Other")],
    [response, false, undefined, outcome("other")],
  ] as const) {
    onNonRetryableError.mock.resetCalls();
    const run = runEvents(
      [{ type: "turn.failed", error: { message } }],
      { onNonRetryableError, resumeThreadId },
      turn,
    );
    await assert.rejects(run, {
      name: permanent ? "DeepScanNonRetryableError" : "Error",
      message,
    });
    assert.deepEqual(
      onNonRetryableError.mock.calls.map(
        ({ arguments: [error] }) => error.message,
      ),
      permanent ? [message] : [],
    );
  }
}
