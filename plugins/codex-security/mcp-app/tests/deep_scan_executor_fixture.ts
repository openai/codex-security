import { mkdir } from "node:fs/promises";
import { readJson } from "./support/json.ts";
import { restoreEnv, replaceEnvironment } from "./support/fake-codex-source.ts";
import assert from "node:assert/strict";
import childProcess, {
  type ChildProcess,
  type SpawnOptions,
} from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import path from "node:path";
import { parse as parseToml } from "smol-toml";
import type { CodexSdkWorkerExecutor as Executor } from "../src/deep-scan/executor.js";
import type { CodexWorkerRequest } from "../src/deep-scan/types.js";
import { assertConfigOverrides, nativeConfigOverrides } from "./assertions.ts";
import { importModule } from "./import-module.ts";
import { createFakeCodexFixture } from "./support/fake-codex-fixture.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

const executor = await importModule({
  define: {
    "import.meta.url": JSON.stringify(
      new URL("../src/deep-scan/executor.ts", import.meta.url).href,
    ),
  },
  stdin: {
    contents: `
      export {CodexSdkWorkerExecutor, resolveCodexPath} from "./executor.ts";
      export {snapshotWorkerEnvironment} from "./worker-executable.ts";
      export {parseDeepScan} from "./response.ts";
    `,
    resolveDir: path.join(import.meta.dirname, "../src/deep-scan"),
  },
});
export const { resolveCodexPath, snapshotWorkerEnvironment, parseDeepScan } =
  executor;
export const CodexSdkWorkerExecutor: typeof Executor =
  executor.CodexSdkWorkerExecutor;

export const temporaryDirectories = createTemporaryDirectories(true);
export const fakeCodexFixture = createFakeCodexFixture.bind(
  null,
  temporaryDirectories,
);

export type FakeCodexFixture = Awaited<ReturnType<typeof fakeCodexFixture>>;

export function mockWorkerSpawn(
  executablePath: string | ((args: readonly string[]) => string),
  onExec?: (
    child: ChildProcess,
    args: readonly string[],
    options: SpawnOptions,
  ) => void,
) {
  const previousPath = process.env.CODEX_CLI_PATH;
  process.env.CODEX_CLI_PATH = process.execPath;
  const originalSpawn = childProcess.spawn;
  childProcess.spawn = ((
    command: string,
    args: readonly string[] = [],
    options: SpawnOptions = {},
  ) => {
    const child = originalSpawn(
      command,
      command === process.execPath ||
        command === path.toNamespacedPath(process.execPath)
        ? [
            typeof executablePath === "string"
              ? executablePath
              : executablePath(args),
            ...args,
          ]
        : args,
      options,
    );
    if (args[0] === "exec") onExec?.(child, args, options);
    return child;
  }) as typeof childProcess.spawn;
  syncBuiltinESMExports();
  return () => {
    restoreEnv("CODEX_CLI_PATH", previousPath);
    childProcess.spawn = originalSpawn;
    syncBuiltinESMExports();
  };
}

export async function withWorkerFixture<Result>(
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

export function assertWorkerPermissionProfile(
  args: readonly string[],
  expected: object,
) {
  const { permissions } = parseToml(workerPermissionProfileOverride(args));
  assert.deepEqual(JSON.parse(JSON.stringify(permissions)), {
    codex_security_deep_scan_worker: expected,
  });
}

export function workerRequest(
  promptPath: string,
  workingDirectory: string,
  options: Partial<CodexWorkerRequest> = {},
): CodexWorkerRequest {
  return {
    kind: "discovery",
    promptPath,
    workingDirectory,
    subagents: 0,
    signal: new AbortController().signal,
    ...options,
  };
}

export function assertReadOnlyWorkerPolicy(args: readonly string[]) {
  assert.equal(args.includes("--sandbox"), false);
  assert.equal(args.includes("--add-dir"), false);
  assert.deepEqual(
    args.filter((arg: string) => arg.startsWith("approval_policy=")),
    ['approval_policy="never"'],
  );
  assert.equal(
    args.some((arg: string) => arg.includes("network_access")),
    false,
  );
  const override = workerPermissionProfileOverride(args);
  assertConfigOverrides(args, {
    "permissions.codex_security_deep_scan_worker.extends": ":read-only",
    "permissions.codex_security_deep_scan_worker.filesystem.:root": "read",
    "permissions.codex_security_deep_scan_worker.network.enabled": false,
  });
  assert.equal(override.includes('"write"'), false);
}

export function workerPermissionProfileOverride(args: readonly string[]) {
  assert.deepEqual(
    args.filter((arg: string) => arg.startsWith("default_permissions=")),
    ['default_permissions="codex_security_deep_scan_worker"'],
  );
  const overrides = args.filter((arg: string) =>
    arg.startsWith("permissions.codex_security_deep_scan_worker="),
  );
  assert.equal(overrides.length, 1);
  return overrides[0];
}

export function assertWorkerSubagentPolicy(
  args: readonly string[],
  subagents: number,
  codeMode?: { enabled: boolean; excluded_tool_namespaces: string[] },
) {
  assertConfigOverrides(args, {
    "features.multi_agent_v2.enabled": false,
    "features.multi_agent_v2.max_concurrent_threads_per_session": subagents + 1,
    "agents.enabled": subagents === 0 ? false : undefined,
    "features.multi_agent": undefined,
    "features.code_mode.excluded_tool_namespaces":
      codeMode?.excluded_tool_namespaces,
    ...(subagents === 0
      ? {
          "agents.max_threads": undefined,
          "features.enable_fanout": false,
          "features.code_mode.enabled": codeMode?.enabled,
        }
      : {
          "agents.max_threads": subagents,
          "features.enable_fanout": undefined,
        }),
  });
  assert.equal(args.includes("features.multi_agent_v2.enabled=true"), false);
}

// Each -c argument supplies a TOML value. A dotted override can extend a previous table.
export function configFromArgs(args: readonly string[]) {
  return Object.fromEntries(
    nativeConfigOverrides(args).map((arg) => {
      const split = arg.indexOf("=");
      const { value } = parseToml("value" + arg.slice(split));
      return [arg.slice(0, split), JSON.parse(JSON.stringify(value))];
    }),
  );
}

export async function launchWorker(
  executor: Executor,
  request: CodexWorkerRequest,
  environment: NodeJS.ProcessEnv,
) {
  const marker = path.join(
    request.workingDirectory,
    (request.attemptId ?? "exec") + ".json",
  );
  const preflight = marker + ".preflight";
  const restore = replaceEnvironment({
    CODEX_SECURITY_CONFIG_PATH: undefined,
    CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: undefined,
    ...environment,
    FAKE_CODEX_MARKER: marker,
    FAKE_CODEX_PREFLIGHT_MARKER: preflight,
    FAKE_CODEX_CAPTURE_VARIABLES: JSON.stringify(Object.keys(environment)),
  });
  let run;
  // Overlapping runs must bind their caller's environment before the next starts.
  try {
    run = executor.run(request);
  } finally {
    restore();
  }
  const result = await run;
  const exec = await readJson(marker);
  const probe = await readJson(preflight);
  const { model_providers, ...checked } = configFromArgs(probe.argv);
  const { mcp_servers, ...config } = configFromArgs(exec.argv);
  assert.deepEqual(
    config,
    checked,
    "workers must run with the configuration that passed preflight",
  );
  return {
    result,
    exec,
    probe,
    config,
    providers: model_providers,
    servers: mcp_servers,
    marker,
  };
}
