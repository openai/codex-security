import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  chmod,
  copyFile,
  cp,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { startRpc } from "./package-rpc.mjs";
import { packageSmokeTimeouts } from "../package-smoke-timeouts.mjs";
import { packageEnvironment } from "./package-environment.mjs";

const installedRoot = await realpath(process.argv[2]);
const { resolvePluginPython } = await import(
  pathToFileURL(join(installedRoot, "dist", "runtime.js")).href
);
const root = await realpath(
  await mkdtemp(join(tmpdir(), "package deep % fixture-")),
);
const installedPlugin = join(installedRoot, "_bundled_plugin");
const retryMissingResult = process.env.PACKAGE_DEEP_RETRY !== "false";
const staleTarget = {
  CODEX_SECURITY_TARGET_ID: "stale-id",
  CODEX_SECURITY_TARGET_KIND: "git_revision",
  CODEX_SECURITY_TARGET_DISPLAY_NAME: "stale-name",
  CODEX_SECURITY_TARGET_REVISION: "stale-revision",
  CODEX_SECURITY_TARGET_SNAPSHOT_DIGEST: "stale-digest",
  ...(process.platform === "win32"
    ? { Codex_Security_Target_Revision: "stale-alias" }
    : {}),
};
let restoreSpawn;
try {
  const detachedPlugin = join(root, "standalone plugin %", "codex-security");
  await cp(installedPlugin, detachedPlugin, { recursive: true });
  // Assert physical independence instead of merely changing the working directory.
  for (let ancestor = detachedPlugin; ; ancestor = dirname(ancestor)) {
    for (const dependency of ["node_modules", join("sdk", "typescript")]) {
      await assert.rejects(stat(join(ancestor, dependency)), {
        code: "ENOENT",
      });
    }
    if (ancestor === dirname(ancestor)) break;
  }
  for (const name of [
    "package-deep-codex.mjs",
    "package-rpc.mjs",
    "package-deep-spawn.mjs",
  ]) {
    await copyFile(new URL(name, import.meta.url), join(root, name));
  }
  const installedRequire = createRequire(join(installedRoot, "package.json"));
  await copyFile(
    installedRequire.resolve("smol-toml"),
    join(root, "package-toml.cjs"),
  );
  const executable = join(
    root,
    process.platform === "win32"
      ? "package-codex.exe"
      : "package-deep-codex.mjs",
  );
  if (process.platform === "win32") {
    await copyFile(process.execPath, executable);
    const { installFixtureSpawn } = await import(
      pathToFileURL(join(root, "package-deep-spawn.mjs")).href
    );
    restoreSpawn = installFixtureSpawn(executable);
  }
  await chmod(executable, 0o700);
  if (process.platform === "win32") {
    // The direct SDK engine launches its preflight from this process too.
    process.env.PACKAGE_DEEP_EXECUTABLE = executable;
    await import(pathToFileURL(join(root, "package-deep-spawn.mjs")).href);
  }

  const checks = await Promise.allSettled([
    runInstalledSdk(installedPlugin, executable).then(() =>
      console.log(
        `Validated installed SDK direct Deep Scan${retryMissingResult ? " and worker retry" : ""}.`,
      ),
    ),
    runInstalledSdk(installedPlugin, executable, true).then(() =>
      console.log(
        "Validated model-input recovery through the installed SDK direct engine.",
      ),
    ),
    runDetachedPlugin(detachedPlugin, executable).then(() =>
      console.log("Validated detached plugin restart and finalization."),
    ),
  ]);
  const failures = checks.flatMap((check) =>
    check.status === "rejected" ? [check.reason] : [],
  );
  if (failures.length > 0)
    throw new AggregateError(failures, "Deep Scan package checks failed.");
  console.log(
    "Validated installed SDK and detached plugin: real Deep processes, bound artifact tools, worker checkpoints, finding union, restart before finalization, and sealed results.",
  );
} catch (error) {
  for (const name of ["installed", "detached"]) {
    try {
      error.message += `\n${await readFile(join(root, name, "executions.jsonl"), "utf8")}`;
    } catch (readError) {
      if (readError.code !== "ENOENT") throw readError;
    }
  }
  throw error;
} finally {
  restoreSpawn?.();
  await rm(root, {
    recursive: true,
    force: true,
    maxRetries: 10,
    retryDelay: 100,
  });
}

async function fixture(name, pluginRoot, executable) {
  const directory = join(root, name);
  const target = join(directory, "target with spaces %");
  const home = join(directory, "home");
  await mkdir(target, { recursive: true });
  await mkdir(join(home, "codex-security"), { recursive: true });
  await writeFile(
    join(target, "fixture.py"),
    "print('synthetic package fixture')\n",
  );
  await writeFile(
    join(home, "codex-security", "config.toml"),
    "[deep_scan]\nworkers = 1\nsubagents = 0\nstop_after_no_new = 2\nmax_discovery_runs = 2\n",
  );
  const env = {
    ...packageEnvironment(home, ["PYTHON"]),
    CODEX_CLI_PATH: executable,
    CODEX_SECURITY_PLUGIN_ROOT: pluginRoot,
    CODEX_SECURITY_STATE_DIR: join(directory, "state"),
    CODEX_SECURITY_SCAN_ROOT: join(directory, "scans"),
    OPENAI_API_KEY: "synthetic-package-deep-key",
    ...(process.platform === "win32"
      ? {
          PACKAGE_DEEP_EXECUTABLE: executable,
          NODE_OPTIONS: `--import=${pathToFileURL(join(root, "package-deep-spawn.mjs")).href}`,
        }
      : {}),
    PACKAGE_DEEP_TRACE: join(directory, "executions.jsonl"),
  };
  env.PYTHON = await resolvePluginPython({
    environment: env,
    protectedRoot: target,
    homeDirectory: home,
  });
  return { directory, target, home, env, pluginRoot };
}

function metadata(f, owner) {
  return {
    "openai/threadId": owner,
    "codex/sandbox-state-meta": {
      permissionProfile: {
        type: "managed",
        file_system: {
          type: "restricted",
          entries: [
            {
              path: { type: "special", value: { kind: "root" } },
              access: "read",
            },
          ],
        },
        network: "restricted",
      },
      sandboxCwd: pathToFileURL(f.target).href,
    },
    "x-codex-turn-metadata": { model: "gpt-5.5", reasoning_effort: "high" },
  };
}

function server(f, env = f.env) {
  return startRpc(
    process.execPath,
    [join(f.pluginRoot, "mcp", "server.mjs"), "--stdio"],
    {
      cwd: f.target,
      env,
      requestTimeoutMs: packageSmokeTimeouts().commandTimeoutMs,
    },
  );
}

async function runDetachedPlugin(pluginRoot, executable) {
  const f = await fixture("detached", pluginRoot, executable);
  // Project the parent bindings as Codex does on MCP launch and restart.
  const mcp = JSON.parse(await readFile(join(pluginRoot, ".mcp.json"), "utf8"));
  for (const key of mcp.mcpServers["codex-security"].env_vars) {
    if (Object.hasOwn(staleTarget, key)) f.env[key] = staleTarget[key];
  }
  const owner = "package-detached-owner";
  f.env.PACKAGE_DEEP_HOLD = join(f.directory, "hold-second-worker");
  await writeFile(f.env.PACKAGE_DEEP_HOLD, "hold");
  let rpc = await server(f);
  let scanId;
  let scanDir;
  let partial;
  const handoffClaimToken = randomUUID();
  try {
    const opened = await rpc.call(
      "open_codex_security_workspace",
      {
        targetPath: f.target,
        scope: ".",
        mode: "deep",
      },
      metadata(f, owner),
    );
    const sessionId = opened.workspace.id;
    await rpc.call(
      "submit_codex_security_setup",
      {
        sessionId,
        targetPath: f.target,
        scope: ".",
        mode: "deep",
      },
      metadata(f, owner),
    );
    const started = await rpc.call(
      "start_codex_security_scan",
      { sessionId },
      metadata(f, owner),
    );
    ({ scanId, scanDir } = started.workspace.results);
    await rpc.call(
      "claim_codex_security_scan_handoff_delivery",
      {
        scanId,
        claimToken: handoffClaimToken,
      },
      metadata(f, owner),
    );
    await rpc.call(
      "attach_codex_security_scan_continuation_thread",
      {
        scanId,
        claimToken: handoffClaimToken,
        threadId: owner,
      },
      metadata(f, owner),
    );
    const pending = rpc
      .call(
        "start_codex_security_deep_scan",
        { scanId, handoffClaimToken },
        metadata(f, owner),
      )
      .catch((error) => error);
    const deadline = Date.now() + 30_000;
    while ((await readFile(f.env.PACKAGE_DEEP_HOLD, "utf8")) !== "held") {
      assert.ok(
        Date.now() < deadline,
        "Second worker did not reach the interruption boundary.",
      );
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    partial = (
      await workbench(f, [
        "get-deep-scan",
        "--scan-id",
        scanId,
        "--thread-id",
        owner,
      ])
    ).deepScan;
    assert.equal(
      partial.workers.filter(
        (worker) =>
          worker.kind === "discovery" && worker.status === "succeeded",
      ).length,
      1,
    );
    await rpc.close();
    await pending;
  } finally {
    await rpc.close();
  }
  await expireLease(f, scanDir, scanId, partial.coordinatorGeneration);
  await rm(f.env.PACKAGE_DEEP_HOLD);
  rpc = await server(f);
  try {
    const result = await rpc.call(
      "start_codex_security_deep_scan",
      { scanId, handoffClaimToken },
      metadata(f, owner),
    );
    await assertDraft(result.manifestPath);
    const recovered = (
      await workbench(f, [
        "get-deep-scan",
        "--scan-id",
        scanId,
        "--thread-id",
        owner,
      ])
    ).deepScan;
    assert.equal(
      recovered.coordinatorGeneration,
      partial.coordinatorGeneration + 1,
    );
    assert.equal(recovered.dispatchedCount, 2);
    const retained = partial.workers.find(
      (worker) => worker.status === "succeeded",
    );
    assert.equal(
      recovered.workers.find((worker) => worker.id === retained.id).status,
      "succeeded",
    );
  } finally {
    await rpc.close();
  }
  // Publication uses the saved aggregate after the recovered executor exits too.
  rpc = await server(f);
  try {
    await rpc.call(
      "complete_codex_security_scan",
      { scanId, handoffClaimToken },
      metadata(f, owner),
    );
    const completed = await rpc.call(
      "get_codex_security_completed_scan",
      { scanId, handoffClaimToken },
      metadata(f, owner),
    );
    assert.equal(completed.manifest.scan.id, scanId);
    assert.equal(completed.manifest.scan.status, "completed");
    assert.ok(completed.manifest.scan.artifacts.length);
  } finally {
    await rpc.close();
  }
  await assertExecutions(f, scanId);
}

async function expireLease(f, scanDir, scanId, generation) {
  // Simulate an expired owner lease without waiting for wall-clock expiry. Keep
  // the real stored workers/results and use the production recovery path.
  await rm(
    join(
      scanDir,
      "artifacts",
      "deep_discovery",
      `coordinator-heartbeat-${generation}.json`,
    ),
    { force: true },
  );
  await promisify(execFile)(
    f.env.PYTHON,
    [
      "-c",
      "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('UPDATE deep_scan_runs SET updated_at = ? WHERE scan_id = ?', ('2000-01-01T00:00:00Z',sys.argv[2])); c.commit()",
      join(f.env.CODEX_SECURITY_STATE_DIR, "workbench.sqlite3"),
      scanId,
    ],
    { env: f.env },
  );
}

async function workbench(f, args) {
  const { stdout } = await promisify(execFile)(
    f.env.PYTHON,
    [join(f.pluginRoot, "scripts", "workbench_db.py"), ...args],
    {
      env: f.env,
      cwd: f.target,
      maxBuffer: 4 * 1024 * 1024,
    },
  );
  return JSON.parse(stdout);
}

async function runInstalledSdk(pluginRoot, executable, changeInput = false) {
  const f = await fixture(
    changeInput ? "input-recovery" : "installed",
    pluginRoot,
    executable,
  );
  let configPath;
  if (changeInput) {
    f.env.PACKAGE_DEEP_CHANGE_INPUT = join(f.home, "instructions.md");
    await writeFile(f.env.PACKAGE_DEEP_CHANGE_INPUT, "Original input.");
    configPath = join(f.home, "selected-config.toml");
    await writeFile(
      configPath,
      `model_instructions_file = ${JSON.stringify(f.env.PACKAGE_DEEP_CHANGE_INPUT)}\n`,
    );
    f.env.CODEX_SECURITY_CONFIG_PATH = configPath;
  }
  if (retryMissingResult && !changeInput) {
    f.env.PACKAGE_DEEP_EMPTY_ONCE = join(
      f.directory,
      "missing-result-completion",
    );
  }
  const sdk = await import(
    pathToFileURL(join(installedRoot, "dist", "index.js")).href
  );
  const manifest = JSON.parse(
    await readFile(join(pluginRoot, ".codex-plugin", "plugin.json"), "utf8"),
  );
  const owner = "package-sdk-owner";
  f.env.PACKAGE_DEEP_PARENT_THREAD = owner;
  // Native MCP does not inherit the SDK's target environment bindings.
  const sdkEnvironment = { ...f.env, ...staleTarget };
  let scanId;
  const client = new sdk.CodexSecurity(
    {
      pythonPath: f.env.PYTHON,
      ...(changeInput && {
        codexOverrides: {
          model_instructions_file: f.env.PACKAGE_DEEP_CHANGE_INPUT,
        },
      }),
    },
    {
      environment: sdkEnvironment,
      prepareRuntime: async () => ({
        codexHome: f.home,
        configPath,
        deepScanConfigPath: join(f.home, "deep-scan-config.toml"),
        environment: sdkEnvironment,
        credentialsAvailable: true,
        plugin: {
          pluginRoot,
          marketplaceRoot: pluginRoot,
          installedRoot: pluginRoot,
          marketplaceName: "codex-security-sdk",
          name: manifest.name,
          version: manifest.version,
        },
      }),
      // The installed SDK runs the direct engine without a parent model turn.
      createCodex() {
        return {
          startThread() {
            return {
              id: null,
              async runStreamed() {
                assert.fail(
                  "The direct engine must not start a parent model turn.",
                );
              },
            };
          },
        };
      },
    },
  );
  try {
    const operation = client.run(f.target, {
      mode: "deep",
      onScanRegistered: (scan) => {
        scanId = scan.scanId;
      },
      auth: "api-key",
      workers: 1,
      subagents: 0,
      maxDiscoveryRuns: 2,
      stopAfterNoNew: 2,
      outputDir: join(f.directory, "output"),
    });
    if (changeInput) {
      await assert.rejects(operation, /model_instructions_file changed/);
      const parent = (await workbench(f, ["get-scan", "--scan-id", scanId]))
        .scan;
      assert.equal(parent.progress.status, "running");
      const query = [
        "get-deep-scan",
        "--scan-id",
        scanId,
        "--thread-id",
        owner,
      ];
      const paused = (await workbench(f, query)).deepScan;
      assert.equal(paused.status, "running");
      const accepted = paused.workers.filter(
        (worker) =>
          worker.kind === "discovery" && worker.status === "succeeded",
      );
      assert.equal(accepted.length, 1);
      const receipt = await readFile(accepted[0].resultManifestPath);
      await writeFile(f.env.PACKAGE_DEEP_CHANGE_INPUT, "Original input.");
      await expireLease(
        f,
        parent.scanDir,
        scanId,
        paused.coordinatorGeneration,
      );
      const rpc = await server(f);
      let target;
      try {
        const result = await rpc.call(
          "start_codex_security_deep_scan",
          { scanId },
          metadata(f, owner),
        );
        target = (await assertDraft(result.manifestPath)).scan.target;
      } finally {
        await rpc.close();
      }
      const completed = (await workbench(f, query)).deepScan;
      assert.equal(
        completed.workers.filter(
          (worker) =>
            worker.kind === "discovery" && worker.status === "succeeded",
        ).length,
        2,
      );
      assert.ok(
        completed.workers.some(
          (worker) =>
            worker.id === accepted[0].id && worker.status === "succeeded",
        ),
      );
      assert.deepEqual(await readFile(accepted[0].resultManifestPath), receipt);
      await assertExecutions(f, scanId, target, true);
      return;
    }
    const result = await operation;
    await assertExecutions(f, scanId, result.manifest.scan.target);
    assert.equal(result.threadId, owner);
    assert.equal(result.manifest.scan.status, "completed");
    assert.ok(result.manifest.scan.artifacts.length);
    assert.equal(result.manifest.scan.id, scanId);
    assert.deepEqual(result.findings.findings, []);
    assert.ok(
      (await readFile(join(f.directory, "output", "report.md"), "utf8"))
        .length > 0,
    );
  } finally {
    await client.close();
  }
}

async function assertDraft(path) {
  const document = JSON.parse(await readFile(path, "utf8"));
  const findings = JSON.parse(
    await readFile(join(dirname(path), "findings.json"), "utf8"),
  );
  assert.deepEqual(findings.findings, []);
  assert.ok(document.scan.target);
  return document;
}

async function readExecutions(f) {
  try {
    return (await readFile(f.env.PACKAGE_DEEP_TRACE, "utf8"))
      .trim()
      .split("\n")
      .filter(Boolean)
      .map(JSON.parse);
  } catch (error) {
    if (error.code === "ENOENT") return [];
    throw error;
  }
}

async function assertExecutions(f, scanId, target, resumedInMcp = false) {
  const expectedTarget = target
    ? {
        kind: "directory_snapshot",
        targetId: target.targetId,
        displayName: target.displayName,
        snapshotDigest: target.snapshotDigest,
      }
    : {};
  const executions = await readExecutions(f);
  for (const execution of executions) {
    assert.equal(
      await realpath(execution.python),
      await realpath(f.env.PYTHON),
    );
  }
  const workers = executions.filter((entry) => entry.phase === "worker");

  const incomplete = f.env.PACKAGE_DEEP_EMPTY_ONCE ? 1 : 0;
  assert.equal(workers.length, 2 + incomplete);
  assert.equal(workers.filter((entry) => !entry.complete).length, incomplete);
  assert.equal(workers.filter((entry) => entry.resumed).length, incomplete);
  assert.equal(
    executions.filter((entry) => entry.phase === "preflight").length,
    3 + incomplete,
  );
  for (const [index, execution] of workers.entries()) {
    assert.deepEqual(
      execution.target,
      resumedInMcp && index > 0 ? {} : expectedTarget,
    );
    assert.equal(execution.scanId, scanId);
    assert.equal(execution.home, f.home);
    assert.equal(execution.hasApiKey, true);
    assert.equal(
      execution.args[execution.args.indexOf("--model") + 1],
      "gpt-5.5",
    );
    assert.ok(execution.args.includes('approval_policy="never"'));
  }
}
