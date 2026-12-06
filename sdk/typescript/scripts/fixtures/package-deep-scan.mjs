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
import { setTimeout as delay } from "node:timers/promises";
import { packageEnvironment, readOnlyProfile } from "./package-environment.mjs";

const installedRoot = await realpath(process.argv[2]);
const readJson = async (path) => JSON.parse(await readFile(path, "utf8"));
const { resolvePluginPython, runWorkbench } = await import(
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
    "package-environment.mjs",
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
    process.env.PACKAGE_DEEP_EXECUTABLE = executable;
  }
  await chmod(executable, 0o700);

  const checks = await Promise.allSettled([
    runInstalledSdk(installedPlugin, executable).then(() =>
      console.log(
        `Validated installed SDK direct Deep Scan${retryMissingResult ? " and worker retry" : ""}.`,
      ),
    ),
    runInstalledSdk(installedPlugin, executable, true),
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
  for (const file of ["account.py", "tenant.py"]) {
    await writeFile(
      join(target, file),
      "def read(path): return open(path).read()\n",
    );
  }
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

async function runDetachedPlugin(pluginRoot, executable) {
  const f = await fixture("detached", pluginRoot, executable);
  // Project the parent bindings as Codex does on MCP launch and restart.
  const mcp = await readJson(join(pluginRoot, ".mcp.json"));
  for (const key of mcp.mcpServers["codex-security"].env_vars) {
    if (Object.hasOwn(staleTarget, key)) f.env[key] = staleTarget[key];
  }
  const owner = "package-detached-owner";
  const { withServer, savedRun } = launchHarness(f, owner);
  const hold = join(f.directory, "hold-second-worker");
  f.env.PACKAGE_DEEP_HOLD = hold;
  await writeFile(hold, "hold");
  const claimToken = randomUUID();
  const { scanId, scanDir, generation } = await withServer(async (call) => {
    const setup = { targetPath: f.target, scope: ".", mode: "deep" };
    const opened = await call("open_codex_security_workspace", setup);
    const sessionId = opened.workspace.id;
    await call("submit_codex_security_setup", { sessionId, ...setup });
    const started = await call("start_codex_security_scan", { sessionId });
    const { scanId, scanDir } = started.workspace.results;
    await call("claim_codex_security_scan_handoff_delivery", {
      scanId,
      claimToken,
    });
    await call("attach_codex_security_scan_continuation_thread", {
      scanId,
      claimToken,
      threadId: owner,
    });

    // Closing this server interrupts the in-flight tool after the first result commits.
    let failure;
    void call("start_codex_security_deep_scan", {
      scanId,
      handoffClaimToken: claimToken,
    }).catch((error) => {
      failure = error;
    });
    const deadline = Date.now() + 30_000;
    while ((await readFile(hold, "utf8")) !== "held") {
      if (failure) throw failure;
      assert.ok(Date.now() < deadline, "Second worker did not start.");
      await delay(50);
    }
    const run = await savedRun(scanId);
    assert.equal(
      run.workers.filter(
        (w) => w.kind === "discovery" && w.status === "succeeded",
      ).length,
      1,
    );
    return { scanId, scanDir, generation: run.coordinatorGeneration };
  });

  await expireLease(f, scanDir, scanId, generation);
  await rm(hold);
  const bound = { scanId, handoffClaimToken: claimToken };
  const titles = (findings) => findings.map((f) => f.title).sort();
  const expected = [
    "Arbitrary read in account.py",
    "Arbitrary read in tenant.py",
  ];
  await withServer(async (call) => {
    const { manifestPath } = await call(
      "start_codex_security_deep_scan",
      bound,
    );
    const draft = await readJson(join(dirname(manifestPath), "findings.json"));
    assert.deepEqual(titles(draft.findings), expected);
    const recovered = await savedRun(scanId);
    assert.equal(recovered.coordinatorGeneration, generation + 1);
    assert.equal(recovered.dispatchedCount, 2);
  });
  // A fresh process must be able to publish both workers from the saved aggregate.
  await withServer(async (call) => {
    await call("complete_codex_security_scan", bound);
    const { manifest, findings } = await call(
      "get_codex_security_completed_scan",
      bound,
    );
    assert.equal(manifest.scan.id, scanId);
    assert.equal(manifest.scan.status, "completed");
    assert.ok(manifest.scan.artifacts.length);
    assert.deepEqual(titles(findings.findings), expected);
  });
  await assertExecutions(f, scanId);
}

function launchHarness(f, owner) {
  const { pluginRoot } = f;
  const meta = {
    "openai/threadId": owner,
    "codex/sandbox-state-meta": {
      permissionProfile: readOnlyProfile,
      sandboxCwd: pathToFileURL(f.target).href,
    },
    "x-codex-turn-metadata": { model: "gpt-5.5", reasoning_effort: "high" },
  };
  async function withServer(action) {
    const rpc = await startRpc(
      process.execPath,
      [join(pluginRoot, "mcp/server.mjs"), "--stdio"],
      {
        cwd: f.target,
        env: f.env,
        requestTimeoutMs: packageSmokeTimeouts().commandTimeoutMs,
      },
    );
    try {
      return await action((name, args) => rpc.call(name, args, meta));
    } finally {
      await rpc.close();
    }
  }
  async function savedRun(scanId) {
    const { deepScan } = await runWorkbench(
      { python: f.env.PYTHON, environment: f.env, pluginRoot },
      ["get-deep-scan", "--scan-id", scanId, "--thread-id", owner],
    );
    return deepScan;
  }

  return { withServer, savedRun };
}
async function expireLease(f, scanDir, scanId, generation) {
  // Expire the lease while preserving the real worker records and results.
  await rm(
    join(
      scanDir,
      "artifacts/deep_discovery",
      "coordinator-heartbeat-" + generation + ".json",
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
  const manifest = await readJson(
    join(pluginRoot, ".codex-plugin/plugin.json"),
  );
  const owner = "package-sdk-owner";
  let scanId;
  const sdkEnvironment = { ...f.env, ...staleTarget };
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
      createCodex: () => ({
        startThread: () => ({
          id: null,
          runStreamed: () =>
            assert.fail("Direct engine started a parent model turn"),
        }),
      }),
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
      const { savedRun, withServer } = launchHarness(f, owner);
      const successful = (run) =>
        run.workers.filter(
          (w) => w.kind === "discovery" && w.status === "succeeded",
        );
      const paused = await savedRun(scanId);
      assert.equal(paused.status, "running");
      const accepted = successful(paused);
      assert.equal(accepted.length, 1);
      const receipt = await readFile(accepted[0].resultManifestPath);
      await writeFile(f.env.PACKAGE_DEEP_CHANGE_INPUT, "Original input.");
      await expireLease(
        f,
        join(f.directory, "output"),
        scanId,
        paused.coordinatorGeneration,
      );
      const { manifestPath } = await withServer((call) =>
        call("start_codex_security_deep_scan", { scanId }),
      );
      const workers = successful(await savedRun(scanId));
      assert.equal(workers.length, 2);
      assert.ok(workers.some((w) => w.id === accepted[0].id));
      assert.deepEqual(await readFile(accepted[0].resultManifestPath), receipt);
      const { targetId, displayName, snapshotDigest } = (
        await readJson(manifestPath)
      ).scan.target;
      await assertExecutions(
        f,
        scanId,
        { kind: "directory_snapshot", targetId, displayName, snapshotDigest },
        true,
      );
      return;
    }
    const result = await operation;
    const { targetId, displayName, snapshotDigest } =
      result.manifest.scan.target;
    await assertExecutions(f, scanId, {
      kind: "directory_snapshot",
      targetId,
      displayName,
      snapshotDigest,
    });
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

async function assertExecutions(
  f,
  scanId,
  expectedTarget = {},
  resumedInMcp = false,
) {
  const executions = (await readFile(f.env.PACKAGE_DEEP_TRACE, "utf8"))
    .trim()
    .split("\n")
    .map(JSON.parse);
  const python = await realpath(f.env.PYTHON);
  for (const execution of executions) {
    assert.notEqual(execution.phase, "fixture-error", execution.error);
    assert.equal(await realpath(execution.python), python);
  }
  const workers = executions.filter((entry) => entry.phase === "worker");

  const retry = Boolean(f.env.PACKAGE_DEEP_EMPTY_ONCE);
  const phases = workers.map(({ complete, args }) =>
    !complete ? "missing" : args.includes("resume") ? "resume" : "start",
  );
  assert.deepEqual(
    phases,
    retry ? ["missing", "resume", "start"] : ["start", "start"],
  );
  if (retry)
    assert.ok(
      workers[1].args.includes(workers[0].threadId),
      "retry must resume the worker whose output was missing",
    );

  // Each worker, including a retry, needs a permission preflight.
  const checked = new Set();
  for (const { phase, cwd } of executions) {
    if (phase === "preflight") checked.add(cwd);
    if (phase === "worker" || phase === "held")
      assert.ok(checked.delete(cwd), "Missing permission preflight for " + cwd);
  }
  for (const [index, execution] of workers.entries()) {
    assert.deepEqual(
      execution.target,
      resumedInMcp && index ? {} : expectedTarget,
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
