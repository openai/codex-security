import { fixturePython } from "./support/python.ts";
import { assertNoError } from "./assertions.ts";
import { WORKBENCH_PYTHON } from "../src/server/workbench-process.ts";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import path from "node:path";

import { applicationRoot, buildServer } from "./build-server.ts";
import { startRpcServer } from "./support/rpc-server.ts";

const fixtureRoot = await temporaryDirectory("workbench-state-λ-", true);
const targetPath = path.join(fixtureRoot, "target");
const serverPath = path.join(fixtureRoot, "server.cjs");
const pluginRoot = path.resolve(applicationRoot, "..");
const script = path.join(pluginRoot, "scripts/workbench_db.py");
const codexHome = path.join(fixtureRoot, "home");
const defaultState = path.join(codexHome, "state/plugins/codex-security");
const environment = {
  ...process.env,
  CODEX_HOME: codexHome,
  CODEX_SECURITY_PLUGIN_ROOT: pluginRoot,
  CODEX_SECURITY_SCAN_ROOT: undefined,
  CODEX_SECURITY_STATE_DIR: undefined,
  CODEX_SECURITY_PYTHON_COMMAND: fixturePython,
  PYTHONIOENCODING: "utf-8",
};

function runWorkbench(args: string[], env: NodeJS.ProcessEnv, framed = false) {
  return spawnSync(
    fixturePython,
    framed ? ["-c", WORKBENCH_PYTHON, script] : [script, ...args],
    {
      env,
      encoding: "utf8",
      input: framed ? `${JSON.stringify(args)}\n` : undefined,
    },
  );
}

async function openWorkspace(env: NodeJS.ProcessEnv) {
  const server = startRpcServer({
    command: process.execPath,
    args: [serverPath, "--stdio"],
    env,
  });
  try {
    await server.initialize("workbench-state-test");
    return await server.callTool(2, {
      name: "open_codex_security_workspace",
      arguments: { targetPath, scope: ".", mode: "standard" },
      _meta: { "openai/threadId": "workbench-state-thread" },
    });
  } finally {
    await server.stop();
  }
}

try {
  await buildServer(serverPath);
  await mkdir(targetPath);
  await writeFile(path.join(targetPath, "fixture.py"), "print('fixture')\n");

  assertNoError(await openWorkspace(environment));
  assert.equal(
    (await stat(path.join(defaultState, "workbench.sqlite3"))).isFile(),
    true,
  );

  // A file in place of the state directory fails regardless of process privileges.
  await rm(defaultState, { recursive: true });
  await writeFile(defaultState, "occupied state path\n");
  const direct = runWorkbench(["database-info"], environment);
  assert.equal(direct.status, 1);
  const diagnostic = direct.stderr.trim().split("\n").at(-1)!;
  assert.match(diagnostic, /FileExistsError/);
  assert.match(diagnostic, /workbench-state-λ/);
  const failure = await openWorkspace({
    ...environment,
    PYTHONIOENCODING: "utf-16-le",
  });
  assert.equal(failure.error, undefined);
  assert.equal(failure.result.isError, true);
  assert.ok(
    failure.result.content.some((item: { text?: string }) =>
      item.text?.includes(diagnostic),
    ),
  );

  const explicitState = path.join(fixtureRoot, "explicit-state");
  const explicitEnvironment = {
    ...environment,
    CODEX_SECURITY_STATE_DIR: explicitState,
  };
  assertNoError(
    await openWorkspace({
      ...explicitEnvironment,
      PYTHONIOENCODING: "utf-8-sig",
    }),
  );
  assert.equal(
    (await stat(path.join(explicitState, "workbench.sqlite3"))).isFile(),
    true,
  );
  assert.equal(await readFile(defaultState, "utf8"), "occupied state path\n");

  const inspectSetup = [
    "inspect-setup",
    "--target-path",
    targetPath,
    "--mode",
    "standard",
    "--scope=.",
  ];
  const inspection = runWorkbench(
    inspectSetup,
    { ...explicitEnvironment, PYTHONPROFILEIMPORTTIME: "1" },
    true,
  );
  assert.equal(inspection.status, 0, inspection.stderr);
  assert.equal(JSON.parse(inspection.stdout).target.targetPath, targetPath);
  assert.doesNotMatch(
    inspection.stderr,
    /\b(?:workbench_db|finalize_scan_contract)\s*$/mu,
  );

  for (const args of [
    inspectSetup,
    ["inspect-target", "--help"],
    [...inspectSetup, "--unknown"],
    ["--help"],
    ["resolve-scan-root"],
    ["inspect-target", "--target-path", path.join(fixtureRoot, "missing")],
  ]) {
    const env = {
      ...explicitEnvironment,
      PYTHONSAFEPATH: "1",
    };
    const direct = runWorkbench(args, env);
    const wrapped = runWorkbench(args, env, true);
    assert.deepEqual(
      [wrapped.status, wrapped.stdout, wrapped.stderr],
      [direct.status, direct.stdout, direct.stderr],
    );
  }
} finally {
  await rm(fixtureRoot, { recursive: true, force: true });
}
