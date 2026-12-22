import {
  installedPlugin as pluginRoot,
  helpersPath,
  workbenchPath as script,
} from "./support/commands.ts";
import { assertNoError } from "./assertions.ts";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdir,
  readFile,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import path from "node:path";

import { buildServer } from "./build-server.ts";
import { startRpcServer } from "./support/rpc-server.ts";

const fixtureRoot = await temporaryDirectory("workbench-state-λ-", true);
const targetPath = path.join(fixtureRoot, "target");
const serverPath = path.join(fixtureRoot, "server.cjs");
const codexHome = path.join(fixtureRoot, "home");
const defaultState = path.join(codexHome, "state/plugins/codex-security");
const environment = {
  ...process.env,
  CODEX_HOME: codexHome,
  CODEX_SECURITY_PLUGIN_ROOT: pluginRoot,
  CODEX_SECURITY_SCAN_ROOT: undefined,
  CODEX_SECURITY_STATE_DIR: undefined,
};

function runWorkbench(args: string[], env: NodeJS.ProcessEnv, framed = false) {
  return spawnSync(
    process.execPath,
    [
      "--disable-warning=ExperimentalWarning",
      ...(framed ? [helpersPath, "workbench-cli"] : [script, ...args]),
    ],
    {
      env,
      encoding: "utf8",
      input: framed
        ? `${JSON.stringify({ stateDirectory: env.CODEX_SECURITY_STATE_DIR, args })}\n`
        : undefined,
    },
  );
}

async function assertDatabase(root: string) {
  assert.ok((await stat(path.join(root, "workbench.sqlite3"))).isFile());
}

async function callTool(
  launch: Parameters<typeof startRpcServer>[0],
  name: string,
  args = {},
) {
  const server = startRpcServer(launch);
  try {
    await server.initialize("workbench-state-test");
    return await server.callTool(2, {
      name,
      arguments: { targetPath, ...args },
      _meta: { "openai/threadId": "workbench-state-thread" },
    });
  } finally {
    await server.stop();
  }
}

function openWorkspace(env: NodeJS.ProcessEnv) {
  return callTool(
    { command: process.execPath, args: [serverPath, "--stdio"], env },
    "open_codex_security_workspace",
    { scope: ".", mode: "standard" },
  );
}

try {
  await buildServer(serverPath);
  await mkdir(targetPath);
  await writeFile(
    path.join(targetPath, "fixture.ts"),
    "console.log('fixture')\n",
  );

  assertNoError(await openWorkspace(environment));
  await assertDatabase(defaultState);

  if (process.platform === "linux") {
    // Node decodes a raw FF byte as U+FFFD. The two paths are distinct.
    const sibling = path.join(fixtureRoot, "state-\ufffd");
    await symlink(process.execPath, path.join(fixtureRoot, "node"));
    await symlink(script, path.join(fixtureRoot, "workbench.mjs"));
    const raw = spawnSync(
      "/bin/sh",
      [
        "-c",
        String.raw`export CODEX_SECURITY_STATE_DIR="$PWD/state-$(printf '\377')"
exec ./node ./workbench.mjs database-info`,
      ],
      { cwd: fixtureRoot, env: environment, encoding: "utf8" },
    );
    assert.equal(raw.status, 1, raw.stderr);
    assert.match(raw.stderr, /Unicode|UTF-8/);
    await assert.rejects(stat(sibling), { code: "ENOENT" });

    const { result } = await callTool(
      {
        command: "/bin/sh",
        args: [
          "-c",
          String.raw`export CODEX_SECURITY_SCAN_ROOT="$PWD/state-$(printf '\377')"
exec ./node ./server.cjs --stdio`,
        ],
        cwd: fixtureRoot,
        env: environment,
      },
      "start_codex_security_standard_scan",
    );
    assert.equal(result.isError, true);
    assert.match(result.content[0].text, /scan artifact root.*UTF-8/);
    await assert.rejects(stat(sibling), { code: "ENOENT" });

    const literal = runWorkbench(["database-info"], {
      ...environment,
      CODEX_SECURITY_STATE_DIR: sibling,
    });
    assert.equal(literal.status, 0, literal.stderr);
    await assertDatabase(sibling);
  }

  if (process.platform !== "win32") {
    // Resolve linked roots before the first write, even when the link is
    // above a missing suffix. Looking up a scan root must stay read-only.
    const alias = path.join(fixtureRoot, "alias");
    const destination = path.join(fixtureRoot, "missing", "storage");
    await symlink("relative-link/", alias);
    await symlink(destination, path.join(fixtureRoot, "relative-link"));
    const linked = { ...environment, CODEX_HOME: alias };
    const result = runWorkbench(
      ["resolve-scan-root", "--scan-root", alias],
      linked,
    );
    assert.equal(result.status, 0, result.stderr);
    assert.equal(JSON.parse(result.stdout).scanRoot, destination);
    await assert.rejects(stat(destination), { code: "ENOENT" });
    assertNoError(await openWorkspace(linked));
    const state = path.join(destination, "state/plugins/codex-security");
    await assertDatabase(state);
    assert.equal((await stat(destination)).mode & 0o777, 0o700);
  }

  // A file in place of the state directory fails regardless of process privileges.
  await rm(defaultState, { recursive: true });
  await writeFile(defaultState, "occupied state path\n");
  const direct = runWorkbench(["database-info"], environment);
  assert.equal(direct.status, 1);
  const diagnostic = direct.stderr.trim();
  assert.match(diagnostic, /EEXIST|already exists|directory/i);
  assert.match(diagnostic, /workbench-state-λ/);
  const failure = await openWorkspace(environment);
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
  assertNoError(await openWorkspace(explicitEnvironment));
  await assertDatabase(explicitState);
  assert.equal(await readFile(defaultState, "utf8"), "occupied state path\n");

  const inspectSetup = [
    "inspect-setup",
    "--target-path",
    targetPath,
    "--mode",
    "standard",
    "--scope=.",
  ];
  const inspection = runWorkbench(inspectSetup, explicitEnvironment, true);
  assert.equal(inspection.status, 0, inspection.stderr);
  assert.equal(JSON.parse(inspection.stdout).target.targetPath, targetPath);
  assert.equal(inspection.stderr, "");

  for (const args of [
    inspectSetup,
    ["inspect-target", "--help"],
    [...inspectSetup, "--unknown"],
    ["--help"],
    ["resolve-scan-root"],
    ["inspect-target", "--target-path", path.join(fixtureRoot, "missing")],
  ]) {
    const direct = runWorkbench(args, explicitEnvironment);
    const wrapped = runWorkbench(args, explicitEnvironment, true);
    assert.deepEqual(
      [wrapped.status, wrapped.stdout, wrapped.stderr],
      [direct.status, direct.stdout, direct.stderr],
    );
  }
} finally {
  await rm(fixtureRoot, { recursive: true, force: true });
}
