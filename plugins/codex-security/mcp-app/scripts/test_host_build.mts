import { temporaryDirectory } from "../tests/support/temporary-directories.ts";
import { readJson } from "../tests/support/json.ts";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { buffer } from "node:stream/consumers";
import { copyFile, mkdir, readdir, readFile, rm } from "node:fs/promises";
import { dirname, join, relative, resolve, sep } from "node:path";
import test from "node:test";

const plugin = resolve(import.meta.dirname, "../..");

function runNode(
  args: string[],
  options: import("node:child_process").ExecFileSyncOptions = {},
) {
  return execFileSync(process.execPath, args, {
    cwd: plugin,
    stdio: "inherit",
    ...options,
  });
}

test("builds and loads the standalone plugin from source", async (t) => {
  const output = await temporaryDirectory("codex-security-host-build-");
  const mcp = join(output, "mcp");
  t.after(() => rm(output, { recursive: true, force: true }));

  runNode(["mcp-app/scripts/build_mcp_app.mjs", "--output", mcp]);

  const contract = await readJson(plugin, "plugin-files.json");
  const actual = (await readdir(mcp, { recursive: true, withFileTypes: true }))
    .filter((entry) => entry.isFile())
    .map((entry) =>
      relative(output, join(entry.parentPath, entry.name)).split(sep).join("/"),
    );
  const expected = contract.shippedExact.filter((path: string) =>
    path.startsWith("mcp/"),
  );
  assert.deepEqual(actual.sort(), expected.sort());

  const windows = process.platform === "win32";
  const launcher = `launch_codex_security_mcp${windows ? ".cmd" : ""}`;
  await mkdir(join(output, "scripts"));
  await copyFile(
    join(plugin, "scripts", launcher),
    join(output, "scripts", launcher),
  );
  const helperArgs = [
    "--helper",
    "resolve-security-md",
    "--repo",
    ".",
    "--list",
  ];
  const launcherOutput = execFileSync(
    windows ? (process.env.ComSpec ?? "cmd.exe") : "sh",
    windows
      ? ["/d", "/s", "/c", `scripts\\${launcher} ${helperArgs.join(" ")}`]
      : [`scripts/${launcher}`, ...helperArgs],
    {
      cwd: output,
      encoding: "utf8",
      env: { ...process.env, CODEX_MCP_NODE_PATH: process.execPath },
    },
  );
  assert.equal(launcherOutput, "[]\n");

  for (const file of contract.shippedExact.filter(
    (file: string) => !file.startsWith("mcp/"),
  )) {
    await mkdir(dirname(join(output, file)), { recursive: true });
    await copyFile(join(plugin, file), join(output, file));
  }
  const env = {
    ...process.env,
    NODE_TEST_CONTEXT: undefined,
    CODEX_SECURITY_TEST_PLUGIN_ROOT: output,
  };
  const example = join(output, "examples", "completed-scan");
  const child = spawn(
    process.execPath,
    [
      join(mcp, "helpers.mjs"),
      "finalize-scan-contract",
      "--scan-dir",
      example,
      "--schema-dir",
      join(output, "schemas"),
      "--export-format",
      "json",
      "--saved-deferred-count",
      "1",
    ],
    { cwd: output, env },
  );
  // The caller only consumes the artifact, even when a warning is emitted.
  child.stderr.destroy();
  const [exported, [status]] = await Promise.all([
    buffer(child.stdout),
    once(child, "close"),
  ]);
  assert.equal(status, 0);
  assert.deepEqual(exported, await readFile(join(example, "findings.json")));
  runNode(
    [
      "--experimental-strip-types",
      "--test",
      "mcp-app/tests/test_plugin_integrity.ts",
    ],
    { env },
  );
  if (windows) {
    runNode(
      [
        "--experimental-strip-types",
        "--test",
        "--test-name-pattern=^Deep worker runtime settings at the child-process boundary$",
        "mcp-app/tests/test_deep_scan_executor.ts",
      ],
      { env },
    );
  }
});
