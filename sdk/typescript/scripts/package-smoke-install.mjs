import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { packageSmokeTimeouts } from "./package-smoke-timeouts.mjs";

const { commandTimeoutMs } = packageSmokeTimeouts();

export function runSmokeCommand(
  command,
  args,
  { capture = false, timeout = commandTimeoutMs, batch, ...options },
) {
  try {
    const settings = {
      encoding: "utf8",
      stdio: capture ? "pipe" : "inherit",
      timeout,
      killSignal: "SIGKILL",
      windowsHide: true,
      ...options,
    };
    if (batch) {
      // Expand the quoted path exactly once. CALL would expand it again.
      return execFileSync(
        batch.comSpec,
        [
          "/d",
          "/v:off",
          "/s",
          "/c",
          `""%CODEX_SECURITY_SMOKE_LAUNCHER%" ${batch.argument}"`,
        ],
        {
          ...settings,
          env: { ...settings.env, CODEX_SECURITY_SMOKE_LAUNCHER: command },
          windowsVerbatimArguments: true,
        },
      );
    }
    return execFileSync(command, args, settings);
  } catch (error) {
    if (error.code !== "ETIMEDOUT") throw error;
    throw new Error(
      `Package smoke command timed out after ${timeout} ms: ${command}.`,
      { cause: error },
    );
  }
}

export async function verifyInstalledCli(
  name,
  version,
  { cwd, env, comSpec = env.ComSpec ?? "cmd.exe" },
) {
  const shim = resolve(
    cwd,
    "node_modules",
    ".bin",
    process.platform === "win32" ? `${name}.cmd` : name,
  );
  assert.equal(
    (await stat(shim)).isFile(),
    true,
    `npm must create the published ${name} executable shim.`,
  );
  if (
    process.platform === "win32" &&
    /[&^]/u.test(shim) &&
    /^SET dp0=%~dp0$/imu.test(await readFile(shim, "utf8"))
  ) {
    throw new Error(
      "npm's Windows CLI shim expands its directory without quotes. Set TEMP to a path without '&' or '^' and rerun the package smoke test.",
    );
  }
  function cli(argument) {
    return runSmokeCommand(shim, [argument], {
      cwd,
      env,
      capture: true,
      batch: process.platform === "win32" ? { comSpec, argument } : undefined,
    });
  }
  assert.equal(cli("--version").trim(), version);
  const help = cli("--help");
  assert.match(help, /Usage: codex-security\b/u);
  return help;
}

export async function installedMcpServer(pluginRoot) {
  const configuration = JSON.parse(
    await readFile(join(pluginRoot, ".mcp.json"), "utf8"),
  );
  return configuration.mcpServers["codex-security"];
}

export function assertInstalledScript(server) {
  assert.equal(server.command, "./scripts/launch_codex_security_mcp");
  assert.deepEqual(server.args, ["--stdio"]);
}

export function verifyInstalledServer(
  pluginRoot,
  server,
  { env, comSpec = env.ComSpec ?? "cmd.exe" },
) {
  const launcher =
    server.command === "node"
      ? process.execPath
      : join(pluginRoot, server.command);
  const windowsLauncher =
    process.platform === "win32" && server.command !== "node";
  if (windowsLauncher) assertInstalledScript(server);
  const initialized = runSmokeCommand(
    windowsLauncher ? `${launcher}.cmd` : launcher,
    server.args,
    {
      batch: windowsLauncher ? { comSpec, argument: "--stdio" } : undefined,
      env,
      cwd: pluginRoot,
      capture: true,
      input: `${JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: {
            name: "codex-security-package-smoke",
            version: "0.1.0",
          },
        },
      })}\n`,
    },
  );
  const response = JSON.parse(initialized.trim());
  assert.equal(response.id, 1);
  assert.equal(response.result.serverInfo.name, "codex-security");
}
