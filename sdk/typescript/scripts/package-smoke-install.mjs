import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile, stat } from "node:fs/promises";
import { join } from "node:path";
import { packageSmokeTimeouts } from "./package-smoke-timeouts.mjs";

const { commandTimeoutMs } = packageSmokeTimeouts();

export function runSmokeCommand(
  command,
  args,
  { capture = false, timeout = commandTimeoutMs, ...options },
) {
  try {
    return execFileSync(command, args, {
      encoding: "utf8",
      stdio: capture ? "pipe" : "inherit",
      timeout,
      killSignal: "SIGKILL",
      windowsHide: true,
      ...options,
    });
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
  const shim = join(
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
  function cli(argument) {
    const options = { cwd, env, capture: true };
    return process.platform === "win32"
      ? runSmokeCommand(
          comSpec,
          ["/d", "/s", "/c", `""${shim}" ${argument}"`],
          { ...options, windowsVerbatimArguments: true },
        )
      : runSmokeCommand(shim, [argument], options);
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
  const initialized = runSmokeCommand(
    windowsLauncher ? comSpec : launcher,
    windowsLauncher
      ? ["/d", "/s", "/c", "call", `${launcher}.cmd`, ...server.args]
      : server.args,
    {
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
