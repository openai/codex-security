import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isMain } from "./is-main.mjs";
import { resolveNpm } from "./package-smoke-npm.mjs";
import { packageSmokeTimeouts } from "./package-smoke-timeouts.mjs";

const packageName = "@openai/codex-security";
const { commandTimeoutMs, installTimeoutMs } = packageSmokeTimeouts();

// The nested worker has an empty PATH and may not inherit ComSpec.
function commandInterpreter(environment) {
  return (
    environment.ComSpec ??
    process.env.ComSpec ??
    join(process.env.SystemRoot ?? "C:\\Windows", "System32", "cmd.exe")
  );
}

export { run as runSmokeCommand };

function run(command, args, { capture, batch, ...options } = {}) {
  if (process.platform === "win32" && batch) {
    // Expand the quoted path once. CALL would expand it a second time.
    options.env = {
      ...options.env,
      CODEX_SECURITY_SMOKE_LAUNCHER: command + ".cmd",
    };
    options.windowsVerbatimArguments = true;
    command = commandInterpreter(options.env);
    args = [
      "/d",
      "/v:off",
      "/s",
      "/c",
      `""%CODEX_SECURITY_SMOKE_LAUNCHER%" ${batch}"`,
    ];
  }
  return execFileSync(command, args, {
    encoding: "utf8",
    stdio: capture ? "pipe" : "inherit",
    timeout: commandTimeoutMs,
    killSignal: "SIGKILL",
    windowsHide: true,
    ...options,
  });
}

export async function verifyInstalledCli(consumer, env, name, version) {
  const bin = join(consumer, "node_modules", ".bin", name);
  if (
    process.platform === "win32" &&
    /[&^]/u.test(bin) &&
    /^SET dp0=%~dp0$/imu.test(await readFile(bin + ".cmd", "utf8"))
  ) {
    throw new Error(
      "npm's Windows CLI shim expands its directory without quotes. Set TEMP to a path without '&' or '^' and rerun the package smoke test.",
    );
  }
  const cli = (argument) =>
    run(bin, [argument], {
      cwd: consumer,
      env,
      capture: true,
      batch: argument,
    });
  assert.equal(cli("--version").trim(), version);
  const help = cli("--help");
  assert.match(help, /Usage: codex-security\b/u);
  return help;
}

/**
 * @param {string} consumer
 * @param {NodeJS.ProcessEnv} environment
 * @param {string} expectedVersion
 */
export async function verifyInstalledPackage(
  consumer,
  environment,
  expectedVersion = "latest",
) {
  const installedRoot = join(
    consumer,
    "node_modules",
    ...packageName.split("/"),
  );
  const manifest = JSON.parse(
    await readFile(join(installedRoot, "package.json"), "utf8"),
  );
  assert.equal(manifest.name, packageName);
  if (expectedVersion !== "latest") {
    assert.equal(manifest.version, expectedVersion);
  }
  console.log(
    `Checking ${packageName}@${manifest.version} on ${process.platform}/${process.arch}, Node ${process.version}.`,
  );
  const options = { cwd: consumer, env: environment, capture: true };
  await verifyInstalledCli(
    consumer,
    environment,
    "codex-security",
    manifest.version,
  );

  // Resolve the public entrypoint from the consumer, without importing checkout code.
  const codex = JSON.parse(
    run(
      process.execPath,
      [
        "--input-type=module",
        "--eval",
        `
    import assert from "node:assert/strict";
    import { CodexSecurity, resolveCodexCommand } from "${packageName}";
    const client = new CodexSecurity();
    assert.equal(typeof client.run, "function");
    await client.close();
    console.log(JSON.stringify(resolveCodexCommand({})));
  `,
      ],
      options,
    ),
  );
  assert.match(run(codex.command, ["--version"], options), /^codex-cli\s+\d/u);

  const pluginRoot = join(installedRoot, "_bundled_plugin");
  await verifyInstalledPlugin(pluginRoot, environment);
  console.log(
    `Validated published ${packageName}@${manifest.version}: npm CLI shim, public SDK, bundled Codex, and plugin initialization.`,
  );
}

export async function installedMcpServer(pluginRoot) {
  const configuration = JSON.parse(
    await readFile(join(pluginRoot, ".mcp.json"), "utf8"),
  );
  return configuration.mcpServers["codex-security"];
}

export function assertScriptLauncher(server) {
  assert.equal(server.command, "./scripts/launch_codex_security_mcp");
  assert.deepEqual(server.args, ["--stdio"]);
}

export async function verifyInstalledPlugin(
  pluginRoot,
  environment,
  server = undefined,
) {
  server ??= await installedMcpServer(pluginRoot);
  const script = server.command !== "node";
  if (script && process.platform === "win32") assertScriptLauncher(server);
  const launcher = script ? join(pluginRoot, server.command) : process.execPath;
  const initialized = run(launcher, server.args, {
    batch: script ? "--stdio" : undefined,
    capture: true,
    env: environment,
    cwd: pluginRoot,
    input: `${JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "published-install-smoke", version: "1.0.0" },
      },
    })}\n`,
  });
  const response = JSON.parse(initialized.trim());
  assert.equal(response.id, 1);
  assert.equal(response.result.serverInfo.name, "codex-security");
}

async function smokePublishedPackage(version = "latest") {
  const consumer = await mkdtemp(join(tmpdir(), "codex-security-published-"));
  let failure;
  try {
    await writeFile(
      join(consumer, "package.json"),
      JSON.stringify({
        name: "published-install-smoke",
        private: true,
        type: "module",
      }),
    );
    const npm = await resolveNpm();
    run(
      npm.command,
      [
        ...npm.args,
        "install",
        "--include=optional",
        "--package-lock=false",
        "--no-audit",
        "--no-fund",
        "--registry=https://registry.npmjs.org",
        `${packageName}@${version}`,
      ],
      {
        cwd: consumer,
        timeout: installTimeoutMs,
        stdio: "inherit",
      },
    );

    const smokeHome = join(consumer, "home");
    await mkdir(smokeHome);
    await verifyInstalledPackage(
      consumer,
      {
        ...process.env,
        HOME: smokeHome,
        USERPROFILE: smokeHome,
        XDG_CONFIG_HOME: join(smokeHome, ".config"),
        XDG_CACHE_HOME: join(smokeHome, ".cache"),
        APPDATA: join(smokeHome, "AppData", "Roaming"),
        LOCALAPPDATA: join(smokeHome, "AppData", "Local"),
        CODEX_HOME: join(smokeHome, ".codex"),
        CODEX_SECURITY_STATE_DIR: join(smokeHome, ".codex-security"),
        CODEX_MCP_NODE_PATH: process.execPath,
      },
      version,
    );
  } catch (error) {
    failure = error;
    throw error;
  } finally {
    await rm(consumer, {
      recursive: true,
      force: true,
      maxRetries: 10,
      retryDelay: 100,
    }).catch((cleanupError) => {
      if (failure === undefined) throw cleanupError;
      throw new AggregateError(
        [failure, cleanupError],
        "Published package smoke check and cleanup both failed.",
      );
    });
  }
}

if (isMain(import.meta.url)) {
  await smokePublishedPackage(process.argv[2]);
}
