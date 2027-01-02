import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isMain } from "./is-main.mjs";
import { resolveNpm } from "./package-smoke-npm.mjs";
import { packageSmokeTimeouts } from "./package-smoke-timeouts.mjs";

const packageName = (daybreak) =>
  daybreak ? "@openai/daybreak" : "@openai/codex-security";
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

export function verifyScopedCli(consumer, npm, name, version) {
  const scopedVersion = run(
    npm.command,
    [...npm.args, "exec", "--offline", "--no", "--", name, "--version"],
    { cwd: consumer, capture: true },
  );
  assert.equal(scopedVersion.trim(), version);
}

export async function compileConsumer(consumer, name) {
  const source = await readFile(
    new URL("./fixtures/package-consumer.ts", import.meta.url),
    "utf8",
  );
  await writeFile(
    join(consumer, "consumer.ts"),
    source.replaceAll("@openai/codex-security", name),
  );
  run(
    process.execPath,
    [
      join(consumer, "node_modules", "typescript", "bin", "tsc"),
      "--strict",
      "--exactOptionalPropertyTypes",
      "--noEmitOnError",
      "--target",
      "ES2022",
      "--lib",
      "ESNext",
      "--module",
      "NodeNext",
      "--types",
      "node",
      "consumer.ts",
    ],
    { cwd: consumer },
  );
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
  assert.match(
    help,
    name === "daybreak" ? /Usage: daybreak\b/u : /Usage: codex-security\b/u,
  );
  return help;
}

/**
 * @param {string} consumer
 * @param {NodeJS.ProcessEnv} environment
 * @param {string} expectedVersion
 * @param {boolean} daybreak
 */
export async function verifyInstalledPackage(
  consumer,
  environment,
  expectedVersion = "latest",
  daybreak = false,
) {
  const name = packageName(daybreak);
  const installedRoot = join(consumer, "node_modules", ...name.split("/"));
  const manifest = JSON.parse(
    await readFile(join(installedRoot, "package.json"), "utf8"),
  );
  assert.equal(manifest.name, name);
  if (daybreak) assert.deepEqual(Object.keys(manifest.bin), ["daybreak"]);
  if (expectedVersion !== "latest") {
    assert.equal(manifest.version, expectedVersion);
  }
  console.log(
    `Checking ${name}@${manifest.version} on ${process.platform}/${process.arch}, Node ${process.version}.`,
  );
  const options = { cwd: consumer, env: environment, capture: true };
  await verifyInstalledCli(
    consumer,
    environment,
    daybreak ? "daybreak" : "codex-security",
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
    import { CodexSecurity, resolveCodexCommand } from "${name}";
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
    `Validated ${name}@${manifest.version}: npm CLI shim, public SDK, bundled Codex, and plugin initialization.`,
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

export async function withInstalledConsumer(
  installArgs,
  check,
  { audit = false } = {},
) {
  const consumer = await mkdtemp(join(tmpdir(), "codex-security-package-"));
  const cleanup = () =>
    rm(consumer, { recursive: true, force: true, maxRetries: 10 });
  try {
    await writeFile(
      join(consumer, "package.json"),
      JSON.stringify({
        name: "codex-security-package-smoke",
        private: true,
        type: "module",
      }),
    );
    const npm = await resolveNpm();
    // Match the release job's firewall and lockfile audit before any package code runs.
    const installer = audit ? { command: "sfw", args: ["npm"] } : npm;
    run(
      installer.command,
      [
        ...installer.args,
        "install",
        "--include=optional",
        `--package-lock=${audit}`,
        "--no-audit",
        "--no-fund",
        ...installArgs,
      ],
      { cwd: consumer, timeout: installTimeoutMs },
    );
    if (audit) {
      run("sfw", ["npm", "audit", "--omit=dev", "--audit-level=high"], {
        cwd: consumer,
        timeout: installTimeoutMs,
      });
    }
    await check(consumer, npm);
  } catch (error) {
    await cleanup().catch(console.error);
    throw error;
  }
  await cleanup();
}

export async function smokeEnvironment(consumer) {
  const smokeHome = join(consumer, "home");
  await mkdir(smokeHome);
  return {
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
  };
}

if (isMain(import.meta.url)) {
  const daybreak = process.argv[2] === "--daybreak";
  const version = process.argv[daybreak ? 3 : 2] ?? "latest";
  const args = [
    "--registry=https://registry.npmjs.org",
    packageName(daybreak) + "@" + version,
  ];
  await withInstalledConsumer(args, async (consumer) => {
    await verifyInstalledPackage(
      consumer,
      await smokeEnvironment(consumer),
      version,
      daybreak,
    );
  });
}
