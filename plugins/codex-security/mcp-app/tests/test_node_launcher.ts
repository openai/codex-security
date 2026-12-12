import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import path from "node:path";
import { after, test } from "node:test";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

const launcherTest = process.platform === "win32" ? test.skip : test;
const directories = createTemporaryDirectories(true);
after(() => directories.cleanup());
const sourcePluginRoot = path.resolve(import.meta.dirname, "../..");
const pluginRoot = process.env.CODEX_SECURITY_TEST_PLUGIN_ROOT
  ? path.resolve(process.env.CODEX_SECURITY_TEST_PLUGIN_ROOT)
  : path.resolve(sourcePluginRoot, "../../sdk/typescript/_bundled_plugin");

function shellQuote(value: string): string {
  return "'" + value.replaceAll("'", "'\\''") + "'";
}

async function readLog(path: string) {
  return (await readFile(path, "utf8"))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
}

async function fixture(managedHasSqlite = true, ordinaryHasSqlite = true) {
  const root = await directories.create("codex-security-node-launcher-");
  const launcher = path.join(root, "scripts", "launch_codex_security_mcp");
  const mcp = path.join(root, "mcp");
  const launchLog = path.join(root, "launches.jsonl");
  const repo = path.join(root, "repo");
  await Promise.all(
    [path.dirname(launcher), repo].map((directory) =>
      mkdir(directory, { recursive: true }),
    ),
  );
  // Keep host-installed Node runtimes out of the simulated macOS runtime set.
  const fallback = path.join(root, "fallback-bin");
  await mkdir(fallback);
  const source = await readFile(
    path.join(sourcePluginRoot, "scripts", path.basename(launcher)),
    "utf8",
  );
  await writeFile(
    launcher,
    source.replace(/^ *PATH=.*$/m, `  PATH="\${PATH}:"${shellQuote(fallback)}`),
  );
  await symlink(path.join(pluginRoot, "mcp"), mcp);
  await writeFile(
    path.join(repo, "SECURITY.md"),
    "Synthetic repository policy.\n",
  );

  async function runtime(
    label: string,
    executable: string,
    hasSqlite: boolean,
  ) {
    const preload = path.join(root, `${label}.cjs`);
    await mkdir(path.dirname(executable), { recursive: true });
    await writeFile(
      preload,
      `
const { appendFileSync } = require("node:fs");
appendFileSync(${JSON.stringify(launchLog)}, JSON.stringify({ runtime: ${JSON.stringify(label)}, argv: process.argv.slice(1) }) + "\\n");
if (process.execArgv.includes("-e")) Object.defineProperty(process, "platform", { value: "darwin" });
const Module = require("node:module");
const load = Module._load;
Module._load = function(request, ...args) {
  if (${JSON.stringify(!hasSqlite)} && request === "node:sqlite")
    throw new Error("No such built-in module: node:sqlite");
  return load.call(this, request, ...args);
};
`,
    );
    await writeFile(
      executable,
      `#!/bin/sh\nexec ${shellQuote(process.execPath)} --no-addons --require ${shellQuote(preload)} "$@"\n`,
      { mode: 0o755 },
    );
    return executable;
  }

  await runtime(
    "managed",
    path.join(
      root,
      "codex-runtimes/codex-primary-runtime/dependencies/node/bin/node",
    ),
    managedHasSqlite,
  );
  const ordinary = await runtime(
    "ordinary",
    path.join(root, "bin", "node"),
    ordinaryHasSqlite,
  );
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: root,
    CODEX_HOME: root,
    PATH: path.dirname(ordinary),
    XDG_CACHE_HOME: root,
  };
  for (const name of [
    "CODEX_MCP_NODE_PATH",
    "CODEX_BROWSER_USE_NODE_PATH",
    "CODEX_ELECTRON_RESOURCES_PATH",
    "CODEX_CLI_PATH",
    "CODEX_SECURITY_CONFIG_PATH",
    "CODEX_SECURITY_PLUGIN_ROOT",
  ])
    delete env[name];
  return {
    root,
    repo,
    fallback,
    launcher,
    ordinary,
    async addCheckoutRuntime() {
      const executable = await runtime(
        "checkout",
        path.join(repo, "bin", "node"),
        true,
      );
      const alias = path.join(root, "alias");
      await mkdir(alias);
      await symlink(executable, path.join(alias, "node"));
      env.PATH = [alias, path.dirname(executable), env.PATH].join(
        path.delimiter,
      );
      env.XDG_CACHE_HOME = alias;
    },
    async addPathRuntime() {
      const executable = await runtime(
        "later",
        path.join(root, "later-bin", "node"),
        true,
      );
      env.PATH += path.delimiter + path.dirname(executable);
    },
    run(args: string[], override?: string, input = "preserved helper input\n") {
      return spawnSync("/bin/sh", [launcher, "--helper", ...args], {
        cwd: root,
        env: {
          ...env,
          ...(override === undefined ? {} : { CODEX_MCP_NODE_PATH: override }),
        },
        encoding: "utf8",
        input,
      });
    },
    launches: () => readLog(launchLog),
    async helperRuntimes() {
      return (await readLog(launchLog))
        .filter((entry) => entry.argv.includes("--helper"))
        .map((entry) => entry.runtime);
    },
  };
}

launcherTest("SDK launches preserve the supplied search path", async () => {
  const { repo, fallback, launcher } = await fixture();
  const node = path.join(fallback, "node");
  await writeFile(
    node,
    `#!/bin/sh
if [ "\${2:-}" = --helper ]; then
  [ -n "$(command -p cat <&3)" ] || exit 1
fi
printf '%s' "$PATH"
`,
    { mode: 0o755 },
  );
  const run = (args: string[], env: NodeJS.ProcessEnv = {}) =>
    spawnSync("/bin/sh", [launcher, ...args], {
      env: { PATH: repo, HOME: repo, XDG_CACHE_HOME: repo, ...env },
      encoding: "utf8",
    });

  const plugin = {
    CODEX_SECURITY_PLUGIN_ROOT: path.dirname(path.dirname(launcher)),
  };
  for (const environment of [{}, plugin]) {
    const standalone = run(["--stdio"], environment);
    assert.equal(standalone.status, 0, standalone.stderr);
    assert.equal(standalone.stdout, `${repo}:${fallback}`);
  }

  const sdk = { ...plugin, _CODEX_SECURITY_SDK_NODE_SEARCH_PATH: "" };
  assert.equal(run(["--stdio"], sdk).status, 127);
  for (const args of [["--stdio"], ["--helper", "probe"]]) {
    for (const selection of [
      { CODEX_MCP_NODE_PATH: node },
      { _CODEX_SECURITY_SDK_NODE_SEARCH_PATH: fallback },
    ]) {
      const selected = run(args, { ...sdk, ...selection });
      assert.equal(selected.status, 0, selected.stderr);
      assert.equal(selected.stdout, repo);
    }
  }
});

launcherTest(
  "macOS helpers try later PATH runtimes after an incompatible first runtime",
  async () => {
    const setup = await fixture(false, false);
    await setup.addPathRuntime();
    const result = setup.run(
      ["database-info"],
      undefined,
      JSON.stringify(setup.root),
    );
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(JSON.parse(result.stdout), {
      databasePath: path.join(setup.root, "workbench.sqlite3"),
    });
    assert.deepEqual(
      (await setup.launches()).slice(0, 3).map((entry) => entry.runtime),
      ["managed", "ordinary", "later"],
    );
    assert.deepEqual(await setup.helperRuntimes(), ["later"]);
  },
);

test(
  "Linux helpers use a system SQLite fallback without probing the checkout PATH",
  { skip: process.platform !== "linux" },
  async () => {
    const root = await directories.create("codex-security-linux-launcher-");
    const withoutSqlite = path.join(root, "node-without-sqlite");
    const marker = path.join(root, "path-node-ran");
    await writeFile(
      path.join(root, "node"),
      `#!/bin/sh\n: > ${shellQuote(marker)}\nexit 0\n`,
      { mode: 0o755 },
    );
    await writeFile(
      withoutSqlite,
      `#!/bin/sh\nexec ${shellQuote(process.execPath)} --no-experimental-sqlite "$@"\n`,
      { mode: 0o755 },
    );
    const launcher = path.join(
      pluginRoot,
      "scripts",
      "launch_codex_security_mcp",
    );
    const installedNode = path.join(root, "installed-node");
    const systemLink = path.join(root, "system Node's link");
    await writeFile(
      installedNode,
      `#!/bin/sh\nexec ${shellQuote(process.execPath)} "$@"\n`,
      { mode: 0o755 },
    );
    await symlink(installedNode, systemLink);
    const source = await readFile(launcher, "utf8");
    // Relocate only the fixed system paths so the test can supply a system symlink.
    const systemPaths = "/usr/local/bin/node /usr/bin/node /bin/node";
    assert.ok(source.includes(systemPaths));
    const fixtureLauncher = path.join(root, "scripts", "launch");
    await mkdir(path.dirname(fixtureLauncher));
    await symlink(path.join(pluginRoot, "mcp"), path.join(root, "mcp"));
    await writeFile(
      fixtureLauncher,
      source.replace(systemPaths, '"$FIXTURE_SYSTEM_NODE"'),
    );
    const run = (candidate: string, inspected?: string) =>
      spawnSync("/bin/sh", [fixtureLauncher, "--helper", "database-info"], {
        cwd: root,
        encoding: "utf8",
        input: JSON.stringify(root),
        env: {
          HOME: root,
          PATH: root,
          NODE_DEBUG: "module",
          CODEX_BROWSER_USE_NODE_PATH: withoutSqlite,
          FIXTURE_SYSTEM_NODE: candidate,
          ...(inspected === undefined
            ? {}
            : {
                CODEX_SECURITY_PLUGIN_ROOT: pluginRoot,
                _CODEX_SECURITY_SDK_NODE_SEARCH_PATH: inspected,
              }),
        },
      });
    const linked = run(systemLink);
    assert.equal(linked.status, 0, linked.stderr);
    assert.deepEqual(JSON.parse(linked.stdout), {
      databasePath: path.join(root, "workbench.sqlite3"),
    });
    const missing = run(path.join(root, "missing-node"));
    assert.notEqual(missing.status, 0);
    assert.match(missing.stderr, /node:sqlite/);
    const excluded = run(systemLink, "");
    assert.notEqual(excluded.status, 0);
    assert.match(excluded.stderr, /node:sqlite/);
    const selected = run(systemLink, path.dirname(systemLink));
    assert.equal(selected.status, 0, selected.stderr);
    assert.deepEqual(JSON.parse(selected.stdout), JSON.parse(linked.stdout));
    assert.equal(existsSync(marker), false);
  },
);

launcherTest(
  "managed runtimes launch policy discovery with addons disabled",
  async () => {
    const setup = await fixture();
    const result = setup.run([
      "resolve-security-md",
      "--repo",
      setup.repo,
      "--list",
    ]);
    assert.equal(result.status, 0, result.stderr);
    assert.ok(
      (await setup.launches()).every((entry) => entry.runtime === "managed"),
    );
  },
);

launcherTest("explicit runtime selection remains authoritative", async () => {
  const setup = await fixture();
  const result = setup.run(
    ["resolve-security-md", "--repo", setup.repo, "--list"],
    setup.ordinary,
  );
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), ["SECURITY.md"]);
  const launches = await setup.launches();
  assert.ok(launches.every((entry) => entry.runtime === "ordinary"));
  assert.ok(
    launches[0].argv.includes("--helper"),
    "Explicit runtimes launch directly.",
  );
});

launcherTest(
  "helper failures are reported without trying another runtime",
  async () => {
    const setup = await fixture();
    const result = setup.run([
      "resolve-security-md",
      "--repo",
      path.join(setup.root, "missing"),
      "--list",
    ]);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /missing/);
    assert.ok(
      (await setup.launches()).every((entry) => entry.runtime === "managed"),
    );
  },
);

launcherTest(
  "policy helpers still run when all runtimes lack SQLite",
  async () => {
    for (const command of [
      "validate-patch-risk-assessment",
      "resolve-security-md",
    ]) {
      const setup = await fixture(false, false);
      const result = setup.run(
        command === "resolve-security-md"
          ? [command, "--repo", setup.repo, "--list"]
          : [command, "--help"],
      );
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stderr, "");
      if (command === "resolve-security-md")
        assert.deepEqual(JSON.parse(result.stdout), ["SECURITY.md"]);
      else assert.match(result.stdout, /usage:/i);
      assert.deepEqual(
        (await setup.launches()).map((entry) => entry.runtime),
        ["managed", "ordinary", "managed"],
      );
      assert.deepEqual(
        await setup.helperRuntimes(),
        ["managed"],
        "The original default must launch the command exactly once.",
      );
    }
  },
);

launcherTest(
  "helpers skip checkout Node and aliases before the SQLite probe",
  async () => {
    const setup = await fixture();
    const target = path.join(setup.repo, "package");
    await mkdir(path.join(setup.repo, ".git"));
    await mkdir(target);
    await setup.addCheckoutRuntime();
    for (const repo of [target, "~/repo/package"]) {
      const result = setup.run([
        "resolve-security-md",
        "--repo=" + repo,
        "--list",
      ]);
      assert.equal(result.status, 0, result.stderr);
    }
    assert.deepEqual(await setup.helperRuntimes(), ["ordinary", "ordinary"]);
    assert.ok(
      (await setup.launches()).every((entry) => entry.runtime === "ordinary"),
    );
  },
);
