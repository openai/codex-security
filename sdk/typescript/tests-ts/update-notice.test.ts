import { expectCliExit } from "./support/cli-expect.js";
import { createCliTest, failingOutput } from "./support/cli-run.js";
import {
  copyFileSync,
  existsSync,
  constants,
  mkdirSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join, win32 } from "node:path";
import { expect, test, mock } from "bun:test";
import {
  checkForUpdate,
  installUpdate,
  updateCommand,
} from "../src/version.js";
import { capture, dependencies, FakeSignals } from "./cli-fixtures.js";
import { main } from "../src/cli.js";
import { rejecting, throwing } from "./support/errors.js";
import { responding } from "./support/responses.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const name = "@openai/codex-security";
const latest = name + "@latest";
const currentVersion = "0.1.0";
const notice = {
  currentVersion,
  latestVersion: "0.2.0",
  command: "npx " + latest,
};
const info = ["info", "--json"];

test("interactive update checks read the latest tag from the selected registry and keep JSON clean", async () => {
  const environment: NodeJS.ProcessEnv = {
    npm_command: "exec",
    NPM_CONFIG_UPDATE_NOTIFIER: "true",
  };
  // Add competing settings in increasing order of precedence.
  for (const key of [
    undefined,
    "Npm_Config_Registry",
    "NPM_Config_Registry",
    "NPM_CONFIG_REGISTRY",
    "npm_config_registry",
    "CODEX_SECURITY_NPM_REGISTRY",
  ]) {
    const registry = key
      ? `https://registry.example.test/${key}`
      : "https://registry.npmjs.org";
    if (key) environment[key] = registry;
    const fetch = mock(async (_url: unknown) =>
      Response.json({ version: "0.2.0" }),
    );
    const deps = dependencies({
      environment,
      onUpdateCheck: (signal) =>
        checkForUpdate({ environment, currentVersion, fetch, signal }),
    });
    const cli = await expectCliExit(0, info, deps, { stderr: true });
    expect(fetch.mock.lastCall?.[0]?.toString()).toBe(
      registry + "/%40openai%2Fcodex-security/latest",
    );
    expect(JSON.parse(cli.stdout)).toHaveProperty("cliVersion");
    expect(cli.stderr).toContain("0.1.0 → 0.2.0");
    expect(cli.stderr).toContain("Run: npx @openai/codex-security@latest");
  }
});

test("finishing the command aborts the registry request without waiting for it to settle", async () => {
  let requestSignal: AbortSignal | undefined;
  const cli = await expectCliExit(
    0,
    info,
    dependencies({
      onUpdateCheck: (signal) =>
        checkForUpdate({
          environment: {},
          signal,
          fetch: (_url, options) => {
            requestSignal = options!.signal!;
            return new Promise<Response>(() => {});
          },
        }),
    }),
    { stderr: true },
  );
  expect(requestSignal?.aborted).toBe(true);
  expect(requestSignal?.reason.name).toBe("AbortError");
  expect(JSON.parse(cli.stdout)).toHaveProperty("cliVersion");
  expect(cli.stderr).toBe("");
});

test("update instructions follow the installation layout ahead of the invoking package manager", () => {
  const shell = { npm_config_user_agent: "bun/1.3" };
  const node = "d:\\node versions\\v22\\node.exe";
  for (const [path, command] of [
    ["/cache/_npx/pkg", "npx"],
    ["/workspace/src/version.ts", "npx"],
    ["/usr/lib/node_modules/pkg", "npm install -g"],
    ["C:/AppData/Roaming/npm/node_modules/pkg", "npm install -g"],
    ["D:/Node Versions/v22/node_modules/pkg", "npm install -g"],
    ["D:/Node Versions/v22/project/node_modules/pkg", "bun add"],
    ["/pnpm/global/node_modules/pkg", "pnpm add -g"],
    ["/.bun/install/global/pkg", "bun add -g"],
    ["/.yarn/global/pkg", "yarn global add"],
    ["/.config/yarn/global/pkg", "yarn global add"],
    ["C:/AppData/Local/Yarn/Data/global/node_modules/pkg", "yarn global add"],
  ] as const)
    expect(updateCommand(shell, path, node), path).toBe(command + " " + latest);
  expect(
    updateCommand(
      { npm_command: "exec" },
      "D:/Node Versions/v22/node_modules/pkg",
      node,
    ),
  ).toBe("npx " + latest);
  expect(
    updateCommand(
      shell,
      "D:/release/.install/node_modules/pkg",
      "D:/release/.install/node.exe",
    ),
  ).toContain(
    "download and extract the latest Codex Security CLI archive (npm-v",
  );
});

test("project updates preserve dependency type, manager and pnpm workspace scope", async () => {
  await using dir = await scopedTemporaryDirectory("project-update-");
  const project = dir.path;
  const entrypoint = join(project, "node_modules", name, "dist/version.js");
  const manifest = join(project, "package.json");
  const marker = join(project, "manager-ran");
  const env = {
    NPM_CONFIG_USER_AGENT: "yarn/1.22",
    PATH: project,
    UPDATE_MARKER: marker,
  };
  writeFileSync(
    join(project, process.platform === "win32" ? "npm.cmd" : "npm"),
    process.platform === "win32"
      ? '@echo ran > "%UPDATE_MARKER%"'
      : '#!/bin/sh\necho ran > "$UPDATE_MARKER"',
    { mode: 0o755 },
  );

  expect(updateCommand({ Npm_Config_User_Agent: "bun/1.3" }, entrypoint)).toBe(
    "bun add " + latest,
  );
  expect(
    updateCommand({ ...env, npm_config_user_agent: "pnpm/11" }, entrypoint),
  ).toBe("pnpm add " + latest);
  writeFileSync(join(project, "pnpm-workspace.yaml"), "packages: ['apps/*']");
  expect(updateCommand(env, entrypoint)).toBe("yarn add " + latest);
  writeFileSync(join(project, "npm-shrinkwrap.json"), "{}");
  expect(updateCommand(env, entrypoint)).toBe("npm install " + latest);
  writeFileSync(join(project, "pnpm-lock.yaml"), "");
  for (const [manager, category, command] of [
    [
      undefined,
      "optionalDependencies",
      "pnpm add --workspace-root --save-optional",
    ],
    ["pnpm", "peerDependencies", "pnpm add --workspace-root --save-peer"],
    ["bun", "optionalDependencies", "bun add --optional"],
    ["npm", "devDependencies", "npm install --save-dev"],
  ] as const) {
    writeFileSync(
      manifest,
      JSON.stringify({
        packageManager: manager && manager + "@1.0.0",
        [category]: { [name]: "0.9.0" },
      }),
    );
    await expect(installUpdate(env, entrypoint)).rejects.toThrow(
      "Run " + command + " " + latest + " from " + JSON.stringify(project),
    );
  }
  writeFileSync(manifest, "{}");
  await expect(installUpdate(env, entrypoint)).rejects.toThrow(
    "from the project that declares",
  );
  await expect(
    installUpdate({ ...env, npm_command: "exec" }, entrypoint),
  ).rejects.toThrow("To use the latest version, npx " + latest);
  expect(existsSync(marker)).toBe(false);
});

test("updates from a shared pnpm store follow the launched installation", async () => {
  await using dir = await scopedTemporaryDirectory("project-update-");
  writeFileSync(
    join(dir.path, "package.json"),
    JSON.stringify({ devDependencies: { [name]: "0.9.0" } }),
  );
  writeFileSync(join(dir.path, "pnpm-workspace.yaml"), "packages: ['apps/*']");
  const bin = join("node_modules", name, "bin/codex-security.mjs");
  const store = join(dir.path, "v11/links", name, "0.9.0", "a1".repeat(32));
  const entrypoint = join(store, "node_modules", name, "dist/version.js");
  const globalLink = join("v11", "b2".repeat(32), bin);
  const windowsLink = win32.join("D:/custom home/global", globalLink);
  const global = `pnpm add -g ${latest}`;
  const project = `pnpm add ${latest}`;
  const both = `${global} (global) or ${project} (project)`;
  const argv = process.argv;
  try {
    for (const [path, command] of [
      [windowsLink, global],
      [windowsLink.toUpperCase(), global],
      [join(dir.path, "custom globalDir", globalLink), global],
      [join(dir.path, "v11/global-project", bin), project],
      [join(dir.path, ".install", bin), project],
      [join(dir.path, "_npx/local", bin), project],
      [join(dir.path, "pnpm/global/web", bin), project],
      [join(dir.path, bin), `pnpm add --workspace-root --save-dev ${latest}`],
      [join(store, bin), both],
      [join(dir.path, "launcher.mjs"), both],
    ] as const) {
      process.argv = [process.execPath, path];
      expect(updateCommand({}, entrypoint), path).toBe(command);
      await expect(installUpdate({}, entrypoint)).rejects.toThrow(command);
    }
  } finally {
    process.argv = argv;
  }
});

test("project updates accept a leading UTF-8 BOM and still require valid JSON", async () => {
  await using dir = await scopedTemporaryDirectory("project-update-");
  const entrypoint = join(dir.path, "node_modules", name, "dist/version.js");
  const manifest = join(dir.path, "package.json");
  writeFileSync(manifest, '\uFEFF{"packageManager":"yarn@4.0.0"}');
  expect(updateCommand({}, entrypoint)).toBe("yarn add " + latest);
  writeFileSync(manifest, "\uFEFF{");
  expect(() => updateCommand({}, entrypoint)).toThrow(SyntaxError);
});

test("global npm updates support nvm checkouts and isolate npm from the invoking project", async () => {
  await using dir = await scopedTemporaryDirectory("global-update-");
  const root = dir.path;
  const nvm = join(root, ".nvm");
  const prefix = join(nvm, "versions", "node", "v24.0.0");
  const windows = process.platform === "win32";
  const bin = windows ? prefix : join(prefix, "bin");
  const modules = join(windows ? prefix : join(prefix, "lib"), "node_modules");
  const npmBin = join(modules, "npm", "bin");
  const node = join(bin, windows ? "node.exe" : "node");
  const entrypoint = join(
    modules,
    "@openai",
    "codex-security",
    "dist",
    "version.js",
  );
  const record = join(prefix, "invocation.json");
  mkdirSync(join(nvm, ".git"), { recursive: true });
  mkdirSync(bin, { recursive: true });
  mkdirSync(npmBin, { recursive: true });
  copyFileSync(process.execPath, node, constants.COPYFILE_FICLONE);
  writeFileSync(
    join(npmBin, "npm-cli.js"),
    `require("node:fs").writeFileSync(${JSON.stringify(record)}, JSON.stringify({cwd: process.cwd(), env: process.env, args: process.argv.slice(2)}));`,
  );
  const env = {
    PATH: prefix,
    OPENAI_API_KEY: "test-value",
    NODE_OPTIONS: "--require=missing.cjs",
    npm_config_registry: "http://127.0.0.1:1/",
  };
  await installUpdate(env, entrypoint, node);
  const call = JSON.parse(readFileSync(record, "utf8"));
  expect(call.env.OPENAI_API_KEY).toBeUndefined();
  expect(call.env.NODE_OPTIONS).toBeUndefined();
  expect(call.env.npm_config_registry).toBeUndefined();
  expect(existsSync(call.cwd)).toBe(false);
  expect(call.env.HOME).toBe(call.cwd);
  expect(call.env.PATH).toBe(bin);
  expect(call.env.npm_config_userconfig).toBe(join(call.cwd, "user.npmrc"));
  expect(call.env.npm_config_globalconfig).toBe(join(call.cwd, "global.npmrc"));
  expect(call.args).toEqual([
    "install",
    "-g",
    "@openai/codex-security@latest",
    "--prefix",
    prefix,
    "--ignore-scripts",
    "--registry=https://registry.npmjs.org/",
    "--@openai:registry=https://registry.npmjs.org/",
  ]);

  expect(call.env.USERPROFILE).toBe(call.cwd);
  writeFileSync(join(npmBin, "npm-cli.js"), "process.exit(9)");
  await expect(installUpdate(env, entrypoint, node)).rejects.toThrow(
    "npm install exited with 9",
  );
});

test("metadata takes precedence over an explicit update", async () => {
  for (const flag of ["--help", "--version", "--schema", "--llms"]) {
    const { stdout, stderr } = await expectCliExit(
      0,
      ["--update", flag],
      dependencies({
        environment: { npm_command: "exec" },
      }),
    );
    expect(stdout).not.toBe("");
    expect(stderr).toBe("");
  }
});

test("recognizes Windows globals in a linked Node directory or custom npm prefix", async () => {
  await using dir = await scopedTemporaryDirectory("linked-node-");
  const root = dir.path;
  const nodeDirectory = join(root, "Node Versions", "v22.20.0");
  const nodeLink = join(root, "nodejs");
  const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
  const execPath = Object.getOwnPropertyDescriptor(process, "execPath")!;

  try {
    mkdirSync(nodeDirectory, { recursive: true });
    writeFileSync(join(nodeDirectory, "node.exe"), "");
    symlinkSync(nodeDirectory, nodeLink, "junction");
    Object.defineProperties(process, {
      platform: { value: "win32" },
      execPath: { value: join(nodeLink, "node.exe") },
    });
    expect(updateCommand({}, join(nodeDirectory, "node_modules", "pkg"))).toBe(
      "npm install -g @openai/codex-security@latest",
    );

    const entrypoint = join(root, "node_modules", name, "dist/version.js");
    expect(updateCommand({}, entrypoint)).toBe("npm install " + latest);
    writeFileSync(join(root, "codex-security.cmd"), "");
    expect(updateCommand({}, entrypoint)).toBe("npm install -g " + latest);
    await expect(installUpdate({}, entrypoint)).rejects.toThrow(
      `Use the installation at ${JSON.stringify(root)} to run npm install -g ${latest}.`,
    );
    writeFileSync(join(root, "package.json"), "{}");
    expect(updateCommand({}, entrypoint)).toBe("npm install " + latest);
  } finally {
    Object.defineProperties(process, { platform, execPath });
  }
});

test.skipIf(process.platform !== "linux")(
  "keeps local npm updates local in case-distinct Linux directories",
  () => {
    for (const directory of ["Lib", "_NPX", ".YARN"]) {
      const entrypoint = `/workspace/${directory}/node_modules/pkg/dist/version.js`;
      expect(updateCommand({}, entrypoint)).toBe(
        "npm install @openai/codex-security@latest",
      );
    }
  },
);

test("only a strictly newer valid release produces a notice", async () => {
  for (const [current, version, available] of [
    ["0.1.0+local", "0.1.0+registry", false],
    ["0.2.0", "0.1.0", false],
    ["0.2.0", "0.2.0-beta.1", false],
    ["0.2.0-beta.9", "0.2.0-beta.10", true],
    ["1.0.0-A", "1.0.0-a", true],
    ["0.1.0", "invalid", false],
  ] as const) {
    const notice = await checkForUpdate({
      environment: {},
      currentVersion: current,
      fetch: async () => Response.json({ version }),
    });
    expect(notice?.latestVersion).toBe(available ? version : undefined);
  }
  for (const fetch of [
    rejecting("offline"),
    responding('{"version":"0.2.0"}', 503),
    responding("invalid", 200),
  ]) {
    expect(
      await checkForUpdate({ environment: {}, currentVersion, fetch }),
    ).toBeUndefined();
  }
});

test("disabled notices, noninteractive output and metadata skip registry calls", async () => {
  const check = mock(async () => notice);
  const deps = dependencies({ onUpdateCheck: check });
  await using dir = await scopedTemporaryDirectory("offline-init-");
  await createCliTest(main).runCli(info, deps);
  const cli = createCliTest(main, { stderr: true });
  for (const args of [
    ["--help"],
    ["--version"],
    ["init", join(dir.path, "config.yaml")],
    ["init", join(dir.path, "config.json"), "--json"],
    ["scan", "--dry-run=true"],
    ["scan", "--dryRun"],
    ["scan", "--dryRun=true"],
    ["scan", "--dry-run"],
    ["info", "--workers"],
  ])
    await cli.runCli(args, deps);
  for (const environment of [
    { CODEX_SECURITY_NO_UPDATE_NOTICE: "1" },
    { NO_UPDATE_NOTIFIER: "1" },
    { npm_config_update_notifier: "false" },
    { NPM_CONFIG_UPDATE_NOTIFIER: "false" },
    { Npm_Config_Update_Notifier: "false" },
    { npm_config_update_notifier: "true", NPM_CONFIG_UPDATE_NOTIFIER: "false" },
    { CI: "true" },
  ]) {
    await cli.runCli(info, dependencies({ onUpdateCheck: check, environment }));
  }
  expect(check).not.toHaveBeenCalled();
});

test("a failed registry lookup or banner write preserves command results and cancellation", async () => {
  const offline = dependencies({ onUpdateCheck: rejecting("offline") });
  const cli = await expectCliExit(0, info, offline, { stderr: true });
  expect(JSON.parse(cli.stdout)).toHaveProperty("cliVersion");
  expect(cli.stderr).toBe("");
  const stderr = capture(true);
  const write = stderr.stream.write;
  const failBanner = mock(throwing("banner failed"));
  stderr.stream.write = (chunk) =>
    chunk.toString().includes("update available") ? failBanner() : write(chunk);
  const signals = new FakeSignals();
  const deps = dependencies({
    signals,
    onUpdateCheck: async () => notice,
    onRun: () => signals.emit("SIGINT"),
  });
  const out = capture();
  const banner = failingOutput("async");
  const tty = Object.assign(banner.stream, { isTTY: true });
  expect(await main(info, out.stream, tty, deps)).toBe(0);
  await banner.check();
  expect(JSON.parse(out.text())).toHaveProperty("cliVersion");
  const canceled = capture();
  expect(
    await main(["scan", ".", "--json"], canceled.stream, stderr.stream, deps),
  ).toBe(130);
  expect(JSON.parse(canceled.text())).toMatchObject({
    code: "SCAN_FAILED",
    message: "Scan canceled by Ctrl-C.",
  });
  expect(signals.listeners.get("SIGINT")?.size ?? 0).toBe(0);
  expect(failBanner).toHaveBeenCalledTimes(1);
  const failed = { write: throwing("stdout failed") };
  expect(await main(info, failed, stderr.stream, deps)).toBe(2);
  expect(failBanner).toHaveBeenCalledTimes(2);
  expect(stderr.text()).toContain("stdout failed");
  expect(stderr.text()).not.toContain("banner failed");
});
