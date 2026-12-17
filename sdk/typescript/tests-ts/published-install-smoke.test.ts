import { afterEach, expect, test } from "bun:test";
import { runCommand } from "./support/shell.js";
import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import {
  verifyInstalledPackage,
  verifyInstalledPlugin,
} from "../scripts/smoke-published-package.mjs";
import { createTemporaryDirectories } from "./support/temporary-directories.js";

const directories = createTemporaryDirectories();
afterEach(directories.cleanup);

async function installedFixture(cliVersion: string, suffix = "&") {
  const consumer = await directories.create(
    `published smoke %SystemRoot% ${suffix} `,
  );
  const installedRoot = join(
    consumer,
    "node_modules",
    "@openai",
    "codex-security",
  );
  const bin = join(consumer, "node_modules", ".bin");
  await mkdir(installedRoot, { recursive: true });
  await mkdir(bin);
  await writeFile(
    join(installedRoot, "package.json"),
    JSON.stringify({
      name: "@openai/codex-security",
      version: "99.1.2",
    }),
  );
  const shim = join(
    bin,
    process.platform === "win32" ? "codex-security.cmd" : "codex-security",
  );
  await writeFile(
    shim,
    process.platform === "win32"
      ? `@echo off\r\nif "%~1"=="--version" (echo ${cliVersion}) else (echo Usage: codex-security)\r\n`
      : `#!/bin/sh\nif [ "$1" = "--version" ]; then printf '%s\\n' '${cliVersion}'; else printf '%s\\n' 'Usage: codex-security'; fi\n`,
  );
  await chmod(shim, 0o755);
  return { consumer, shim };
}

test.each([undefined, "99.1.2"])(
  "reports the failed install and cleanup for version %s",
  async (version) => {
    const directory = await directories.create("published smoke npm ");
    const npm = join(directory, "npm-cli.js");
    const preload = join(directory, "cleanup-failure.cjs");
    await writeFile(
      npm,
      "console.log(JSON.stringify(process.argv.slice(2))); process.exit(7);",
    );
    await writeFile(
      preload,
      `
      require("node:fs/promises").rm = async () => { throw new Error("Synthetic cleanup failure"); };
      require("node:module").syncBuiltinESMExports();
    `,
    );
    const script = join(
      import.meta.dirname,
      "../scripts/smoke-published-package.mjs",
    );
    const args = ["--require", preload, script];
    if (version) args.push(version);
    const result = await runCommand("node", args, {
      env: {
        ...process.env,
        npm_execpath: npm,
        TMPDIR: directory,
        TEMP: directory,
      },
    });
    expect(JSON.parse(result.stdout)).toContain(
      "@openai/codex-security@" + (version ?? "latest"),
    );
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("Command failed:");
    expect(result.stderr).toContain("Synthetic cleanup failure");
  },
);

test("fails when the installed package differs from the requested release", async () => {
  const { consumer } = await installedFixture("99.1.2");
  await expect(
    verifyInstalledPackage(consumer, process.env, "99.1.3"),
  ).rejects.toThrow("99.1.3");
});

test("fails when the installed CLI reports a different package version", async () => {
  const { consumer } = await installedFixture("99.1.1");
  await expect(verifyInstalledPackage(consumer, process.env)).rejects.toThrow(
    "99.1.2",
  );
});

test("fails when the installed CLI cannot start", async () => {
  const { consumer, shim } = await installedFixture("99.1.2");
  await writeFile(
    shim,
    process.platform === "win32"
      ? "@echo off\r\necho synthetic CLI startup failure 1>&2\r\nexit /b 7\r\n"
      : "#!/bin/sh\nprintf '%s\\n' 'synthetic CLI startup failure' >&2\nexit 7\n",
  );
  await expect(verifyInstalledPackage(consumer, process.env)).rejects.toThrow(
    "synthetic CLI startup failure",
  );
});

test.skipIf(process.platform !== "win32").each(["&", "^"])(
  "rejects npm's unquoted Windows shim before launch in a directory containing %s",
  async (suffix) => {
    const { consumer, shim } = await installedFixture("99.1.2", suffix);
    await writeFile(
      shim,
      "@echo off\r\necho started > started\r\nSET dp0=%~dp0\r\n",
    );
    await expect(verifyInstalledPackage(consumer, process.env)).rejects.toThrow(
      "Set TEMP to a path without '&' or '^'",
    );
    await expect(readFile(join(consumer, "started"))).rejects.toMatchObject({
      code: "ENOENT",
    });
  },
);

test.each(["node", "./scripts/launch_codex_security_mcp"])(
  "initializes an installed plugin using %s",
  async (command) => {
    const pluginRoot = await directories.create(
      "published plugin smoke %SystemRoot% & ",
    );
    await mkdir(join(pluginRoot, "mcp"));
    await mkdir(join(pluginRoot, "scripts"));
    await writeFile(
      join(pluginRoot, ".mcp.json"),
      JSON.stringify({
        mcpServers: {
          "codex-security": {
            command,
            args:
              command === "node"
                ? ["./mcp/server.mjs", "--stdio"]
                : ["--stdio"],
            cwd: ".",
          },
        },
      }),
    );
    await writeFile(
      join(pluginRoot, "mcp", "server.mjs"),
      `import assert from "node:assert/strict";
import { readFileSync, realpathSync } from "node:fs";
assert.equal(process.argv[2], "--stdio");
assert.equal(realpathSync(process.cwd()), realpathSync(process.env.SMOKE_PLUGIN_ROOT));
const request = JSON.parse(readFileSync(0, "utf8"));
assert.equal(request.method, "initialize");
console.log(JSON.stringify({ id: request.id, result: { serverInfo: { name: "codex-security" } } }));
`,
    );
    const launcher = join(pluginRoot, "scripts", "launch_codex_security_mcp");
    await writeFile(
      launcher,
      '#!/bin/sh\nexec "$CODEX_MCP_NODE_PATH" ./mcp/server.mjs "$@"\n',
    );
    await chmod(launcher, 0o755);
    await writeFile(
      `${launcher}.cmd`,
      '@echo off\r\n"%CODEX_MCP_NODE_PATH%" .\\mcp\\server.mjs %*\r\n',
    );
    await verifyInstalledPlugin(pluginRoot, {
      ...process.env,
      CODEX_MCP_NODE_PATH: process.execPath,
      SMOKE_PLUGIN_ROOT: pluginRoot,
    });
  },
);
