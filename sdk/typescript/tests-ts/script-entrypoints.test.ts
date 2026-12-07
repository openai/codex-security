import { afterAll, beforeAll, expect, test } from "bun:test";
import { readFile, symlink, writeFile } from "node:fs/promises";
import { createTemporaryDirectories } from "./support/temporary-directories.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { runCommand } from "./support/shell.js";

const repository = fileURLToPath(new URL("../../..", import.meta.url));
let root: string;
let linkedRepository: string;
const directories = createTemporaryDirectories(true);
afterAll(directories.cleanup);
let preload: string;
let environment: NodeJS.ProcessEnv;

beforeAll(async () => {
  root = await directories.create("script entrypoints ");
  linkedRepository = join(root, "linked checkout");

  preload = join(root, "stop-main.mjs");
  environment = {
    ...process.env,
    GH_TOKEN: undefined,
    GITHUB_EVENT_NAME: "workflow_dispatch",
    GITHUB_EVENT_PATH: join(root, "event.json"),
    GITHUB_REPOSITORY: "example/project",
    GITHUB_SHA: "1".repeat(40),
    GITHUB_OUTPUT: join(root, "output"),
    GITHUB_STEP_SUMMARY: "",
    PR_NUMBER: undefined,
  };
  await symlink(repository, linkedRepository, "junction");
  await writeFile(
    join(root, "package.json"),
    JSON.stringify({
      name: "@openai/codex-security",
      version: "99.1.2",
      type: "module",
    }),
  );
  await writeFile(join(root, "event.json"), "{}");
  await writeFile(
    preload,
    `
    import childProcess from "node:child_process";
    import fs from "node:fs/promises";
    import http from "node:http";
    import { syncBuiltinESMExports } from "node:module";
    function entered() { throw new Error("SCRIPT_MAIN_REACHED"); }
    globalThis.fetch = entered;
    childProcess.execFile = entered;
    childProcess.execFileSync = entered;
    http.createServer = entered;
    fs.mkdtemp = entered;
    const readFile = fs.readFile;
    fs.readFile = (path, ...args) => String(path).endsWith("plugin-files.json")
      ? entered() : readFile(path, ...args);
    syncBuiltinESMExports();
  `,
  );
  const compiled = await buildNodeModule(
    join(repository, "examples/custom-validation/app.mts"),
    root,
  );
  await symlink(compiled, join(root, "app.mjs"), "file");
});

const version = "sdk/typescript/scripts/release-automation.mjs";
const target = ".github/scripts/invoice-desk-target.mjs";
const mcp = "plugins/codex-security/mcp-app/scripts/build_mcp_app.mjs";
const standalone = [mcp, "app.mjs"];
const scripts = [
  version,
  "sdk/typescript/scripts/release-pr.mjs",
  "sdk/typescript/scripts/check-plugin-source.mjs",
  "sdk/typescript/scripts/build-plugin.mjs",
  "sdk/typescript/scripts/smoke-published-package.mjs",
  ".github/scripts/invoice-desk-source.mjs",
  target,
  ...standalone,
];

function linked(script: string) {
  return join(script.includes("/") ? linkedRepository : root, script);
}

function run(args: string[], input?: string, command = "node") {
  const path = command === "node" ? pathToFileURL(preload).href : preload;
  return runCommand(command, ["--import", path, ...args], {
    env: environment,
    input,
    timeout: 30_000,
  });
}

test("imports maintainer scripts from stdin and eval with virtual entrypoint paths", async () => {
  const urls = scripts.map((script) => pathToFileURL(linked(script)).href);
  const source = `for (const url of ${JSON.stringify(urls)}) await import(url); console.log("all imported");`;
  for (const mode of [["-"], ["--eval", source, "missing file"]]) {
    const result = await run(
      ["--input-type=module", ...mode],
      mode[0] === "-" ? source : undefined,
    );
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toBe("all imported\n");
  }
});

test.each(scripts)("runs %s via a symlink", async (script) => {
  const args =
    script === version ? ["version", join(root, "package.json")] : [];
  // Standalone scripts have their own guards. The rest share the version command's guard.
  const modes = [[] as string[]];
  if (script === version || standalone.includes(script))
    modes.push(["--preserve-symlinks-main"]);
  const flags = script === mcp ? ["-predictable", "-expose-gc"] : [];
  for (const mode of modes) {
    const result = await run([...flags, ...mode, linked(script), ...args]);
    if (script === version) expect(result.stdout).toBe("99.1.2\n");
    else if (script === target)
      expect(result.stdout).toContain(
        `Main baseline at ${environment["GITHUB_SHA"]}`,
      );
    else if (script === mcp)
      expect(result.stderr).toContain("Usage: node scripts/build_mcp_app.mjs");
    else expect(result.stderr).toContain("SCRIPT_MAIN_REACHED");
    expect(result.status).toBe(script === version || script === target ? 0 : 1);
  }
});

test("imports the MCP build script under eval with a matching positional path", async () => {
  const file = linked(mcp);
  const expression = `void import(${JSON.stringify(pathToFileURL(file).href)})`;
  for (const [command, mode, stdout] of [
    ["node", ["--eval", expression], ""],
    ["node", ["-pe", expression], "undefined\n"],
    [process.execPath, [`-e${expression}`], ""],
    [process.execPath, [`-p${expression}`], "undefined\n"],
  ] as const) {
    const result = await run([...mode, file], undefined, command);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toBe(stdout);
  }
});

test("runs the CI classifier and result gate through a symlinked checkout", async () => {
  const output = join(root, "ci-classifier-output");
  const classifier = await runCommand(
    "node",
    [linked(".github/scripts/select-ci-checks.mjs")],
    { env: { ...environment, EVENT_NAME: "push", GITHUB_OUTPUT: output } },
  );
  expect(classifier.status, classifier.stderr).toBe(0);
  const classification = await readFile(output, "utf8");
  expect(classification).toContain('required={"static-checks":true');

  const gate = await runCommand(
    "node",
    [linked(".github/scripts/check-ci-results.mjs")],
    {
      env: {
        ...environment,
        CI_RESULTS: JSON.stringify({
          "classify-changes": {
            result: "success",
            outputs: { required: '{"static-checks":true}' },
          },
          "static-checks": { result: "success" },
        }),
      },
    },
  );
  expect(gate.status, gate.stderr).toBe(0);
  expect(gate.stdout).toContain("All selected required CI checks passed.");
});
