import { installedPlugin, workbenchPath } from "./support/commands.ts";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test, type TestContext } from "node:test";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { workbenchArgs } from "../src/workbench-arguments.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import { importSource } from "./import-module.ts";

async function workbench(root = installedPlugin) {
  return importSource("src/workbench-client.ts", {
    define: { "process.env.CODEX_SECURITY_PLUGIN_ROOT": JSON.stringify(root) },
  });
}

async function fixture(t: TestContext) {
  const root = await temporaryDirectory("workbench-process-", true);
  t.after(() => rm(root, { recursive: true, force: true }));
  const env = {
    CODEX_SECURITY_STATE_DIR: process.env.CODEX_SECURITY_STATE_DIR,
    CODEX_MCP_NODE_PATH: process.env.CODEX_MCP_NODE_PATH,
    PATH: process.env.PATH,
  };
  t.after(() => {
    for (const [key, value] of Object.entries(env)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
  process.env.CODEX_SECURITY_STATE_DIR = path.join(root, "state");
  return root;
}

test("an unsupported workbench write is neither acknowledged nor retried", async (t) => {
  const root = await fixture(t);
  const { savedScanCommand } = await workbench(root);
  await assert.rejects(
    savedScanCommand("get-scan", { checkTarget: false }),
    /checkTarget/,
  );
  await mkdir(path.join(root, "mcp"));
  for (const flag of ["requiresCompatibility", "requiresPython"]) {
    await writeFile(
      path.join(root, "mcp/helpers.mjs"),
      `
      import { appendFileSync } from "node:fs";
      appendFileSync("calls", "x");
      console.log(JSON.stringify({${flag}: true}));
    `,
    );
    await assert.rejects(
      savedScanCommand("set-finding-triage", {}),
      /does not support this operation/,
    );
  }
  assert.equal(await readFile(path.join(root, "calls"), "utf8"), "xx");
});

async function fixtureWorkbench(root: string) {
  await mkdir(path.join(root, "mcp"));
  await writeFile(
    path.join(root, "mcp/helpers.mjs"),
    `
    import {readFileSync} from "node:fs";
    import {parseArgs} from "node:util";
    const {args}=JSON.parse(readFileSync(0,"utf8"));
    const options={"scan-id":{type:"string"},"worker-id":{type:"string"},"result-manifest-path":{type:"string"},"no-new-streak":{type:"string"},"consecutive-errors":{type:"string"},"input-worker-id":{type:"string",multiple:true}};
    console.log(JSON.stringify({node:process.execPath,configured:process.env.CODEX_MCP_NODE_PATH,values:parseArgs({args:args.slice(1),options}).values}));
  `,
  );
  return workbench(root);
}

await test("workbench helpers use the active runtime with an empty PATH", async (t) => {
  const root = await fixture(t);
  const { runWorkbench: execute } = await fixtureWorkbench(root);
  process.env.PATH = "";
  for (const configured of [undefined, "", path.join(root, "selected node")]) {
    if (configured === undefined) delete process.env.CODEX_MCP_NODE_PATH;
    else process.env.CODEX_MCP_NODE_PATH = configured;
    const result = await execute(["database-info"]);
    assert.equal(result.node, process.execPath);
    assert.equal(result.configured, configured || process.execPath);
    assert.equal(process.env.CODEX_MCP_NODE_PATH, configured);
  }
});

await test("alternate plugins receive workbench scalar arguments literally", async (t) => {
  const root = await fixture(t);
  const { savedScanCommand } = await fixtureWorkbench(root);
  const workerIds = [
    "--help",
    "-",
    "",
    "λ 日本語😀\n\0",
    "-key=value",
    "x".repeat(200_000),
    "--help",
  ];
  const result = await savedScanCommand("record-deep-scan-iteration", {
    scanId: randomUUID(),
    workerId: randomUUID(),
    resultManifestPath: "--result.json",
    noNewStreak: 1,
    consecutiveErrors: 0,
    inputWorkerId: workerIds,
  });
  assert.equal(result.values["result-manifest-path"], "--result.json");
  assert.deepEqual(result.values["input-worker-id"], workerIds);
});

const { runWorkbench: run } = await workbench();

await test("argv preserves NUL, newlines and valid Unicode while replacing lone surrogates", async (t) => {
  const root = await fixture(t);
  const target = path.join(root, "target");
  await mkdir(target);
  const userContext = "--context\0café\n".repeat(20_000).trim();
  const workspace = await run(
    workbenchArgs("create-workspace", {
      workspaceId: randomUUID(),
      targetPath: target,
      targetTitle: "--message\0café\n日本語😀high\ud800low\udfff",
      userContext,
    }),
  );
  assert.equal(
    workspace.targetTitle,
    "--message\0café\n日本語😀high\ufffdlow\ufffd",
  );
  assert.equal(workspace.userContext, userContext);

  const replacement = path.join(root, "target-\ufffd");
  await mkdir(replacement);
  if (!["win32", "darwin"].includes(process.platform)) {
    await mkdir(
      Buffer.concat([
        Buffer.from(path.join(root, "target-")),
        Buffer.from([0xff]),
      ]),
    );
  }
  const inspected = await run([
    "inspect-target",
    "--target-path",
    path.join(root, "target-\udcff"),
  ]);
  assert.equal(inspected.targetPath, replacement);
});

await test("artifact framing preserves binary stdin and concise contract errors", async (t) => {
  const root = await fixture(t);
  const args = ["--artifact-root", root + path.sep, "--artifact-path"];
  const binary = Buffer.from([0xff, 0x00, 0x0a, 0x0d, 0xfe]);
  await assert.rejects(
    run(
      ["save-artifact", "--artifact-root", root, "--artifact-p=raw.bin"],
      binary,
    ),
    /unrecognized arguments: --artifact-p/,
  );
  await run(
    ["save-artifact", "--artifact-root", root, "--artifact-path=raw.bin"],
    binary,
  );
  const saved = await run(["read-artifact", ...args, "raw.bin"]);
  assert.deepEqual(Buffer.from(saved.content, "base64"), binary);
  await assert.rejects(
    run(["read-artifact", ...args, "missing.bin"]),
    (error: Error) => {
      assert.match(
        error.message,
        /Saved artifact(?: not found: missing\.bin|: expected a file inside the scan directory)/,
      );
      assert.doesNotMatch(error.message, /\n\s*at /);
      return true;
    },
  );
});

await test("artifact roots allow relative spellings but reject links and traversal", async (t) => {
  const root = await fixture(t);
  const bytes = Buffer.from([0xff, 0x00, 0xfe]);
  function run(command: string, directory: string, input?: Buffer) {
    return spawnSync(
      process.execPath,
      [
        workbenchPath,
        command,
        "--artifact-root",
        directory,
        "--artifact-path",
        "raw.bin",
      ],
      { cwd: root, input },
    );
  }
  for (const directory of [".", "artifacts/"]) {
    await mkdir(path.join(root, directory), { recursive: true });
    const saved = run("save-artifact", directory, bytes);
    assert.equal(saved.status, 0, saved.stderr.toString());
    assert.deepEqual(JSON.parse(saved.stdout.toString()), {
      path: path.join(directory, "raw.bin"),
    });
    const read = run("read-artifact", directory);
    assert.equal(read.status, 0, read.stderr.toString());
    assert.deepEqual(JSON.parse(read.stdout.toString()), {
      content: bytes.toString("base64"),
    });
  }
  await symlink(root, path.join(root, "alias"), "junction");
  for (const directory of ["alias/", "alias/artifacts", "alias/../artifacts"]) {
    assert.notEqual(run("read-artifact", directory).status, 0);
    assert.notEqual(
      run("save-artifact", directory, Buffer.from("changed")).status,
      0,
    );
  }
  assert.deepEqual(await readFile(path.join(root, "raw.bin")), bytes);
  assert.deepEqual(await readFile(path.join(root, "artifacts/raw.bin")), bytes);
});

await test("large saved context retains cancellation results and diagnostics", async (t) => {
  const root = await fixture(t);
  const target = path.join(root, "target");
  await mkdir(target);
  await writeFile(path.join(target, "example.ts"), "const value = 1;\n");
  const userContext = "--context\0café\n" + "x".repeat(1_500_000);
  const { deepScan } = await run(
    workbenchArgs("begin-deep-scan", {
      targetPath: target,
      scope: ".",
      threadId: "owner",
      scanRoot: path.join(root, "scans"),
      userContextStdin: true,
    }),
    Buffer.from(userContext),
  );
  const identity = ["--scan-id", deepScan.scanId];
  const read = async () =>
    (await run(["get-scan", ...identity])).workspace.results;
  const current = await read();
  assert.equal(current.userContext, userContext);
  assert.equal(current.progress.status, "running");
  await run(["cancel-scan", ...identity]);
  assert.equal((await read()).progress.status, "canceled");
  await assert.rejects(
    run(["cancel-scan", "--scan-id", randomUUID()]),
    (error: Error) => {
      assert.match(error.message, /Codex Security scan not found/);
      const cause = error.cause as { code: number; stderr: string };
      assert.equal(error.message, cause.stderr.trim());
      assert.ok(cause.code > 0);
      return true;
    },
  );
});

await test(
  "relative workbench state follows plugin symlinks before parent components",
  { skip: process.platform === "win32" },
  async (t) => {
    const root = await fixture(t);
    await mkdir(path.join(root, "mcp"));
    await mkdir(path.join(root, "other", "nested"), { recursive: true });
    await symlink(
      path.join(root, "other", "nested"),
      path.join(root, "linked"),
    );
    await writeFile(
      path.join(root, "mcp", "helpers.mjs"),
      `
    import {readFileSync} from "node:fs";
    console.log(readFileSync(0,"utf8"));
  `,
    );
    process.env.CODEX_SECURITY_STATE_DIR = "linked/../state";
    const { runWorkbench: execute } = await workbench(root);
    const result = await execute(["database-info"]);
    assert.equal(result.stateDirectory, path.join(root, "other", "state"));
    assert.equal(result.configuredState, root + "/linked/../state");
    const { scanRoot } = await importSource("src/workbench-client.ts", {
      define: {
        __dirname: JSON.stringify(path.join(root, "mcp")),
        "process.env.CODEX_SECURITY_PLUGIN_ROOT": JSON.stringify(root),
        "process.env.CODEX_SECURITY_SCAN_ROOT": JSON.stringify(
          "linked/../artifacts",
        ),
      },
    });
    assert.equal(await scanRoot(), path.join(root, "other", "artifacts"));
  },
);
