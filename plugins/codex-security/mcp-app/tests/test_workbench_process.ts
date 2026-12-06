import { fixturePython } from "./support/python.ts";
import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { createHash, randomUUID } from "node:crypto";
import path from "node:path";
import {
  mkdir,
  readFile,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import { importSource } from "./import-module.ts";

const { workbenchArgs } = await importSource("src/workbench-arguments.ts");
const source = path.resolve(import.meta.dirname, "../..");
async function workbench(root = source) {
  const { runWorkbench } = await importSource("src/workbench-client.ts", {
    define: { "process.env.CODEX_SECURITY_PLUGIN_ROOT": JSON.stringify(root) },
  });
  return runWorkbench;
}

async function fixture(t: TestContext, python = fixturePython) {
  const root = await temporaryDirectory("workbench-process-", true);
  t.after(() => rm(root, { recursive: true, force: true }));
  const env = {
    CODEX_HOME: process.env.CODEX_HOME,
    CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH:
      process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH,
    CODEX_SECURITY_PYTHON_COMMAND: process.env.CODEX_SECURITY_PYTHON_COMMAND,
    CODEX_SECURITY_STATE_DIR: process.env.CODEX_SECURITY_STATE_DIR,
    CODEX_MCP_NODE_PATH: process.env.CODEX_MCP_NODE_PATH,
    PATH: process.env.PATH,
    PYTHONPATH: process.env.PYTHONPATH,
    PYTHONUSERBASE: process.env.PYTHONUSERBASE,
  };
  t.after(() => {
    for (const [key, value] of Object.entries(env)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
  process.env.CODEX_SECURITY_PYTHON_COMMAND = python;
  process.env.CODEX_SECURITY_STATE_DIR = path.join(root, "state");
  return root;
}

async function userSitePython(): Promise<string> {
  // A caller's virtualenv may intentionally disable user-site imports.
  const { stdout } = await promisify(execFile)(fixturePython, [
    "-I",
    "-X",
    "utf8",
    "-B",
    "-c",
    "import sys; print(sys._base_executable)",
  ]);
  return stdout.trim();
}

async function fixtureWorkbench(root: string, source: string) {
  await mkdir(path.join(root, "scripts"));
  await writeFile(path.join(root, "scripts", "workbench_db.py"), source);
  return workbench(root);
}

await test("Python compressed-rollout reads inherit the plugin Node without Node on PATH", async (t) => {
  const root = await fixture(t, await userSitePython());
  const rollout = path.join(root, "rollout.jsonl.zst");
  await writeFile(
    rollout,
    Buffer.from(
      "KLUv/SA2sQEAeyJ0eXBlIjoic2Vzc2lvbl9tZXRhIiwicGF5bG9hZCI6eyJpZCI6ImNvbXByZXNzZWQifX0K",
      "base64",
    ),
  );
  const scripts = path.resolve(
    import.meta.dirname,
    "../../../../sdk/typescript/_bundled_plugin/scripts",
  );
  const execute = await fixtureWorkbench(
    root,
    `import json, os, sys
from pathlib import Path
sys.path.insert(0, ${JSON.stringify(scripts)})
from workbench_scan_usage import _rollout_lines
def main():
    with _rollout_lines(Path(sys.argv[1])) as source:
        contents = b"".join(source).decode("utf-8")
    print(json.dumps({"contents": contents, "node": os.environ["CODEX_MCP_NODE_PATH"]}))
`,
  );
  process.env.PATH = "";
  for (const configured of [undefined, ""]) {
    if (configured === undefined) delete process.env.CODEX_MCP_NODE_PATH;
    else process.env.CODEX_MCP_NODE_PATH = configured;
    const result = await execute([rollout]);
    assert.equal(result.node, process.execPath);
    assert.equal(
      result.contents,
      '{"type":"session_meta","payload":{"id":"compressed"}}\n',
    );
    assert.equal(process.env.CODEX_MCP_NODE_PATH, configured);
  }
});

await test("workbench scalar arguments reach the Python parser literally", async (t) => {
  const root = await fixture(t);
  const scripts = path.resolve(import.meta.dirname, "../../scripts");
  const executeParser = await fixtureWorkbench(
    root,
    `import json, sys
sys.path.insert(0, ${JSON.stringify(scripts)})
from workbench_cli import parse_args
def main():
    print(json.dumps(vars(parse_args("argument transport"))))
`,
  );
  const workerIds = [
    "--help",
    "-",
    "",
    "λ 日本語😀\n\0",
    "-key=value",
    "x".repeat(200_000),
    "--help",
  ];
  const result = await executeParser(
    workbenchArgs("record-deep-scan-iteration", {
      scanId: randomUUID(),
      workerId: randomUUID(),
      resultManifestPath: "--result.json",
      noNewStreak: 1,
      consecutiveErrors: 0,
      inputWorkerId: workerIds,
    }),
  );
  assert.equal(result.result_manifest_path, "--result.json");
  assert.deepEqual(result.input_worker_id, workerIds);
});

await test("only isolated workbench calls bypass startup hooks and user dependencies", async (t) => {
  const python = await userSitePython();
  const root = await fixture(t, python);
  const modules = path.join(root, "modules");
  const userBase = path.join(root, "user-base");
  process.env.PYTHONPATH = modules;
  process.env.PYTHONUSERBASE = userBase;
  const { stdout } = await promisify(execFile)(python, [
    "-X",
    "utf8",
    "-B",
    "-c",
    "import site; print(site.getusersitepackages())",
  ]);
  const userSite = stdout.trim();
  await mkdir(modules);
  await mkdir(userSite, { recursive: true });
  const hooks = path.join(root, "hooks");
  for (const [dir, hook] of [
    [modules, "sitecustomize"],
    [userSite, "usercustomize"],
  ]) {
    await writeFile(
      path.join(dir, hook + ".py"),
      `with open(${JSON.stringify(hooks)}, "a") as log: log.write("${hook} ")`,
    );
  }
  await writeFile(
    path.join(userSite, "fixture_dependency.py"),
    'VALUE="from user site"',
  );
  const execute = await fixtureWorkbench(
    root,
    `import json, sys
try:
    from fixture_dependency import VALUE
except ModuleNotFoundError:
    VALUE = None
def main():
    print(json.dumps({"value": VALUE, "bytecode": not sys.dont_write_bytecode}))
`,
  );
  assert.deepEqual(await execute(["list-scans"]), {
    value: "from user site",
    bytecode: false,
  });
  assert.equal(await readFile(hooks, "utf8"), "sitecustomize usercustomize ");
  await rm(hooks);
  assert.deepEqual(
    await execute(["list-scans"], undefined, { isolatedPython: true }),
    { value: null, bytecode: false },
  );
  await assert.rejects(stat(hooks), { code: "ENOENT" });
  assert.equal(process.env.PYTHONPATH, modules);
  assert.equal(process.env.PYTHONUSERBASE, userBase);
});

const run = await workbench();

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
  const args = ["--artifact-root", root, "--artifact-path"];
  const binary = Buffer.from([0xff, 0x00, 0x0a, 0x0d, 0xfe]);
  await run(["save-artifact", ...args, "raw.bin"], binary);
  const saved = await run(["read-artifact", ...args, "raw.bin"]);
  assert.deepEqual(Buffer.from(saved.content, "base64"), binary);
  await assert.rejects(
    run(["read-artifact", ...args, "missing.bin"]),
    (error: Error) => {
      assert.match(
        error.message,
        /Saved artifact: expected a file inside the scan directory/,
      );
      assert.doesNotMatch(error.message, /Traceback/);
      return true;
    },
  );
});

await test("large saved context retains cancellation results and diagnostics", async (t) => {
  const root = await fixture(t);
  const target = path.join(root, "target");
  await mkdir(target);
  await writeFile(path.join(target, "example.py"), "value = 1\n");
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

await test("native scan starts record the MCP host's selected instruction bundle", async (t) => {
  const root = await fixture(t);
  const state = path.join(root, "state");
  const target = path.join(root, "target");
  const scanRoot = path.join(root, "scans");
  const pluginRoot = path.join(root, "plugin");
  await mkdir(path.join(pluginRoot, "skills"), { recursive: true });
  await mkdir(path.join(pluginRoot, "references"));
  const instructions = "Synthetic scan instructions.\n";
  await writeFile(path.join(pluginRoot, "references/audit.md"), instructions);
  await symlink(
    path.resolve(import.meta.dirname, "../../scripts"),
    path.join(pluginRoot, "scripts"),
    "junction",
  );
  process.env.CODEX_HOME = path.join(root, "home");
  process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH = path.join(
    root,
    "config.toml",
  );
  const runWorkbench = await workbench(pluginRoot);
  await mkdir(target);
  await writeFile(path.join(target, "example.py"), "value = 1");
  const workspaceId = randomUUID();
  await runWorkbench(workbenchArgs("create-workspace", { workspaceId }));
  await runWorkbench(
    workbenchArgs("save-workspace", {
      workspaceId,
      targetPath: target,
      scope: ".",
      mode: "standard",
    }),
  );
  await runWorkbench(workbenchArgs("start-scan", { workspaceId, scanRoot }));
  for (const command of [
    "start-prompt-only-scan",
    "start-headless-standard-scan",
    "begin-deep-scan",
  ]) {
    await runWorkbench(
      workbenchArgs(command, {
        targetPath: target,
        threadId: randomUUID(),
        scope: ".",
        scanRoot,
        mode: command === "start-prompt-only-scan" ? "standard" : undefined,
      }),
    );
  }
  const db = new DatabaseSync(path.join(state, "workbench.sqlite3"), {
    readOnly: true,
  });
  try {
    const rows = db.prepare("SELECT instruction_digest FROM scans").all();
    const expected = createHash("sha256")
      .update("references/audit.md\0")
      .update(createHash("sha256").update(instructions).digest())
      .digest("hex");
    assert.deepEqual(
      rows.map((row) => row.instruction_digest),
      Array(4).fill(`sha256:${expected}`),
    );
  } finally {
    db.close();
  }
});
