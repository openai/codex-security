import assert from "node:assert/strict";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { applicationRoot, buildServer } from "./build-server.ts";
import { fixturePython } from "./support/python.ts";
import { startRpcServer } from "./support/rpc-server.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

test("hosted Standard registration can skip fingerprint revalidation", async (t) => {
  const root = await temporaryDirectory("standard-revalidation-");
  t.after(() => rm(root, { recursive: true, force: true }));
  const bundle = join(root, "server.cjs");
  await buildServer(bundle);
  const pluginRoot = resolve(applicationRoot, "..");
  const manifest = JSON.parse(
    await readFile(join(pluginRoot, ".mcp.json"), "utf8"),
  );
  assert.ok(
    manifest.mcpServers["codex-security"].env_vars.includes(
      "CODEX_SECURITY_SKIP_REVALIDATION",
    ),
  );
  await mkdir(join(root, "scripts"));
  await writeFile(
    join(root, "scripts/workbench_db.py"),
    `import json, os, runpy, sys
from pathlib import Path

namespace = runpy.run_path(${JSON.stringify(join(pluginRoot, "scripts/workbench_db.py"))})
ContractError = namespace["ContractError"]

def main():
    if sys.argv[1] in {"start-headless-standard-scan", "start-prompt-only-scan"}:
        with Path(os.environ["WORKBENCH_CALLS"]).open("a") as log:
            log.write(json.dumps(sys.argv[1:]) + "\\n")
    namespace["main"]()
`,
  );
  const targetPath = join(root, "target");
  await mkdir(targetPath);
  await writeFile(join(targetPath, "fixture.py"), "print('fixture')\n");
  const projectConfigPath = join(root, "project.yaml");
  await writeFile(projectConfigPath, "scan:\n  mode: standard\n");

  for (const setting of [undefined, "1"]) {
    await t.test(setting === "1" ? "hosted opt-in" : "default", async (t) => {
      const state = join(root, setting ?? "default");
      await mkdir(state);
      const workbenchLog = join(state, "workbench-calls.jsonl");
      const server = startRpcServer({
        command: process.execPath,
        args: [bundle, "--stdio"],
        env: {
          ...process.env,
          CODEX_SECURITY_PLUGIN_ROOT: root,
          CODEX_SECURITY_PYTHON_COMMAND: fixturePython,
          CODEX_SECURITY_STATE_DIR: join(state, "state"),
          CODEX_SECURITY_SCAN_ROOT: join(state, "scans"),
          CODEX_SECURITY_SKIP_REVALIDATION: setting,
          WORKBENCH_CALLS: workbenchLog,
        },
      });
      t.after(() => server.stop());
      await server.initialize("standard-revalidation");
      let id = 1;
      const start = async (threadId: string, configured = false) => {
        await writeFile(workbenchLog, "");
        const result = await server.callSuccessfulTool(++id, {
          name: "start_codex_security_standard_scan",
          arguments: {
            targetPath,
            ...(configured ? { projectConfigPath } : {}),
          },
          _meta: { "openai/threadId": threadId },
        });
        return result.structuredContent;
      };
      const assertCalls = async (
        count = 1,
        command = "start-headless-standard-scan",
      ) => {
        const calls = (await readFile(workbenchLog, "utf8"))
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line) as string[]);
        assert.deepEqual(
          calls.map((args) => args[0]),
          Array(count).fill(command),
        );
        for (const args of calls) {
          assert.equal(
            args.includes("--skip-revalidation"),
            setting === "1" && command === "start-headless-standard-scan",
          );
        }
      };

      const created = await start("owner");
      assert.equal(created.startDisposition, "created");
      await assertCalls();
      const joined = await start("owner");
      assert.equal(joined.startDisposition, "joined");
      assert.equal(joined.scanId, created.scanId);
      await assertCalls();

      // Exercise both the join-only probe and creation with selected project config.
      const configured = await start("configured-owner", true);
      assert.equal(configured.startDisposition, "created");
      assert.notEqual(configured.scanId, created.scanId);
      await assertCalls(2);
      const configuredJoin = await start("configured-owner", true);
      assert.equal(configuredJoin.startDisposition, "joined");
      assert.equal(configuredJoin.scanId, configured.scanId);
      await assertCalls();

      await writeFile(workbenchLog, "");
      await server.callSuccessfulTool(++id, {
        name: "start_codex_security_prompt_only_scan",
        arguments: { targetPath, scope: ".", mode: "standard" },
        _meta: { "openai/threadId": "prompt-owner" },
      });
      await assertCalls(1, "start-prompt-only-scan");
    });
  }
});
