import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { rm, symlink } from "node:fs/promises";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { assertNoError } from "./assertions.ts";
import { fixturePython } from "./support/python.ts";
import { startRpcServer } from "./support/rpc-server.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const plugin = resolve(
  process.env.CODEX_SECURITY_TEST_PLUGIN_ROOT ??
    join(import.meta.dirname, "../../../../sdk/typescript/_bundled_plugin"),
);

test("packaged MCP and standalone reader select runtime instructions", async (t) => {
  const root = await temporaryDirectory("skill-runtime-");
  t.after(() => rm(root, { recursive: true, force: true }));
  const linked = join(root, "linked plugin");
  await symlink(plugin, linked, "junction");
  const reader = join(linked, "scripts", "skill_runtime.mjs");
  const server = startRpcServer({
    command: process.execPath,
    args: [join(plugin, "mcp", "server.mjs"), "--stdio"],
    env: { ...process.env, CODEX_SECURITY_PLUGIN_ROOT: plugin },
  });
  t.after(() => server.stop());
  assertNoError(await server.initialize("codex-mcp-client"));

  let id = 2;
  const instructions = (topic: string, clientSurface?: "desktop") =>
    server.callTool(id++, {
      name: "get_codex_security_skill_instructions",
      arguments: { topic, clientSurface },
    });
  for (const surface of [undefined, "desktop"] as const) {
    for (const [topic, start] of [
      ["standard-scan", surface ? "prompt_only" : "standard"],
      ["diff-scan", "prompt_only"],
      ["deep-scan", "deep"],
    ] as const) {
      const response = await instructions(topic, surface);
      assertNoError(response);
      const text: string = response.result.content[0].text;
      assert.match(text, /get_codex_security_scan_context/);
      assert.equal(text.includes("::code-comment"), surface === "desktop");
      assert.deepEqual(
        new Set(text.match(/\bstart_codex_security_\w+_scan\b/g)),
        new Set([`start_codex_security_${start}_scan`]),
      );
      for (const tool of [
        "record_codex_security_scan_draft",
        "complete_codex_security_scan",
      ])
        assert.equal(text.includes(tool), topic !== "deep-scan", tool);
      if (topic === "deep-scan") {
        assert.match(text, /\brequest_user_input_async\b/);
        assert.match(text, /“Start another Deep Scan\?”/);
        assert.match(text, /\bconfirmedConcurrentScanIds\b/);
      }
      if (topic === "standard-scan" || topic === "deep-scan") {
        const args = surface ? [reader, topic, surface] : [reader, topic];
        assert.equal(
          execFileSync(process.execPath, args, { encoding: "utf8" }),
          text,
        );
      }
    }
  }
  for (const stage of ["generate", "apply", "verify"]) {
    const response = await instructions(`workbench-${stage}`);
    assertNoError(response);
    const text: string = response.result.content[0].text;
    assert.match(text, /set_codex_security_finding_remediation/);
    assert.deepEqual(
      text.toLowerCase().match(/^### (generate|apply|verify)\b/gm),
      [`### ${stage}`],
    );
  }
  const command = await instructions("scope-binding", "desktop");
  assertNoError(command);
  const text: string = command.result.content[0].text;
  assert.match(text, /--helper bind-repo-scopes/);
  assert.equal(text.includes("cmd.exe"), process.platform === "win32");
  assert.doesNotMatch(text, /::code-comment/);

  const recovery = await instructions("recover-scan-results");
  assertNoError(recovery);
  const block = /```\w+\r?\n([\s\S]*?)\r?\n```/.exec(
    recovery.result.content[0].text,
  );
  assert.ok(block);
  const script = block[1].replace("<plugin_dir>", "linked plugin") + " --help";
  const windows = process.platform === "win32";
  const help = execFileSync(
    windows ? "powershell.exe" : "sh",
    windows ? ["-NoProfile", "-Command", script] : ["-c", script],
    {
      cwd: root,
      encoding: "utf8",
      env: {
        ...process.env,
        CODEX_SECURITY_PYTHON_COMMAND: fixturePython,
        PYTHON: join(root, "missing-python"),
        PYTHONDONTWRITEBYTECODE: "1",
      },
    },
  );
  assert.match(help, /retained checkpoints/);

  const invalid = await instructions("../plugin-files");
  assert.ok(invalid.result?.isError || invalid.error);
});
