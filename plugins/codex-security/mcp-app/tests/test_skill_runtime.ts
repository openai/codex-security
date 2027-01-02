import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { rm, symlink } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { assertNoError } from "./assertions.ts";
import { installedPlugin, serverPath } from "./support/commands.ts";
import { startRpcServer } from "./support/rpc-server.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

test("packaged MCP and standalone reader select runtime instructions", async (t) => {
  const root = await temporaryDirectory("skill-runtime-");
  t.after(() => rm(root, { recursive: true, force: true }));
  const linked = join(root, "linked plugin");
  await symlink(installedPlugin, linked, "junction");
  const reader = join(linked, "scripts", "skill_runtime.mjs");
  const server = startRpcServer({
    command: process.execPath,
    args: [serverPath, "--stdio"],
    env: { ...process.env, CODEX_SECURITY_PLUGIN_ROOT: installedPlugin },
  });
  t.after(() => server.stop());
  assertNoError(await server.initialize("codex-mcp-client"));

  let id = 2;
  const call = (topic: string, clientSurface?: "desktop") =>
    server.callTool(id++, {
      name: "get_codex_security_skill_instructions",
      arguments: { topic, clientSurface },
    });
  const instructions = async (
    topic: string,
    surface?: "desktop",
  ): Promise<string> => {
    const response = await call(topic, surface);
    assertNoError(response);
    return response.result.content[0].text;
  };
  for (const [topic, surface, start] of [
    ["standard-scan", undefined, "standard"],
    ["standard-scan", "desktop", "prompt_only"],
    ["diff-scan", undefined, "prompt_only"],
    ["diff-scan", "desktop", "prompt_only"],
    ["deep-scan", undefined, "deep"],
    ["deep-scan", "desktop", "deep"],
  ] as const) {
    const text = await instructions(topic, surface);
    assert.equal(text.match(/get_codex_security_scan_context/g)?.length, 1);
    const [resume, launch] = text.split("For a new scan without an ID,");
    assert.match(resume, /scanId.*get_codex_security_scan_context/);
    assert.match(resume, /status-only.*just `scanId`.*progress.*stop/);
    assert.match(resume, /ID.*handoffClaimToken.*scan\.progress\.status/);
    assert.match(resume, /Never start a replacement scan/);
    assert.match(resume, /rejected.*stop/);
    assert.match(
      resume,
      /Deep, workbench-backed Diff or explicitly requested Standard/,
    );
    assert.match(
      resume,
      /get_codex_security_completed_scan.*scanId.*handoffClaimToken.*validation/,
    );
    assert.match(
      resume,
      /validation\.retryable.*true.*user explicitly requests.*complete_codex_security_scan.*same identity/,
    );
    assert.match(resume, /Leave SDK completion to the SDK/);
    assert.match(resume, /read fails.*stop.*validation/);
    assert.match(resume, /scan\.mode.*scan\.progress\.phase.*rejoin/);
    assert.match(resume, /Cancel only on explicit user request/);
    assert.doesNotMatch(resume, /start_codex_security_/);
    if (topic === "deep-scan") {
      assert.match(
        launch,
        /start_codex_security_deep_scan\(\{ scanId, handoffClaimToken\? \}\)/,
      );
      assert.match(launch, /returnScanIdEarly: true/);
    } else if (start === "prompt_only") {
      assert.ok(launch.includes(`mode: "${topic.split("-")[0]}"`));
    }
    assert.equal(text.includes("::code-comment"), surface === "desktop");
    assert.deepEqual(
      new Set(launch.match(/\bstart_codex_security_\w+_scan\b/g)),
      new Set([`start_codex_security_${start}_scan`]),
    );
    for (const tool of [
      "record_codex_security_scan_draft",
      "complete_codex_security_scan",
    ])
      assert.equal(launch.includes(tool), topic !== "deep-scan", tool);
    const args = surface ? [reader, topic, surface] : [reader, topic];
    assert.equal(
      execFileSync(process.execPath, args, { encoding: "utf8" }),
      text,
    );
  }
  for (const stage of ["generate", "apply", "verify"]) {
    const text = await instructions(`workbench-${stage}`);
    assert.doesNotMatch(text, /Never start a replacement scan/);
    assert.match(text, /set_codex_security_finding_remediation/);
    assert.deepEqual(
      text.toLowerCase().match(/^### (generate|apply|verify)\b/gm),
      [`### ${stage}`],
    );
  }
  const text = await instructions("scope-binding", "desktop");
  assert.match(text, /--helper bind-repo-scopes/);
  assert.equal(text.includes("cmd.exe"), process.platform === "win32");
  assert.doesNotMatch(text, /::code-comment/);

  const recovery = await instructions("recover-scan-results");
  const block = /```\w+\r?\n([\s\S]*?)\r?\n```/.exec(recovery);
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
      },
    },
  );
  assert.match(help, /retained checkpoints/);

  const invalid = await call("../plugin-files");
  assert.ok(invalid.result?.isError || invalid.error);
});
