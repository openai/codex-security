import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import {
  cpSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { test } from "node:test";

import { saveCase } from "./case.mjs";
import { investigate } from "./evidence.mjs";

test("Codex discovers the plugin skill and reads a filtered hunt without a model turn", async (t) => {
  const home = mkdtempSync(join(tmpdir(), "activity-discovery-"));
  t.after(() => rmSync(home, { recursive: true }));
  const codex = join(home, ".codex");
  const plugin = join(codex, "plugins/cache/local/codex-security/0.1.0");
  for (const path of [
    ".codex-plugin/plugin.json",
    "skills/check-for-activity",
  ]) {
    cpSync(
      new URL("../../plugins/codex-security/" + path, import.meta.url),
      join(plugin, path),
      { recursive: true },
    );
  }
  writeFileSync(
    join(codex, "config.toml"),
    '[plugins."codex-security@local"]\nenabled = true\n',
  );

  const hunt = investigate({ revision: "a".repeat(40), scenario: "filtered" });
  saveCase(home, hunt);
  const override = readFileSync(
    join(home, "codex-override.txt"),
    "utf8",
  ).trimEnd();
  const child = spawn("codex", ["-c", override, "app-server"], {
    cwd: home,
    env: {
      HOME: home,
      CODEX_HOME: codex,
      PATH: process.env.PATH,
      HTTP_PROXY: "http://127.0.0.1:1",
      HTTPS_PROXY: "http://127.0.0.1:1",
    },
    stdio: ["pipe", "pipe", "ignore"],
  });
  try {
    await once(child, "spawn");
  } catch (error) {
    if (error.code === "ENOENT") return t.skip("Codex is not installed");
    throw error;
  }
  const closed = once(child, "close");
  const timer = setTimeout(() => child.kill(), 10000);
  const send = (message) => child.stdin.write(JSON.stringify(message) + "\n");
  const lines = createInterface({ input: child.stdout })[
    Symbol.asyncIterator
  ]();
  async function call(method, params) {
    send({ id: method, method, params });
    while (true) {
      const { value, done } = await lines.next();
      assert.ok(!done, "Codex exited during " + method);
      const msg = JSON.parse(value);
      if (msg.id !== method) continue;
      assert.ifError(msg.error);
      return msg.result;
    }
  }
  try {
    const init = await call("initialize", {
      clientInfo: { name: "activity-test", version: "0.1" },
      capabilities: { experimentalApi: true },
    });
    const version = init.userAgent.match(/\/0\.(\d+)\./);
    if (version && Number(version[1]) < 163)
      return t.skip("This app-server test uses Codex 0.163 or later.");
    send({ method: "initialized" });
    const { data } = await call("skills/list", { cwds: [home] });
    const skill = data[0].skills.find(
      (s) => s.name === "codex-security:check-for-activity",
    );
    assert.ok(
      skill?.enabled,
      "Codex should list and enable check-for-activity",
    );
    assert.equal(skill.scope, "user");
    assert.equal(skill.interface.displayName, "Check for activity");
    assert.match(skill.interface.defaultPrompt, /check-for-activity/);

    const { thread } = await call("thread/start", {
      cwd: home,
      ephemeral: true,
      sandbox: "read-only",
      approvalPolicy: "never",
    });
    const server = "splunk_case";
    const threadId = thread.id;
    const status = await call("mcpServerStatus/list", {
      serverName: server,
      threadId,
      detail: "toolsAndAuthOnly",
    });
    const tools = status.data.find((s) => s.name === server)?.tools;
    assert.ok(tools?.preview_hunt && tools.check_activity);
    const result = await call("mcpServer/tool/call", {
      threadId,
      server,
      tool: "check_activity",
      arguments: { cve: hunt.cve },
    });
    assert.deepEqual(result.structuredContent.hunt, hunt);
    assert.equal(hunt.search.coverage, "partial");
  } finally {
    child.stdin.end();
    await closed;
    clearTimeout(timer);
  }
});
