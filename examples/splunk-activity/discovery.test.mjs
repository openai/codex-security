import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { cpSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { test } from "node:test";

test("Codex discovers the enabled plugin skill without a model session", async (t) => {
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

  const child = spawn("codex", ["app-server"], {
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
  const output = createInterface({ input: child.stdout });
  let skill;
  try {
    send({
      id: 0,
      method: "initialize",
      params: { clientInfo: { name: "activity-test", version: "0.1" } },
    });
    for await (const line of output) {
      const { id, result, error } = JSON.parse(line);
      assert.ifError(error);
      if (id === 0) {
        send({ method: "initialized" });
        send({ id: 1, method: "skills/list", params: { cwds: [home] } });
      }
      if (id === 1) {
        skill = result.data[0].skills.find(
          (s) => s.name === "codex-security:check-for-activity",
        );
        break;
      }
    }
  } finally {
    child.stdin.end();
    await closed;
    clearTimeout(timer);
  }
  assert.ok(skill?.enabled, "Codex should list and enable check-for-activity");
  assert.equal(skill.scope, "user");
  assert.equal(skill.interface.displayName, "Check for activity");
  assert.match(skill.interface.defaultPrompt, /check-for-activity/);
});
