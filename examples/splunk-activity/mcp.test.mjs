import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { test } from "node:test";
import { saveCase } from "./case.mjs";
import { mkdtempSync, rmSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { investigate, plan } from "./evidence.mjs";

const require = createRequire(
  new URL("../../plugins/codex-security/mcp-app/package.json", import.meta.url),
);
const { Client } = require("@modelcontextprotocol/sdk/client/index.js");
const {
  StdioClientTransport,
} = require("@modelcontextprotocol/sdk/client/stdio.js");

test("MCP can inspect and check only the pinned synthetic hunt", async (t) => {
  const revision = "a".repeat(40);
  const scenario = "gap";
  const client = new Client({ name: "demo-test", version: "1.0.0" });
  t.after(() => client.close());
  const dir = mkdtempSync(join(tmpdir(), "mcp-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const server = saveCase(dir, investigate({ revision, scenario }));
  await client.connect(new StdioClientTransport(server));
  appendFileSync(join(dir, "evidence.json"), " ");
  assert.notEqual(spawnSync(server.command, server.args).status, 0);
  const { tools } = await client.listTools();
  assert.deepEqual(
    tools.map((tool) => tool.name),
    ["preview_hunt", "check_activity"],
  );
  assert.ok(tools.every((tool) => tool.annotations.readOnlyHint));
  const preview = await client.callTool({ name: "preview_hunt" });
  assert.deepEqual(JSON.parse(preview.content[0].text), {
    synthetic: true,
    revision,
    job: "fixture-gap",
    ...plan,
  });

  const check = (args) =>
    client.callTool({ name: "check_activity", arguments: args });
  for (const args of [
    {},
    { cve: "other" },
    { cve: plan.case, scenario: "reached" },
  ]) {
    assert.equal((await check(args)).isError, true);
  }
  const response = await check({ cve: plan.case });
  assert.deepEqual(
    JSON.parse(response.content[0].text),
    investigate({ revision, scenario }),
  );
});
