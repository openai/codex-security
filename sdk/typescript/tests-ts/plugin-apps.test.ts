import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { PLUGIN_ROOT } from "./plugin-root.js";

test("hosted connectors are optional and security access uses the plugin MCP server", () => {
  const { apps } = JSON.parse(
    readFileSync(join(PLUGIN_ROOT, ".app.json"), "utf8"),
  ) as {
    apps: Record<string, { id: string; required?: boolean }>;
  };
  expect(apps["codex-security-cloud"]).toMatchObject({
    id: "connector_openai_defense_factory",
    category: "Code Hosting & Security Findings",
  });
  expect(apps).not.toHaveProperty("codex-security-access");
  for (const app of Object.values(apps)) {
    expect(app.required).toBe(false);
    expect(app.id).not.toBe("connector_openai_codex_security_access");
  }
  const { mcpServers } = JSON.parse(
    readFileSync(join(PLUGIN_ROOT, ".mcp.json"), "utf8"),
  );
  expect(mcpServers).toHaveProperty("codex-security");
  expect(mcpServers).not.toHaveProperty("codex-security-access");
});
