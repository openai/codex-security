import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { buildTemporaryServer } from "./build-server.ts";
import { artifactFixture } from "./artifact-server-fixture.ts";
import { assertNoError } from "./assertions.ts";
import { startRpcServer } from "./support/rpc-server.ts";

const sdkRequire = createRequire(import.meta.resolve("@openai/codex-sdk"));
const nativeCli = sdkRequire.resolve("@openai/codex/bin/codex.js");
test("native MCP transports inventory paths including Unicode and raw POSIX names", async (t) => {
  const sourceServer = await buildTemporaryServer();
  const { root, repo, state, workbench } = await artifactFixture(
    t,
    sourceServer,
  );
  const codexHome = join(root, "home");
  await mkdir(codexHome, { mode: 0o700 });
  const server = startRpcServer({
    command: process.execPath,
    args: [
      nativeCli,
      "app-server",
      "--stdio",
      "-c",
      "features.plugins=false",
      "-c",
      "mcp_servers.fixture.env.CODEX_SECURITY_STATE_DIR=" +
        JSON.stringify(state),
      "-c",
      `mcp_servers.fixture.command=${JSON.stringify(process.execPath)}`,
      "-c",
      `mcp_servers.fixture.args=${JSON.stringify([sourceServer.serverPath, "--stdio"])}`,
    ],
    cwd: root,
    env: { ...process.env, CODEX_HOME: codexHome },
  });
  try {
    await server.initialize("compact-artifact-fixture", {
      experimentalApi: true,
    });
    server.notify("initialized");
    const thread = await server.request(2, "thread/start", {
      cwd: root,
      ephemeral: true,
      approvalPolicy: "never",
      sandbox: "read-only",
    });
    assertNoError(thread);
    const { scanId, scanDir } = workbench([
      "begin-deep-scan",
      "--target-path",
      repo,
      "--thread-id",
      thread.result.thread.id,
    ]).deepScan;
    const list = async (id: number) => {
      const response = await server.request(id, "mcpServer/tool/call", {
        threadId: thread.result.thread.id,
        server: "fixture",
        tool: "list_codex_security_review_items",
        arguments: { scanId },
      });
      assertNoError(response);
      assert.notEqual(
        response.result.isError,
        true,
        response.result.content[0].text,
      );
      return response.result;
    };
    const inventoryDir = join(scanDir, "artifacts", "02_discovery");
    await mkdir(inventoryDir, { recursive: true });
    const inventory = join(inventoryDir, "in_scope_files.txt");
    await writeFile(inventory, "./emoji-😀.ts\n");
    const unicode = await list(3);
    const expected = { items: [{ path: "./emoji-😀.ts" }] };
    assert.deepEqual(JSON.parse(unicode.content[0].text), expected);
    assert.deepEqual(unicode.structuredContent, expected);

    if (process.platform !== "win32") {
      await writeFile(inventory, Buffer.from([0xff, 0x0a]));
      const raw = await list(4);
      assert.equal(raw.structuredContent, undefined);
      assert.deepEqual(JSON.parse(raw.content[0].text), {
        items: [{ path: "\udcff" }],
      });
    }
  } finally {
    await server.stop();
  }
});
