import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import type { TestContext } from "node:test";
import type { TextContent } from "@modelcontextprotocol/sdk/types.js";
import { startMcpClient } from "./support/mcp-client.ts";
import { fixturePython } from "./support/python.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

export const pluginRoot = process.env.CODEX_SECURITY_TEST_PLUGIN_ROOT
  ? path.resolve(process.env.CODEX_SECURITY_TEST_PLUGIN_ROOT)
  : path.resolve(
      import.meta.dirname,
      "../../../../sdk/typescript/_bundled_plugin",
    );
export const owner = "artifact-owner";
export type ScanClaim = {
  scanId: string;
  scanDir: string;
  handoffClaimToken: string;
};
type Client = Awaited<ReturnType<typeof startMcpClient>>;
type Input = Record<string, unknown>;
type Invocation = [name: string, args: Input, threadId?: string | null];
export type ArtifactClient = ReturnType<typeof tools>;

function tools(client: Client) {
  async function send(
    name: string,
    args: Input,
    threadId: string | null = owner,
  ) {
    const result = await client.callTool({
      name,
      arguments: args,
      ...(threadId === null ? {} : { _meta: { "openai/threadId": threadId } }),
    });
    const text = (result.content as TextContent[])[0]?.text;
    return { error: result.isError, text, value: result.structuredContent };
  }
  async function reply<T = Input>(...args: Invocation) {
    const { error, text, value } = await send(...args);
    assert.notEqual(error, true, args[0] + ": " + text);
    return { text, value: value as T };
  }
  return {
    close: () => client.close(),
    capabilities: () => client.getServerCapabilities(),
    list: async () => (await client.listTools()).tools,
    reply,
    async call<T = Input>(...args: Invocation) {
      const { value } = await reply<T>(...args);
      assert.ok(value, args[0] + ": missing structured result");
      return value;
    },
    async reject(
      name: string,
      args: Input,
      reason: RegExp,
      threadId?: string | null,
    ) {
      const { text, error } = await send(name, args, threadId);
      assert.equal(error, true, name);
      assert.match(text, reason);
      return text;
    },
  };
}

const packaged = {
  pluginRoot,
  serverPath: path.join(pluginRoot, "mcp", "server.mjs"),
};

export async function artifactFixture(
  t: TestContext,
  { pluginRoot, serverPath } = packaged,
) {
  const root = await temporaryDirectory("artifact-mcp-", true);
  const repo = path.join(root, "repository");
  const state = path.join(root, "state");
  const scratch = path.join(root, "scratch");
  const clients: Client[] = [];
  t.after(async () => {
    await Promise.all(clients.map((client) => client.close()));
    await rm(root, { recursive: true, force: true, maxRetries: 10 });
  });
  await mkdir(path.join(repo, "src"), { recursive: true });
  await writeFile(path.join(repo, "src", "fixture.py"), "value = 1\n");
  await mkdir(scratch, { mode: 0o700 });
  const env = {
    ...process.env,
    CODEX_SECURITY_SCAN_ROOT: undefined,
    CODEX_SECURITY_STATE_DIR: state,
    CODEX_HOME: path.join(root, "home"),
    TEMP: scratch,
    TMP: scratch,
    TMPDIR: scratch,
  };
  async function connect(overrides: NodeJS.ProcessEnv = {}) {
    const childEnv: Record<string, string> = {};
    for (const [name, value] of Object.entries({ ...env, ...overrides }))
      if (value !== undefined) childEnv[name] = value;
    const client = await startMcpClient(
      {
        command: process.execPath,
        args: [
          serverPath,
          ...(overrides.CODEX_SECURITY_ARTIFACT_LAYOUT
            ? ["--artifact-writer"]
            : []),
          "--stdio",
        ],
        cwd: root,
        env: childEnv,
      },
      "artifact-mcp-test",
    );
    clients.push(client);
    return tools(client);
  }
  function workbench(args: string[], input?: string | Buffer) {
    return JSON.parse(
      execFileSync(
        fixturePython,
        [path.join(pluginRoot, "scripts/workbench_db.py"), ...args],
        {
          env,
          encoding: "utf8",
          input,
          stdio: "pipe",
        },
      ),
    );
  }
  return { root, repo, state, scratch, connect, workbench };
}
