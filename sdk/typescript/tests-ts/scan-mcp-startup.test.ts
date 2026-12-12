import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { Codex, type TurnOptions } from "@openai/codex-sdk";
import { afterEach, expect, test } from "bun:test";
import { DiffTarget } from "../src/index.js";
import { resolveCodexCommand } from "../src/runtime.js";
import { initGitFixture } from "./git-fixture.js";
import { TestClient } from "./support/api-client.js";
import { codexFactory, scanRuntimeDependencies } from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } =
  createApiTestFixtures("scan-mcp-startup-");
afterEach(cleanup);

test.each([
  ["standard", {}],
  ["deep", { mode: "deep" }],
  ["diff", { target: DiffTarget.refs({ base: "HEAD", head: "HEAD" }) }],
  ["custom", { validationPrompt: "Validate the synthetic candidates." }],
] as const)(
  "the %s scan exposes a slow MCP tool in its first model request",
  async (scenario, options) => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const home = join(root, "codex-home");
    const scanDir = join(root, "scan");
    for (const path of [repository, home, scanDir])
      await mkdir(path, { mode: 0o700 });
    if (scenario === "diff")
      initGitFixture(repository, { "fixture.ts": "export {};\n" });
    let firstRequest: { tools: unknown } | undefined;
    using server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        if (new URL(request.url).pathname === "/mcp") {
          if (request.method !== "POST")
            return new Response(null, { status: 405 });
          const message = (await request.json()) as {
            id?: number;
            method: string;
            params?: { protocolVersion?: string };
          };
          if (message.method === "initialize") {
            // Keep a healthy server pending beyond the fixture's optional grace.
            // Assert catalog contents, not wall-clock timing.
            await Bun.sleep(250);
            return Response.json({
              jsonrpc: "2.0",
              id: message.id,
              result: {
                protocolVersion:
                  message.params?.protocolVersion ?? "2025-03-26",
                capabilities: { tools: {} },
                serverInfo: { name: "synthetic-startup", version: "1" },
              },
            });
          }
          if (message.method === "tools/list")
            return Response.json({
              jsonrpc: "2.0",
              id: message.id,
              result: {
                tools: [
                  {
                    name: "synthetic_ready",
                    description: "Synthetic startup readiness tool.",
                    inputSchema: { type: "object", properties: {} },
                  },
                ],
              },
            });
          return new Response(null, { status: 202 });
        }
        if (new URL(request.url).pathname !== "/v1/responses")
          return Response.json({});
        firstRequest ??= (await request.json()) as { tools: unknown };
        return new Response(
          'data: {"type":"response.completed","response":{"id":"synthetic","output":[]}}\n\n',
          { headers: { "content-type": "text/event-stream" } },
        );
      },
    });
    const environment: Record<string, string> = { CODEX_HOME: home };
    for (const key of ["PATH", "SystemRoot", "TEMP", "TMP"])
      if (process.env[key]) environment[key] = process.env[key]!;
    const codex = new Codex({
      codexPathOverride: resolveCodexCommand({}).command,
      env: environment,
      config: {
        // Marketplace sync can keep the temporary Codex home open on Windows.
        features: { plugins: false },
        model_provider: "synthetic",
        model_providers: {
          synthetic: {
            name: "Synthetic",
            base_url: `${server.url}v1`,
            wire_api: "responses",
            requires_openai_auth: false,
          },
        },
        mcp_optional_startup_grace_ms: 1,
        mcp_servers: {
          "codex-security": { url: `${server.url}mcp`, startup_timeout_sec: 5 },
        },
      },
    });
    await using client = TestClient.withDependencies({
      environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
      ...scanRuntimeDependencies(home, scanDir),
      createCodex: codexFactory(async (prompt: string, turn: TurnOptions) => {
        const thread = codex.startThread({
          workingDirectory: repository,
          skipGitRepoCheck: true,
          model: "gpt-5.4",
          approvalPolicy: "never",
          sandboxMode: "read-only",
        });
        // Drain the turn so Codex exits before cleanup removes its home.
        await thread.run(prompt, turn);
        throw new Error("Captured the model request");
      }),
    });
    await expect(client.run(repository, options)).rejects.toThrow(
      "Captured the model request",
    );
    expect(JSON.stringify(firstRequest?.tools)).toContain("synthetic_ready");
  },
);
