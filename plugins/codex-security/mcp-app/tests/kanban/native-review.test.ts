import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import {
  mkdtemp,
  mkdir,
  realpath,
  rm,
  writeFile,
  readFile,
} from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { importModule } from "../import-module.ts";

const { CodexSdkWorkerExecutor, resolveBundledCodexExecutable, serveSnapshot } =
  await importModule({
    stdin: {
      resolveDir: join(import.meta.dirname, "../.."),
      contents: `
    export {CodexSdkWorkerExecutor} from "./src/deep-scan/executor.ts";
    export {serveSnapshot} from "./src/kanban/thorough/reader-server.ts";
    export {resolveBundledCodexExecutable} from "../../../sdk/typescript/src/codex-sdk-environment.ts";
  `,
    },
  });

// Use the SDK's pinned platform binary in a private home. Only the model
// endpoint is simulated. Inspect tool visibility in Codex's actual request,
// then ask it to execute one MCP call before submitting a structured result.
async function model(t: TestContext, sentinel: string) {
  const requests: {
    model: string;
    tools: Tool[];
    input: Record<string, unknown>[];
  }[] = [];
  const server = createServer(async (req, res) => {
    if (req.url !== "/responses") return void res.writeHead(404).end();
    let body = "";
    for await (const chunk of req) body += chunk;
    requests.push(JSON.parse(body));
    const item =
      requests.length === 1
        ? {
            type: "function_call",
            id: "first",
            call_id: "read",
            namespace: "mcp__cs_source",
            name: "read_source",
            arguments: JSON.stringify({ path: "a.py" }),
          }
        : requests.length === 2
          ? {
              type: "custom_tool_call",
              id: "second",
              call_id: "patch",
              name: "apply_patch",
              input: [
                "*** Begin Patch",
                `*** Delete File: ${sentinel}`,
                "*** End Patch",
              ].join("\n"),
            }
          : {
              type: "message",
              id: "final",
              role: "assistant",
              content: [{ type: "output_text", text: '{"reviews":[]}' }],
            };
    const id = "response-" + requests.length;
    res.writeHead(200, { "content-type": "text/event-stream" });
    for (const [type, data] of Object.entries({
      "response.created": { response: { id } },
      "response.output_item.done": { item },
      "response.completed": {
        response: {
          id,
          usage: { input_tokens: 20, output_tokens: 2, total_tokens: 22 },
        },
      },
    }))
      res.write(
        "event: " +
          type +
          "\ndata: " +
          JSON.stringify({ type, ...data }) +
          "\n\n",
      );
    res.end();
  });
  await once(server.listen(0, "127.0.0.1"), "listening");
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  return { requests, port: (server.address() as AddressInfo).port };
}
interface Tool {
  type: string;
  name?: string;
  tools?: Tool[];
}
const code = "print('hello from pinned source')\r\n";

async function workspace(root: string, port: number) {
  const workspace = join(root, "workspace"),
    home = join(root, "home");
  await mkdir(home);
  await mkdir(join(workspace, "source"), { recursive: true });
  await writeFile(join(workspace, "source", "a.py"), code);
  const db = new DatabaseSync(join(workspace, "snapshot.sqlite3"));
  db.exec("CREATE TABLE files(path TEXT PRIMARY KEY,oid TEXT)");
  db.prepare("INSERT INTO files VALUES (?,?)").run(
    "a.py",
    createHash("sha1")
      .update("blob " + code.length + "\0" + code)
      .digest("hex"),
  );
  db.close();
  await writeFile(
    join(home, "config.toml"),
    `
    model_provider="fixture"
    tool_output_token_limit=1
    [analytics]
    enabled=false
    [model_providers.fixture]
    name="fixture"
    wire_api="responses"
    base_url="http://127.0.0.1:${port}"
    request_max_retries=0
    stream_max_retries=0
    [mcp_servers.admin]
    command="must-not-launch"
  `,
  );
  return { workspace, home };
}

test(
  "native Codex exposes only the bound tools and records delivered bytes",
  { timeout: 60_000 },
  async (t) => {
    const sdk = createRequire(import.meta.resolve("@openai/codex-sdk"));
    const binary = resolveBundledCodexExecutable(
      sdk.resolve("@openai/codex/package.json"),
    );
    const root = await mkdtemp(
      join(await realpath(tmpdir()), "native-review-"),
    );
    t.after(() => rm(root, { recursive: true, force: true, maxRetries: 5 }));
    const sentinel = join(root, "sentinel");
    await writeFile(sentinel, "private");
    const { requests, port } = await model(t, sentinel);
    const { workspace: cwd, home } = await workspace(root, port);
    const saved = process.env;
    process.env = {
      PATH: saved.PATH,
      SystemRoot: saved.SystemRoot,
      HOME: home,
      USERPROFILE: home,
      TMPDIR: root,
      TMP: root,
      TEMP: root,
      CODEX_HOME: home,
      CODEX_CLI_PATH: binary,
      CODEX_API_KEY: "offline",
      CODEX_EXEC_SERVER_URL: "ws://127.0.0.1:1/must-not-connect",
    };
    t.after(() => {
      process.env = saved;
    });
    const reader = await serveSnapshot(cwd);
    try {
      const settings = {
        parentSandbox: { filesystemDenies: [home] },
        model: "gpt-5.5",
        reasoningEffort: "low",
      };
      const request = {
        workingDirectory: cwd,
        prompt: "Review a.py.",
        signal: t.signal,
        sourcePath: "a.py",
        schema: {
          type: "object",
          properties: { reviews: { type: "array", items: { type: "string" } } },
          required: ["reviews"],
          additionalProperties: false,
        },
      };
      const result = await new CodexSdkWorkerExecutor({
        ...settings,
        reviewReader: reader,
      }).review(request);
      assert.equal(requests.length, 3);
      assert.equal(await readFile(sentinel, "utf8"), "private");
      const patch = requests[2].input.find(
        (item) => item.call_id === "patch" && "output" in item,
      );
      assert.ok(patch);
      assert.match(JSON.stringify(patch.output), /environment/i);
      assert.deepEqual(result.delivery, [
        {
          startByte: 0,
          endByte: code.length,
          sha256: createHash("sha256").update(code).digest("hex"),
        },
      ]);
      assert.ok(result.threadId);
      assert.ok(result.usage.total_tokens > 0);
      assert.deepEqual(JSON.parse(result.finalResponse), { reviews: [] });
      assert.match(
        JSON.stringify(requests[1].input),
        /hello from pinned source/,
      );
      const inline = await new CodexSdkWorkerExecutor(settings).review(request);
      assert.equal(requests.length, 4);
      assert.equal(inline.delivery, undefined);
      assert.ok(!JSON.stringify(requests).includes(reader.token));
      for (const [i, { tools }] of requests.entries()) {
        const exposed = tools.flatMap((tool) => {
          // 0.178 advertises apply_patch even without an execution environment.
          // The negative call above must fail before it can open the host file.
          if (
            tool.name === "apply_patch" ||
            tool.type === "tool_search" ||
            [
              "list_mcp_resources",
              "list_mcp_resource_templates",
              "read_mcp_resource",
            ].includes(tool.name ?? "")
          )
            return [];
          assert.equal(tool.name, "mcp__cs_source");
          return tool.tools!.map((t) => t.name);
        });
        assert.deepEqual(
          exposed.sort(),
          i < 3 ? ["list_source", "read_source", "search_source"] : [],
        );
      }
    } finally {
      await reader.close();
    }
  },
);
