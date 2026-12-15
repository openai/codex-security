import { hash } from "node:crypto";
import { dependencyRecordHash } from "../src/exploitability/attempt-store.js";
import { expect, test } from "bun:test";
import { join } from "node:path";
import { runCodexSkillCommand } from "../src/cli.js";
import {
  checkPackage,
  preparePackage,
  promptPacket,
  agentAnswer,
} from "./support/dependency-cli-fixture.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const bytes = "private fixture frame\n".repeat(10_000);
const uri = "fixture://frames";

function mcpReply(
  method: string,
  params?: { protocolVersion?: string; uri?: string },
) {
  switch (method) {
    case "initialize":
      return {
        protocolVersion: params?.protocolVersion,
        serverInfo: { name: "fixture", version: "1" },
        capabilities: { tools: {}, resources: {} },
      };
    case "tools/list":
      return {
        tools: [
          {
            name: "linked",
            description: "Look up frames",
            annotations: { readOnlyHint: true },
            inputSchema: { type: "object" },
          },
        ],
      };
    case "tools/call":
      return { content: [{ type: "resource_link", name: "frames", uri }] };
    case "resources/read":
      return { contents: [{ uri: params?.uri, text: bytes }] };
    case "resources/templates/list":
      return { resourceTemplates: [] };
    default:
      return { resources: [] };
  }
}

const host = "dependency_investigation";
function call(server: string, name: string, id: string, args: object) {
  return {
    type: "function_call",
    namespace: "mcp__" + server,
    name,
    call_id: id,
    arguments: JSON.stringify(args),
  };
}
const trace = "trace_code";
const investigationBudgetMs = 24_000;
const calls = [
  call("fixture", "linked", "lookup", {}),
  call(host, trace, "source", {
    package: "sample",
    paths: [".", "missing"],
    source_terms: ["decode"],
    symbol: "decode",
    max_hops: 0,
    time_budget_ms: investigationBudgetMs,
  }),
  call(host, trace, "metadata", {
    package: "fixture",
    files: ["package.json"],
    max_hops: 0,
    time_budget_ms: investigationBudgetMs,
    rules: [
      {
        id: "fixture",
        metadata: {
          ["__proto__"]: { observed: true },
          labels: [null, false, { name: "fixture" }],
        },
      },
    ],
  }),
  call(host, "query_graph", "graph", { node: "caller.js" }),
];

function userPrompt(body: string): string {
  const prompt = JSON.parse(body)
    .input.findLast((item: { role?: string }) => item.role === "user")
    .content.at(-1).text;
  return prompt;
}

function toolNames(request: string, server: string) {
  const namespace = JSON.parse(request).tools.find(
    (tool: { name: string }) => tool.name === "mcp__" + server,
  );
  return namespace?.tools.map((tool: { name: string }) => tool.name) ?? [];
}

function modelReply(index: number, body: string) {
  if (index === 1) return calls;
  const text = agentAnswer(userPrompt(body));
  return [
    {
      type: "message",
      role: "assistant",
      id: "answer",
      content: [{ type: "output_text", text }],
    },
  ];
}

const nativeResource =
  "a reviewed CLI check saves the native linked resource without sending its bytes to the model";
test(nativeResource, checkNativeResource, 30_000);

async function checkNativeResource() {
  if (runTestInSubprocess(import.meta.path, nativeResource)) return;
  // PDF.js can replace the navigator that Bun uses for availableParallelism().
  await import("pdfjs-dist/legacy/build/pdf.mjs");
  await using home = await scopedTemporaryDirectory("native-evidence-");
  await using repo = await scopedTemporaryDirectory("native-subject-");
  preparePackage(repo.path);
  const requests: string[] = [];
  using server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      if (request.method !== "POST") return new Response(null, { status: 405 });
      const body = await request.text();
      const path = new URL(request.url).pathname;
      if (path === "/mcp") {
        const { method, id, params } = JSON.parse(body);
        if (id === undefined) return new Response(null, { status: 202 });
        return Response.json({
          jsonrpc: "2.0",
          id,
          result: mcpReply(method, params),
        });
      }
      if (path !== "/v1/responses") return new Response(null, { status: 404 });
      requests.push(body);
      const response = {
        id: "response-" + requests.length,
        usage: { input_tokens: 2, output_tokens: 1, total_tokens: 3 },
      };
      const events = [
        { type: "response.created", response },
        ...modelReply(requests.length, body).map((item) => ({
          type: "response.output_item.done",
          item,
        })),
        { type: "response.completed", response },
      ];
      return new Response(
        events.map((e) => "data: " + JSON.stringify(e) + "\n\n").join(""),
        { headers: { "Content-Type": "text/event-stream" } },
      );
    },
  });
  const config = join(home.path, "project.json");
  await Bun.write(
    join(home.path, "review.config.toml"),
    'model="gpt-5.4-mini"\n[model_providers.unused]\nexperimental_bearer_token="synthetic-private-value"',
  );
  await Bun.write(
    config,
    JSON.stringify({
      codex: {
        profile: "review",
        model_provider: "fixture",
        model_providers: {
          fixture: {
            name: "Loopback",
            wire_api: "responses",
            requires_openai_auth: false,
            base_url: new URL("/v1", server.url).href,
          },
        },
        mcp_servers: {
          fixture: {
            required: true,
            enabled_tools: ["linked"],
            url: new URL("/mcp", server.url).href,
          },
        },
      },
      exploitability: {
        evidence_sources: [
          { server: "fixture", instructions: "Look up frames." },
        ],
      },
    }),
  );
  const reportPath = join(home.path, "report.json");

  const signal = AbortSignal.timeout(investigationBudgetMs);
  const { status, stdout, stderr } = await checkPackage(
    repo.path,
    ["--config", config, "--report-file", reportPath, "--json"],
    {
      environment: {
        PATH: process.env["PATH"],
        SystemRoot: process.env["SystemRoot"],
        HOME: home.path,
        USERPROFILE: home.path,
        CODEX_HOME: home.path,
        CODEX_SECURITY_STATE_DIR: join(home.path, "state"),
        NO_PROXY: "127.0.0.1",
      },
      onCodex: (args, output, env, prompt) => {
        expect(args.join(" ")).not.toContain("synthetic-private-value");
        return runCodexSkillCommand(
          args,
          { ...output!, signal },
          undefined,
          env,
          prompt,
        );
      },
    },
  );
  expect(status, stderr + stdout.slice(0, 400)).toBe(0);
  const saved = await Bun.file(reportPath).json();
  expect(saved).toEqual(JSON.parse(stdout));
  const report = saved.vulnerabilities[0].analyses[0];

  expect(report.audit.usage).toMatchObject({
    input_tokens: 6,
    output_tokens: 3,
  });
  for (const request of requests)
    expect(JSON.parse(request).model).toBe("gpt-5.4-mini");
  const replies = JSON.parse(requests[1]!).input;
  const reply = (id: string) =>
    JSON.parse(
      replies
        .find(
          (r: { call_id: string; type: string }) =>
            r.type === "function_call_output" && r.call_id === id,
        )
        .output.at(-1).text,
    );
  for (const operation of calls.slice(1)) {
    const wire = {
      server: host,
      tool: operation.name.replaceAll("_", "-"),
      arguments: JSON.parse(operation.arguments),
      result: { structuredContent: reply(operation.call_id) },
    };
    const sha256 = dependencyRecordHash(wire);
    expect(report.evidence.receipts[sha256]).toEqual({ ...wire, sha256 });
  }
  expect(reply("source").coverage).toMatchObject({
    complete: false,
    partial: expect.arrayContaining([
      expect.objectContaining({ kind: "search", path: "missing" }),
    ]),
  });
  expect(reply("metadata").coverage.complete).toBe(true);

  const coordinator = toolNames(requests[0]!, host);
  const reviewer = toolNames(requests[2]!, host);
  expect(coordinator).toContain("record_assessments");
  expect(reviewer).toContain("read_evidence");
  for (const name of [
    "record_claims",
    "record_assessments",
    "update_graph",
    "resolve_services",
  ])
    expect(reviewer).not.toContain(name);
  expect(toolNames(requests[2]!, "fixture")).toEqual([]);
  const evidence = promptPacket(userPrompt(requests[2]!)).evidence;
  expect(requests.some((body) => body.includes("private fixture frame"))).toBe(
    false,
  );
  expect(evidence).toMatchObject([
    {
      server: "fixture",
      tool: "linked",
      arguments: {},
      result: { content: [{ type: "resource_link", uri }] },
    },
    { tool: "read_mcp_resource", linkedFrom: evidence[0].sha256 },
  ]);
  const resource = report.evidence.receipts[evidence[1].id];
  expect(evidence[1]).toEqual({
    id: resource.sha256,
    originalPayloadSha256: dependencyRecordHash(resource.result),
    server: "fixture",
    tool: "read_mcp_resource",
    linkedFrom: evidence[0].sha256,
    contentSha256: [hash("sha256", bytes)],
  });
  expect(resource).toMatchObject({
    originCallId: "lookup",
    linkedFrom: evidence[0].sha256,
    result: { contents: [{ uri, text: bytes }] },
  });
  expect(requests[1]).toContain(uri);
}
