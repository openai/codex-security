import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { createServer } from "node:http";
import { once } from "node:events";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { expect, test } from "bun:test";
import { translateXaiRequest } from "../src/provider-tools.js";
import {
  startResponsesCompatProxy,
  startXaiAdapter,
} from "../src/responses-compat-proxy.js";

test("only the selected direct xAI HTTP provider requires an adapter", async () => {
  const xai = { base_url: "https://api.x.ai/v1" };
  const model_providers = {
    xai,
    socket: { ...xai, supports_websockets: true },
    gateway: { base_url: "http://127.0.0.1:1234/v1" },
  };
  for (const model_provider of ["socket", "gateway"])
    expect(
      await startXaiAdapter({ model_provider, model_providers }),
    ).toBeUndefined();
  await expect(
    startXaiAdapter({
      model_provider: "xai",
      model_providers,
      "\u0085model_providers.xai.base_url": "https://example.test",
    }),
  ).rejects.toThrow("nested model_providers");
});

const plain = { type: "function", name: "lookup" };
const spawn = {
  type: "function",
  name: "spawn_agent",
  parameters: {
    type: "object",
    properties: { message: { type: "string", encrypted: true } },
  },
  strict: true,
};
const custom = {
  type: "custom",
  name: "edit",
  format: { type: "grammar", syntax: "lark", definition: "start: WORD" },
};
const namespace = {
  type: "namespace",
  name: "collaboration",
  tools: [spawn, custom],
};
const web = { type: "web_search" };
const tools = [
  plain,
  namespace,
  { ...web, external_web_access: false },
  { ...web, external_web_access: true, search_context_size: "low" },
];
const call = {
  type: "function_call",
  name: "spawn_agent",
  namespace: "collaboration",
  arguments: '{"message":"Review this"}',
  encrypted_function_args: [],
  call_id: "1",
};
const edit = {
  type: "custom_tool_call",
  name: "edit",
  namespace: "collaboration",
  input: "payload",
  call_id: "2",
};
const flat = translateXaiRequest({ tools, input: [call, edit] }).body[
  "input"
] as { name: string; arguments: string }[];

test("uses the complete Responses Lite catalog without changing retired aliases", () => {
  const catalog = { type: "additional_tools", tools };
  const input = [catalog, call, edit];
  expect(translateXaiRequest({ input }).body).toEqual(
    translateXaiRequest({ tools, input: [call, edit] }).body,
  );
  const retired = translateXaiRequest({
    input,
    tools: [],
    tool_choice: "auto",
  });
  expect(retired.body).toEqual({ input: flat, tools: [] });
  expect(() => translateXaiRequest({ input: [...input, catalog] })).toThrow(
    /incremental_tools=false/,
  );
});

test("long namespaces cannot shadow plain or retired tool names", () => {
  const namespaced = ["a", "b"].map((suffix) => ({
    ...namespace,
    name: "_".repeat(62) + suffix,
    tools: [spawn],
  }));
  const { body } = translateXaiRequest({
    tools: [...namespaced, { ...plain, name: flat[0]!.name }],
  });
  const names = (body["tools"] as { name: string }[]).map((tool) => tool.name);
  for (const name of names) expect(name).toMatch(/^[a-zA-Z0-9_-]{1,64}$/);
  expect(new Set(names).size).toBe(3);
  expect(names).not.toContain(flat[0]!.name);
});

test("replays agent messages with both identities and never as user instructions", () => {
  const message = {
    type: "agent_message",
    id: "amsg",
    author: "/root/reviewer",
    recipient: "/root",
    content: [
      { type: "input_text", text: "Report" },
      { type: "input_text", text: "Done." },
    ],
  };
  const { body } = translateXaiRequest({
    input: [
      message,
      { type: "reasoning", content: null },
      { type: "custom_tool_call_output", call_id: "2", output: "ok" },
    ],
  });
  expect(body["input"]).toEqual([
    {
      type: "message",
      role: "assistant",
      id: "amsg",
      content: 'Agent message from "/root/reviewer" to "/root"\nReport\nDone.',
    },
    { type: "reasoning" },
    { type: "function_call_output", call_id: "2", output: "ok" },
  ]);
  for (const item of [
    { ...message, content: [{ type: "encrypted_content" }] },
    { ...call, encrypted_function_args: ["message"] },
  ])
    expect(() => translateXaiRequest({ input: [item] })).toThrow(/plaintext/i);
});

async function fixture(
  fetch: (request: Request) => Response | Promise<Response>,
) {
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch });
  const proxy = await startResponsesCompatProxy(server.url.href, {});
  const url = proxy.baseUrl + "/responses";
  return {
    url,
    post: () =>
      globalThis.fetch(url + "?route=a%20b%2fc", {
        method: "POST",
        headers: { authorization: "Bearer synthetic-key" },
        body: JSON.stringify({
          tools,
          tool_choice: { ...spawn, namespace: namespace.name },
        }),
      }),
    async [Symbol.asyncDispose]() {
      await proxy.close();
      await server.stop(true);
    },
  };
}

function stream(events: unknown[]) {
  return new Response(
    new ReadableStream({
      start(controller) {
        for (const event of events) {
          const data = JSON.stringify(event);
          for (const part of [
            "data: " + data.slice(0, 5),
            data.slice(5) + "\r\n\r",
            "\n",
          ]) {
            controller.enqueue(new TextEncoder().encode(part));
          }
        }
        controller.close();
      },
    }),
    {
      headers: {
        "content-type": "text/event-stream",
        "x-request-id": "synthetic",
      },
    },
  );
}

async function readEvents(response: Response) {
  return (await response.text())
    .trim()
    .split("\n\n")
    .filter((frame) => frame.startsWith("data: "))
    .map((item) => JSON.parse(item.slice(6)))
    .filter((event) => event.type !== "response.in_progress");
}

test("streaming preserves headers and restores empty, completed and repeated tool calls", async () => {
  const delta = {
    type: "response.function_call_arguments.delta",
    delta: flat[0]!.arguments,
  };
  await using proxy = await fixture(async (request) => {
    expect(request.headers.get("authorization")).toBe("Bearer synthetic-key");
    expect(new URL(request.url).search).toBe("?route=a%20b%2fc");
    const body = await request.json();
    expect(body).toMatchObject({
      tools: [
        plain,
        { type: "function", name: flat[0]!.name, strict: true },
        { type: "function", name: flat[1]!.name, strict: true },
        web,
      ],
      tool_choice: { type: "function", name: flat[0]!.name },
    });
    expect(JSON.stringify(body)).toContain(custom.format.definition);
    expect(JSON.stringify(body)).not.toMatch(
      /external_web_access|search_context_size|encrypted/,
    );
    return stream([
      {
        type: "response.output_item.added",
        item: { ...flat[1], arguments: "" },
      },
      delta,
      ...[...flat, partial].map(done),
      complete([...flat, partial]),
    ]);
  });
  const result = await proxy.post();
  expect(result.headers.get("x-request-id")).toBe("synthetic");
  expect(await result.clone().text()).toContain("response.in_progress");
  expect(await readEvents(result)).toEqual([
    { type: "response.output_item.added", item: { ...edit, input: "" } },
    delta,
    { type: "response.output_item.done", item: call },
    { type: "response.output_item.done", item: edit },
    { type: "response.completed", response: { output: [call, edit] } },
  ]);
});

const done = (item: unknown) => ({ type: "response.output_item.done", item });
const complete = (output: unknown[]) => ({
  type: "response.completed",
  response: { output },
});
const partial = {
  ...flat[1],
  call_id: "3",
  arguments: "{",
  status: "incomplete",
};

test("truncated arguments do not mask upstream failures", async () => {
  for (const status of ["failed", "incomplete"]) {
    const terminal = {
      type: `response.${status}`,
      response: { status, output: [partial] },
    };
    await using proxy = await fixture(() =>
      stream([done({ ...flat[1], arguments: "{" }), terminal]),
    );
    expect(await readEvents(await proxy.post())).toEqual([terminal]);
  }
});

test("broken parallel calls cannot dispatch the first tool", async () => {
  for (const tail of [
    [],
    [complete(flat)],
    [complete([flat[1], flat[1]])],
    [complete([partial])],
    [complete([{ ...flat[0], call_id: "2" }])],
    [complete([{ ...flat[1], arguments: '{"input":"changed"}' }])],
    ...[
      flat[1],
      { ...flat[0], name: "undeclared" },
      { ...flat[0], call_id: "" },
      { ...flat[0], arguments: "{" },
      { ...flat[0], encrypted_function_args: ["message"] },
      { ...flat[1], call_id: "3", arguments: '{"input":9}' },
    ].map((item) => [done(item), complete([flat[1], item])]),
  ]) {
    await using proxy = await fixture(() => stream([done(flat[1]), ...tail]));
    expect(await readEvents(await proxy.post())).toMatchObject([
      { type: "response.failed" },
    ]);
  }
});

test("invalid routes and bodies fail locally and upstream errors remain intact", async () => {
  let requests = 0;
  await using proxy = await fixture(() => {
    requests++;
    return new Response("retry later", {
      status: 429,
      headers: { "retry-after": "7" },
    });
  });
  expect((await fetch(proxy.url)).status).toBe(404);
  expect((await fetch(proxy.url + "/other", { method: "POST" })).status).toBe(
    404,
  );
  expect((await fetch(proxy.url, { method: "POST", body: "{" })).status).toBe(
    400,
  );
  const result = await proxy.post();
  expect(result.status).toBe(429);
  expect(result.headers.get("retry-after")).toBe("7");
  expect(await result.text()).toBe("retry later");
  expect(requests).toBe(1);
});

test("independent profiles cannot redirect scan inputs or credentials to another origin", async () => {
  let requests = 0;
  await using other = await fixture(() => {
    requests++;
    return stream([{ type: "response.completed", response: { output: [] } }]);
  });
  await using proxy = await fixture(() => Response.redirect(other.url, 307));
  const responses = await Promise.all([proxy.post(), other.post()]);
  expect(responses.map((response) => response.status)).toEqual([502, 200]);
  expect(requests).toBe(1);
});

test.skipIf(!Bun.which("openssl"))(
  "honors the selected CA bundle and port-specific proxy bypass",
  async () => {
    await using fixture = await scopedTemporaryDirectory("provider-ca-");
    const cert = join(fixture.path, "server.pem");
    const key = join(fixture.path, "key.pem");
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-keyout",
        key,
        "-out",
        cert,
        "-subj",
        "/CN=fixture",
        "-addext",
        "subjectAltName=IP:127.0.0.1",
      ],
      { stdio: "ignore" },
    );
    await using upstream = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: Bun.file(cert), key: Bun.file(key) },
      fetch: () => stream([complete([])]),
    });
    async function request(environment: NodeJS.ProcessEnv) {
      await using transport = await startResponsesCompatProxy(
        upstream.url.href,
        environment,
      );
      const response = await fetch(transport.baseUrl + "/responses", {
        method: "POST",
        body: "{}",
      });
      return response.status;
    }
    expect(
      await request({
        HTTPS_PROXY: "http://127.0.0.1:1",
        NO_PROXY: upstream.url.host,
        CODEX_CA_CERTIFICATE: cert,
        SSL_CERT_FILE: cert + ".missing",
      }),
    ).toBe(200);
    expect(await request({ SSL_CERT_FILE: cert })).toBe(200);
    expect(await request({})).toBe(502);
  },
);

test("an HTTPS upstream requests a tunnel through the configured proxy", async () => {
  let target: string | undefined;
  await using gateway = createServer();
  gateway.on("connect", (request, socket) => {
    target = request.url;
    socket.end("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
  });
  gateway.listen(0, "127.0.0.1");
  await once(gateway, "listening");
  const port = (gateway.address() as { port: number }).port;
  await using transport = await startResponsesCompatProxy(
    "https://synthetic.invalid",
    { https_proxy: `127.0.0.1:${port}` },
  );
  const result = await fetch(transport.baseUrl + "/responses", {
    method: "POST",
    body: "{}",
  });
  expect(result.status).toBe(502);
  expect(target).toBe("synthetic.invalid:443");
});
