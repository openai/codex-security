import { execFile, execFileSync } from "node:child_process";
import { once } from "node:events";
import { createServer as createHttpsServer } from "node:https";
import {
  connect,
  createServer as createTcpServer,
  type AddressInfo,
} from "node:net";
import { join } from "node:path";
import { Readable } from "node:stream";
import { promisify } from "node:util";
import { nodeCommand } from "./support/shell.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { expect, test } from "bun:test";
import { resolveCodexProfile } from "../src/config.js";
import { localToolEnvironment } from "../src/multi-pass/environment.js";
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
      await startXaiAdapter({
        model_provider,
        model_providers,
        features: { respect_system_proxy: true },
      }),
    ).toBeUndefined();
  await expect(
    startXaiAdapter({
      model_provider: "xai",
      model_providers,
      "\u0085model_providers.xai.base_url": "https://example.test",
    }),
  ).rejects.toThrow("nested model_providers");
});

test("direct xAI refuses system proxy routing before starting a private route", async () => {
  const config = {
    model_provider: "xai",
    model_providers: { xai: { base_url: "https://api.x.ai/v1" } },
  };
  await expect(
    startXaiAdapter(
      resolveCodexProfile({
        ...config,
        features: { respect_system_proxy: false },
        profile: "corporate",
        profiles: { corporate: { features: { respect_system_proxy: true } } },
      }),
    ),
  ).rejects.toThrow("features.respect_system_proxy");
  await expect(
    startXaiAdapter({ ...config, "features . respect_system_proxy": true }),
  ).rejects.toThrow("features.respect_system_proxy");
  const adapter = await startXaiAdapter(
    { ...config, features: { respect_system_proxy: false } },
    {},
  );
  await adapter?.close();
  expect(adapter).toBeDefined();
  expect(localToolEnvironment(adapter!.environment)).not.toHaveProperty(
    "CODEX_SECURITY_XAI_ADAPTER_TOKEN",
  );
});

test("system proxy opt-in from native config never reaches the upstream", async () => {
  let requests = 0;
  await using upstream = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch() {
      requests++;
      return new Response(null, { status: 401 });
    },
  });
  await using proxy = await startResponsesCompatProxy(upstream.url.href, {});
  const result = await fetch(proxy.baseUrl + "/responses", {
    method: "POST",
    headers: {
      "x-codex-beta-features": "other, respect_system_proxy, more",
      "x-codex-security-adapter-token": proxy.token,
    },
    body: "{}",
  });
  expect(result.status).toBe(400);
  expect(await result.text()).toContain("features.respect_system_proxy");
  expect(requests).toBe(0);
});

test("only requests addressed to this adapter with its token reach translation", async () => {
  let requests = 0;
  await using upstream = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch() {
      requests++;
      return new Response(null, { status: 401 });
    },
  });
  await using proxy = await startResponsesCompatProxy(upstream.url.href, {});
  await using other = await startResponsesCompatProxy(upstream.url.href, {});
  const header = "x-codex-security-adapter-token";
  const rejected: Record<string, string>[] = [
    {},
    { [header]: other.token },
    { [header]: proxy.token, host: "other.example.test" },
  ];
  for (const headers of rejected) {
    const result = await fetch(proxy.baseUrl + "/responses", {
      method: "POST",
      headers,
      body: "invalid JSON",
    });
    expect(result.status).toBe(404);
  }
  expect(requests).toBe(0);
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
  expect(
    translateXaiRequest({ input, tools: [], tool_choice: "auto" }).body,
  ).toEqual({ input: flat, tools: [] });
  expect(() => translateXaiRequest({ input: [call, catalog] })).toThrow(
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
    content: [{ type: "input_text", text: "Done." }],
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
      content: 'Agent message from "/root/reviewer" to "/root"\nDone.',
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

const request = {
  tools,
  tool_choice: { ...spawn, namespace: namespace.name },
};
function post(
  { baseUrl, token }: { baseUrl: string; token: string },
  body = JSON.stringify(request),
) {
  return fetch(baseUrl + "/responses?route=a%20b%2fc", {
    method: "POST",
    headers: {
      authorization: "Bearer synthetic-key",
      "x-codex-security-adapter-token": token,
    },
    body,
  });
}

function stream(events: unknown[]) {
  return new Response(
    events.map((event) => `data: ${JSON.stringify(event)}\r\n\r\n`).join(""),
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
    .map((item) => JSON.parse(item.slice(6)));
}

test("streaming preserves headers and restores empty, completed and repeated tool calls", async () => {
  const delta = {
    type: "response.function_call_arguments.delta",
    delta: flat[0]!.arguments,
  };
  await using upstream = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      expect(request.headers.get("authorization")).toBe("Bearer synthetic-key");
      expect(request.headers.has("x-codex-security-adapter-token")).toBe(false);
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
    },
  });
  await using proxy = await startResponsesCompatProxy(upstream.url.href, {});
  const result = await post(proxy);
  expect(result.headers.get("x-request-id")).toBe("synthetic");
  const events = await readEvents(result);
  expect(events[0].type).toBe("response.in_progress");
  expect(
    events.filter((event) => event.type !== "response.in_progress"),
  ).toEqual([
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

test("only complete and consistent tool batches may dispatch", async () => {
  const adapter = translateXaiRequest(request);
  const read = (...frames: Record<string, unknown>[]) =>
    Array.fromAsync(adapter.events(Readable.from(frames)));
  const metadata = {
    type: "response.completed",
    response: { status: "completed" },
  };
  expect(await read(done(flat[1]), metadata)).toEqual([
    null,
    done(edit),
    metadata,
  ]);
  for (const type of ["response.failed", "response.incomplete"]) {
    const terminal = { type };
    expect(await read(done({ ...flat[1], arguments: "{" }), terminal)).toEqual([
      null,
      terminal,
    ]);
  }
  async function reject(frames: Record<string, unknown>[], error?: RegExp) {
    const dispatched: unknown[] = [];
    const stream = adapter.events(Readable.from(frames));
    await expect(
      Array.fromAsync(stream, (event) => {
        if (event?.["type"] === "response.output_item.done")
          dispatched.push(event);
      }),
    ).rejects.toThrow(error);
    expect(dispatched).toEqual([]);
  }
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
    await reject([done(flat[1]), ...tail]);
  }

  // Parallel calls can finish in reverse order after a non-tool item.
  const other = { type: "message" };
  const indexed = () => [
    { ...done(flat[1]), output_index: 2 },
    { ...done(flat[0]), output_index: 1 },
  ];
  expect(await read(...indexed(), complete([other, ...flat]))).toEqual([
    null,
    null,
    { ...done(edit), output_index: 2 },
    { ...done(call), output_index: 1 },
    complete([other, call, edit]),
  ]);
  await reject(
    [...indexed(), complete([other, flat[1], flat[0]])],
    /Conflicting/,
  );
});

test("rejects invalid routes, redirects and conflicting completions before dispatch", async () => {
  const replies = [
    new Response("retry later", {
      status: 429,
      headers: { "retry-after": "7" },
    }),
    stream([done(flat[0]), complete([])]),
  ];
  await using upstream = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: () => replies.shift()!,
  });
  replies.unshift(Response.redirect(upstream.url.href, 307));
  await using proxy = await startResponsesCompatProxy(upstream.url.href, {});
  expect(
    (await post({ ...proxy, baseUrl: proxy.baseUrl + "/other" })).status,
  ).toBe(404);
  expect((await post(proxy, "{")).status).toBe(400);
  expect((await post(proxy)).status).toBe(502);
  const result = await post(proxy);
  expect(result.status).toBe(429);
  expect(result.headers.get("retry-after")).toBe("7");
  expect(await result.text()).toBe("retry later");
  expect(await readEvents(await post(proxy))).toMatchObject([
    { type: "response.in_progress" },
    { type: "response.failed" },
  ]);
});

test.skipIf(!Bun.which("openssl"))(
  "honors CA bundles and port bypass, verifies HTTPS proxy IPs and keeps SOCKS5 plaintext",
  async () => {
    await using fixture = await scopedTemporaryDirectory("provider-ca-");
    const cert = join(fixture.path, "server.pem");
    function certificate(ip: string) {
      execFileSync(
        "openssl",
        (
          "req -x509 -newkey rsa:2048 -nodes -days 1 -keyout key.pem -out server.pem " +
          `-subj /CN=fixture -addext subjectAltName=IP:${ip},DNS:provider.test`
        ).split(" "),
        { cwd: fixture.path, stdio: "ignore" },
      );
    }
    certificate("127.0.0.1");
    await using upstream = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: {
        cert: Bun.file(cert),
        key: Bun.file(join(fixture.path, "key.pem")),
      },
      fetch: () => stream([complete([])]),
    });
    async function status(env: NodeJS.ProcessEnv) {
      await using proxy = await startResponsesCompatProxy(
        upstream.url.href,
        env,
      );
      return (await post(proxy)).status;
    }
    const env = {
      https_proxy: "127.0.0.1:1",
      CODEX_CA_CERTIFICATE: cert,
      SSL_CERT_FILE: cert + ".missing",
    };
    expect(await status({ ...env, NO_PROXY: upstream.url.host })).toBe(200);
    expect(await status(env)).toBe(502);
    expect(await status({ SSL_CERT_FILE: cert })).toBe(200);
    expect(await status({})).toBe(502);

    // Accept the SOCKS5 no-auth greeting, then tunnel CONNECT to the TLS fixture.
    await using socks = createTcpServer((socket) => {
      socket.once("data", (greeting) => {
        if (greeting[0] !== 5) return socket.destroy();
        socket.write(Buffer.from([5, 0]));
        socket.once("data", () => {
          socket.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]));
          socket.pipe(connect(upstream.port!, "127.0.0.1")).pipe(socket);
        });
      });
    });
    socks.listen(0, "127.0.0.1");
    await once(socks, "listening");
    const socksUrl = `socks5h://127.0.0.1:${(socks.address() as AddressInfo).port}`;
    const target = `https://provider.test:${upstream.port}`;
    await using adapter = await startResponsesCompatProxy(target, {
      ALL_PROXY: socksUrl,
      CODEX_CA_CERTIFICATE: cert,
    });
    expect((await post(adapter)).status).toBe(200);

    // Node 26 rejects IP addresses in SNI before sending CONNECT.
    const module = await buildNodeModule(
      "tests-ts/fixtures/responses-proxy-request.ts",
    );
    const node = nodeCommand().command;
    async function nodeStatus(proxy: string) {
      const { stdout } = await promisify(execFile)(node, [
        module,
        target,
        proxy,
        cert,
      ]);
      return Number(stdout);
    }
    expect(await nodeStatus(socksUrl)).toBe(200);
    for (const matches of [true, false]) {
      if (!matches) certificate("127.0.0.2");
      await using httpsProxy = createHttpsServer({
        cert: await Bun.file(cert).text(),
        key: await Bun.file(join(fixture.path, "key.pem")).text(),
      });
      let connected = false;
      httpsProxy.on("secureConnection", (socket) => {
        expect(socket.servername).toBeFalsy();
      });
      httpsProxy.on("connect", (_request, socket) => {
        connected = true;
        socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        socket.pipe(connect(upstream.port!, "127.0.0.1")).pipe(socket);
      });
      httpsProxy.listen(0, "127.0.0.1");
      await once(httpsProxy, "listening");
      const proxy = `https://127.0.0.1:${(httpsProxy.address() as AddressInfo).port}`;
      expect(await nodeStatus(proxy)).toBe(matches ? 200 : 502);
      expect(connected).toBe(matches);
    }
  },
);
