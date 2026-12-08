import { expect, test } from "bun:test";
import { prepareProviderTools } from "../src/provider-tools.js";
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
const flat = prepareProviderTools({ tools, input: [call, edit] }).body[
  "input"
] as { name: string; arguments: string }[];

test("moves a Responses Lite catalog from the prefix and ignores retired declarations", () => {
  const catalog = { type: "additional_tools", role: "developer", tools };
  const request = { input: [catalog, call, edit] };
  const { body, output } = prepareProviderTools(request);
  expect(body).toEqual(
    prepareProviderTools({ tools, input: [call, edit] }).body,
  );
  expect(flat.map((item) => output(item))).toEqual([call, edit]);
  const current = prepareProviderTools({ ...request, tools: [plain] });
  expect(current.body["tools"]).toEqual([plain]);
  expect(() => current.output(flat[0]!)).toThrow(/unknown tool/);
  for (const input of [[catalog, call, catalog], [{ ...catalog, tools: null }]])
    expect(() => prepareProviderTools({ input })).toThrow(
      /incremental_tools=false/,
    );
});

test("round-trips tools and preserves call IDs, choices and historical aliases", () => {
  const { body, output } = prepareProviderTools({
    tools,
    tool_choice: { ...spawn, namespace: namespace.name },
  });
  expect(body["tools"]).toMatchObject([
    plain,
    {
      type: "function",
      strict: true,
      name: flat[0]!.name,
      parameters: { properties: { message: { type: "string" } } },
    },
    { type: "function", name: flat[1]!.name, strict: true },
    web,
  ]);
  expect(JSON.stringify(body["tools"])).not.toContain("encrypted");
  expect(spawn.parameters.properties.message.encrypted).toBe(true);
  expect(() =>
    prepareProviderTools({
      input: [{ ...call, encrypted_function_args: ["message"] }],
    }),
  ).toThrow(/plaintext/);
  expect(flat[0]).not.toHaveProperty("encrypted_function_args");
  expect(() =>
    output({ ...flat[0], encrypted_function_args: ["message"] }),
  ).toThrow(/plaintext/);
  expect(body["tool_choice"]).toEqual({
    type: "function",
    name: flat[0]!.name,
  });
  const plainCall = {
    type: "function_call",
    name: plain.name,
    arguments: "{}",
  };
  expect(output(plainCall)).toEqual(plainCall);
  expect(() => output({ ...flat[0], name: [flat[0]!.name] })).toThrow(
    /unknown tool/,
  );
  for (const args of [[flat[1]!.arguments], '{"input":9}'])
    expect(() => output({ ...flat[1], arguments: args })).toThrow(
      /invalid input/i,
    );
  for (const args of ["{", "null"])
    expect(() => output({ ...plainCall, arguments: args })).toThrow(
      "JSON object",
    );
  expect(flat.map((item) => output(item))).toEqual([call, edit]);
  expect(JSON.parse(flat[1]!.arguments)).toEqual({ input: edit.input });
  expect(JSON.stringify(body["tools"])).toContain(custom.format.definition);
  const history = prepareProviderTools({
    input: [call, edit],
    tool_choice: "auto",
  });
  expect(history.body["input"]).toEqual(flat);
  expect(history.body).not.toHaveProperty("tool_choice");
  expect(() => history.output(flat[0]!)).toThrow(/unknown tool/);
});

test("long namespace aliases remain distinct and cannot shadow plain tools", () => {
  const namespaced = ["a", "b"].map((suffix) => ({
    ...namespace,
    name: "_".repeat(62) + suffix,
    tools: [spawn],
  }));
  const { body } = prepareProviderTools({
    tools: [...namespaced, { ...plain, name: "x".repeat(90) }, spawn],
  });
  const names = (body["tools"] as { name: string }[]).map((tool) => tool.name);
  for (const name of names) expect(name).toMatch(/^[a-zA-Z0-9_-]{1,64}$/);
  expect(new Set(names).size).toBe(4);
  const retired = names[0]!;
  const next = prepareProviderTools({ tools: [{ ...plain, name: retired }] });
  const alias = (next.body["tools"] as { name: string }[])[0]!.name;
  const call = { type: "function_call", name: retired, arguments: "{}" };
  expect(() => next.output(call)).toThrow(/unknown tool/);
  expect(next.output({ ...call, name: alias })).toEqual(call);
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
  const user = { type: "message", role: "user", content: "Review" };
  const { body } = prepareProviderTools({
    input: [
      user,
      message,
      { type: "reasoning", content: null },
      { type: "custom_tool_call_output", call_id: "2", output: "ok" },
    ],
  });
  expect(body["input"]).toEqual([
    user,
    {
      type: "message",
      role: "assistant",
      id: "amsg",
      content: 'Agent message from "/root/reviewer" to "/root"\nReport\nDone.',
    },
    { type: "reasoning" },
    { type: "function_call_output", call_id: "2", output: "ok" },
  ]);
  expect(() =>
    prepareProviderTools({
      input: [
        {
          ...message,
          content: [{ type: "encrypted_content", encrypted_content: "opaque" }],
        },
      ],
    }),
  ).toThrow(/plaintext/i);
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
      globalThis.fetch(url + "?example=1", {
        method: "POST",
        headers: { authorization: "Bearer synthetic-key" },
        body: JSON.stringify({ tools }),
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
    expect(new URL(request.url).search).toBe("?example=1");
    const { tools } = (await request.json()) as { tools: { type: string }[] };
    if (
      tools.some(
        (tool) =>
          tool.type === "namespace" ||
          tool.type === "custom" ||
          "external_web_access" in tool ||
          "search_context_size" in tool,
      )
    )
      return new Response(null, { status: 422 });
    return stream([
      {
        type: "response.output_item.added",
        item: { ...flat[1], arguments: "" },
      },
      delta,
      ...flat.map((item) => ({ type: "response.output_item.done", item })),
      { type: "response.completed", response: { output: flat } },
    ]);
  });
  const result = await proxy.post();
  expect(result.headers.get("x-request-id")).toBe("synthetic");
  expect(await readEvents(result)).toEqual([
    { type: "response.output_item.added", item: { ...edit, input: "" } },
    delta,
    { type: "response.output_item.done", item: call },
    { type: "response.output_item.done", item: edit },
    { type: "response.completed", response: { output: [call, edit] } },
  ]);
});

test("unfinished calls cannot dispatch or mask the reason a response stopped", async () => {
  const partial = { ...flat[1], arguments: '{"input":"', status: "incomplete" };
  const incomplete = {
    status: "incomplete",
    incomplete_details: { reason: "max_output_tokens" },
    output: [partial],
  };
  const failed = {
    status: "failed",
    error: { code: "server_error", message: "Please retry" },
    output: [partial],
  };
  for (const response of [incomplete, failed]) {
    const terminal = { type: `response.${response.status}`, response };
    await using proxy = await fixture(() =>
      stream([
        {
          type: "response.output_item.done",
          item: { ...flat[1], arguments: "{" },
        },
        {
          type: "response.output_item.done",
          item: { ...flat[0], status: "incomplete" },
        },
        terminal,
      ]),
    );
    expect(await readEvents(await proxy.post())).toEqual([terminal]);
  }
});

test("completed responses keep finished parallel calls and omit unfinished ones", async () => {
  const response = {
    status: "completed",
    output: [
      { ...flat[0], status: "completed" },
      { ...flat[1], call_id: "3", arguments: "{", status: "in_progress" },
      flat[1],
    ],
  };
  const expected = {
    ...response,
    output: [{ ...call, status: "completed" }, edit],
  };
  const type = "response.completed";
  const events = (items: unknown[]) =>
    items.map((item) => ({ type: "response.output_item.done", item }));
  await using sse = await fixture(() =>
    stream([...events(response.output), { type, response }]),
  );
  expect(await readEvents(await sse.post())).toEqual([
    ...events(expected.output),
    { type, response: expected },
  ]);
});

test("broken parallel calls cannot dispatch a valid call before cancellation", async () => {
  const type = "response.output_item.done";
  const completed = { type: "response.completed", response: { output: flat } };
  for (const tail of [
    [],
    [completed],
    [{ type, item: { ...flat[0], name: "undeclared" } }, completed],
    [{ type, item: flat[1] }, completed],
    [{ type, item: { ...flat[0], call_id: "" } }, completed],
    [{ ...completed, response: { output: [flat[1], flat[1]] } }],
    [
      {
        ...completed,
        response: { output: [{ ...flat[1], status: "incomplete" }] },
      },
    ],
    [{ ...completed, response: { output: [{ ...flat[0], call_id: "2" }] } }],
  ]) {
    await using proxy = await fixture(() =>
      stream([{ type, item: flat[1] }, ...tail]),
    );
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
