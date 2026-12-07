import { expect, test } from "bun:test";
import { prepareProviderTools } from "../src/provider-tools.js";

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
const tools = [plain, namespace, web];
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
  expect(() =>
    prepareProviderTools({ input: [{ ...catalog, tools: null }] }),
  ).toThrow(/complete tool catalog/);
  const { body, output } = prepareProviderTools(request);
  expect(body).toEqual(
    prepareProviderTools({ tools, input: [call, edit] }).body,
  );
  expect(flat.map((item) => output(item))).toEqual([call, edit]);
  const current = prepareProviderTools({ ...request, tools: [plain] });
  expect(current.body["tools"]).toEqual([plain]);
  expect(() => current.output(flat[0]!)).toThrow(/unknown tool/);
  expect(() =>
    prepareProviderTools({ input: [catalog, call, catalog] }),
  ).toThrow(/incremental_tools=false/);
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
