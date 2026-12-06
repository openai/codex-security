import { createHash } from "node:crypto";
import { startProviderTransport } from "./provider-transport.js";
import { asRecord, isRecord } from "./record.js";
import { errorMessage } from "./errors.js";

type Item = Record<string, unknown>;

// Declarations, tool choices and historical calls must use the same spelling,
// even when a tool is no longer offered on the current turn.
function identity({ name, type, namespace }: Item) {
  if (
    typeof name !== "string" ||
    (namespace != null && typeof namespace !== "string")
  )
    throw new Error("Invalid xAI tool identity.");
  const custom = type === "custom" || type === "custom_tool_call";
  const key = JSON.stringify([namespace ?? "", name, custom]);
  let alias = name;
  if (custom || namespace != null) {
    // Keep names readable, unique and under the 64-character limit.
    const prefix = (namespace ? `${namespace}__${name}` : name)
      .replace(/[^a-zA-Z0-9_-]/g, "_")
      .slice(0, 48);
    const suffix = createHash("sha256").update(key).digest("hex").slice(0, 12);
    alias = `${prefix}_${suffix}`;
  }
  const message =
    namespace === "collaboration" &&
    ["spawn_agent", "send_message", "followup_task"].includes(name);
  return { name, namespace, custom, message, alias, key };
}

function requirePlaintext(args: unknown) {
  if (args != null && !(Array.isArray(args) && args.length === 0)) {
    throw new Error("xAI supports only plaintext collaboration messages.");
  }
}

function replayInput(raw: unknown): unknown {
  if (!isRecord(raw)) return raw;
  const value = { ...raw };
  delete value["internal_chat_message_metadata_passthrough"];
  const { type } = value;
  if (type === "function_call" || type === "custom_tool_call") {
    const tool = identity(value);
    if (tool.message) {
      requirePlaintext(value["encrypted_function_args"]);
      delete value["encrypted_function_args"];
    }
    if (tool.custom) {
      value["type"] = "function_call";
      value["arguments"] = JSON.stringify({ input: value["input"] });
      delete value["input"];
    }
    delete value["namespace"];
    value["name"] = tool.alias;
  }
  if (type === "custom_tool_call_output")
    value["type"] = "function_call_output";
  if (type === "agent_message") {
    const { author, recipient, content } = value;
    if (
      typeof author !== "string" ||
      typeof recipient !== "string" ||
      !Array.isArray(content)
    )
      throw new Error("Invalid agent message in xAI replay.");
    const blocks = content.map((part: unknown) => {
      const { type, text } = asRecord(part) ?? {};
      if (type !== "input_text" || typeof text !== "string")
        throw new Error("xAI replay supports only plaintext agent messages.");
      return text;
    });
    return {
      type: "message",
      role: "assistant",
      ...(typeof value["id"] === "string" ? { id: value["id"] } : {}),
      content: `Agent message from ${JSON.stringify(author)} to ${JSON.stringify(recipient)}\n${blocks.join("\n")}`,
    };
  }
  if (type === "reasoning" && value["content"] === null)
    delete value["content"];
  return value;
}

/** Translate xAI tools and keep their identities local to the request. */
export function responsesCompatRequest(request: Item) {
  const identities = new Map<string, ReturnType<typeof identity>>();
  function tools(values: unknown[], namespace?: string): Item[] {
    return values.flatMap<Item>((value) => {
      if (!isRecord(value)) throw new Error("Invalid xAI tool declaration.");
      const { type, format } = value;
      if (type === "namespace" && Array.isArray(value["tools"]))
        return tools(value["tools"], String(value["name"]));
      if (type !== "custom" && type !== "function") return value;
      const tool = identity({ ...value, namespace });
      const name = tool.alias;
      const previous = identities.get(name);
      if (previous && previous.key !== tool.key)
        throw new Error(`Tool alias ${name} collides with another tool.`);
      identities.set(name, tool);
      if (!tool.custom && namespace === undefined) return value;
      const description = `${namespace ? namespace + "." : ""}${tool.name}: ${value["description"] ?? ""}`;
      if (tool.message) {
        const parameters = structuredClone(value["parameters"]);
        const fields = asRecord(parameters)?.["properties"];
        if (isRecord(fields) && isRecord(fields["message"]))
          delete fields["message"]["encrypted"];
        return { ...value, name, description, parameters };
      }
      if (!tool.custom) return { ...value, name, description };
      const input = {
        type: "string",
        description:
          isRecord(format) && format["type"] === "grammar"
            ? `The complete freeform tool input, matching this ${format["syntax"]} grammar:\n${format["definition"]}`
            : "The complete freeform tool input.",
      };
      return {
        type: "function",
        name,
        description,
        strict: true,
        parameters: {
          type: "object",
          properties: { input },
          required: ["input"],
          additionalProperties: false,
        },
      };
    });
  }
  const { tools: declared, input, tool_choice: choice } = request;
  const flattened = tools(Array.isArray(declared) ? declared : []);
  const body: Item = { ...request, tools: flattened };
  if (Array.isArray(input)) body["input"] = input.map(replayInput);
  if (
    isRecord(choice) &&
    (choice["type"] === "function" || choice["type"] === "custom")
  ) {
    const tool = identity(choice);
    if (tool.custom || tool.namespace != null)
      body["tool_choice"] = { type: "function", name: tool.alias };
  }
  if (flattened.length === 0) delete body["tool_choice"];
  function output(value: Item, done = true): Item | undefined {
    const { type, namespace, name } = value;
    if (type !== "function_call" && type !== "custom_tool_call") return value;
    // Codex dispatches done items even when the call is marked incomplete.
    if (type === "function_call" && done && unfinished(value)) return;
    if (type !== "function_call" || namespace != null)
      throw new Error("Expected a flattened function call from xAI.");
    const tool = typeof name === "string" ? identities.get(name) : undefined;
    if (!tool) throw new Error(`xAI returned an unknown tool: ${name}`);
    if (!tool.custom && tool.namespace == null) return value;
    const restored: Item = { ...value, name: tool.name };
    if (tool.namespace != null) restored["namespace"] = tool.namespace;
    // Codex treats an absent list as an encrypted collaboration message.
    // xAI returned plain JSON, so mark the arguments explicitly as plaintext.
    if (tool.message) {
      requirePlaintext(value["encrypted_function_args"]);
      restored["encrypted_function_args"] = [];
    }
    if (tool.custom) {
      // Added events have no input yet. Decode only completed calls.
      const args = value["arguments"];
      const input = done
        ? typeof args === "string" && asRecord(JSON.parse(args))?.["input"]
        : "";
      if (typeof input !== "string")
        throw new Error(`Invalid xAI input for custom tool ${tool.name}.`);
      delete restored["arguments"];
      restored["type"] = "custom_tool_call";
      restored["input"] = input;
    }
    return restored;
  }
  return { body, output };
}

type RestoreTool = ReturnType<typeof responsesCompatRequest>["output"];

function unfinished({ status }: Item) {
  return status != null && status !== "completed";
}

function restoreOutput(response: unknown, restore: RestoreTool) {
  if (!isRecord(response)) throw new Error("Invalid xAI response.");
  // An unfinished response can contain truncated JSON in a tool's arguments.
  // Keep that evidence and the provider's failure or interruption reason.
  if (!unfinished(response) && Array.isArray(response["output"])) {
    response["output"] = response["output"].flatMap((item: unknown) =>
      isRecord(item) ? (restore(item) ?? []) : [item],
    );
  }
  return response;
}

async function* translateEvents(
  frames: AsyncIterable<string>,
  restore: RestoreTool,
) {
  try {
    for await (const data of frames) {
      if (data === "[DONE]") return;
      const event: unknown = JSON.parse(data);
      if (!isRecord(event)) throw new Error("Invalid xAI event.");
      const { type, item } = event;
      if (isRecord(item)) {
        event["item"] = restore(item, type === "response.output_item.done");
        if (!event["item"]) continue;
      }
      if (type === "response.completed")
        restoreOutput(event["response"], restore);
      yield `data: ${JSON.stringify(event)}\n\n`;
    }
  } catch (error) {
    const response = {
      status: "failed",
      error: { message: errorMessage(error) },
    };
    yield `data: ${JSON.stringify({ type: "response.failed", response })}\n\n`;
  }
}

/** Rewrite only the selected private provider for the lifetime of its profile. */
export async function routeXaiProvider(
  definition: unknown,
  environment?: NodeJS.ProcessEnv,
) {
  if (!isRecord(definition)) return;
  const { base_url, wire_api, supports_websockets } = definition;
  const upstream = "https://api.x.ai/v1";
  if (
    (base_url !== upstream && base_url !== upstream + "/") ||
    (wire_api ?? "responses") !== "responses" ||
    supports_websockets === true
  )
    return;
  const proxy = await startResponsesCompatProxy(upstream, environment);
  definition["base_url"] = proxy.baseUrl;
  return proxy;
}

export function startResponsesCompatProxy(
  upstream: string,
  environment: NodeJS.ProcessEnv = process.env,
) {
  return startProviderTransport(
    upstream,
    "/responses",
    (request) => {
      const { body, output } = responsesCompatRequest(request);
      return {
        body,
        response: (value) => restoreOutput(value, output),
        events: (frames) => translateEvents(frames, output),
      };
    },
    environment,
  );
}
