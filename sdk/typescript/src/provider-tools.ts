import { hash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { asRecord, isRecord } from "./record.js";
import { parseJson } from "./value.js";

type Item = Record<string, unknown>;

// Declarations, tool choices and historical calls must use the same spelling,
// even when a tool is no longer offered on the current turn.
function identity({ name, type, namespace }: Item) {
  if (
    typeof name !== "string" ||
    (namespace != null && typeof namespace !== "string")
  )
    throw new Error("Invalid provider tool identity.");
  const custom = type === "custom" || type === "custom_tool_call";
  const key = JSON.stringify([namespace ?? null, name, custom]);
  let alias = name;
  // Reserve generated names even after the original tool leaves the catalog.
  const plain =
    /^[A-Za-z0-9_-]{1,64}$/.test(name) && !/_[a-f0-9]{12}$/.test(name);
  if (custom || namespace != null || !plain) {
    // Keep names readable, unique and under the 64-character limit.
    const prefix = (namespace ? `${namespace}__${name}` : name)
      .replace(/[^a-zA-Z0-9_-]/g, "_")
      .slice(0, 48);
    const suffix = hash("sha256", key).slice(0, 12);
    alias = `${prefix}_${suffix}`;
  }
  const message =
    namespace === "collaboration" &&
    ["spawn_agent", "send_message", "followup_task"].includes(name);
  return { name, namespace, custom, message, alias, key };
}

function isCall(item: unknown): item is Item {
  const type = asRecord(item)?.["type"];
  return type === "function_call" || type === "custom_tool_call";
}

function requirePlaintext(args: unknown) {
  if (args != null && !(Array.isArray(args) && args.length === 0)) {
    throw new Error("Provider supports only plaintext collaboration messages.");
  }
}

function replayInput(raw: unknown): unknown {
  if (!isRecord(raw)) return raw;
  const value = { ...raw };
  delete value["internal_chat_message_metadata_passthrough"];
  const { type } = value;
  if (isCall(value)) {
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
      throw new Error("Invalid agent message in provider replay.");
    const blocks = content.map((part: unknown) => {
      const { type, text } = asRecord(part) ?? {};
      if (type !== "input_text" || typeof text !== "string")
        throw new Error(
          "Provider replay supports only plaintext agent messages.",
        );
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

/** Flatten provider tools and keep their identities local to the request. */
export function translateXaiRequest(request: Item) {
  const identities = new Map<string, ReturnType<typeof identity>>();
  function tools(values: unknown[], namespace?: string): Item[] {
    return values.flatMap<Item>((value) => {
      if (!isRecord(value))
        throw new Error("Invalid provider tool declaration.");
      const { type, format } = value;
      if (type === "web_search") {
        // xAI rejects both fields and its search always uses live content.
        const { external_web_access, search_context_size, ...search } = value;
        return external_web_access === false ? [] : search;
      }
      if (type === "namespace" && Array.isArray(value["tools"]))
        return tools(value["tools"], String(value["name"]));
      if (type !== "custom" && type !== "function") return value;
      const tool = identity({ ...value, namespace });
      const name = tool.alias;
      const previous = identities.get(name);
      if (previous && previous.key !== tool.key)
        throw new Error(`Tool alias ${name} collides with another tool.`);
      identities.set(name, tool);
      if (tool.alias === tool.name) return value;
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
  let catalog = Array.isArray(declared) ? declared : [];
  const body = { ...request };
  if (Array.isArray(input)) {
    body["input"] = input.flatMap((item: unknown, index) => {
      if (!isRecord(item) || item["type"] !== "additional_tools")
        return [replayInput(item)];
      if (!Array.isArray(declared)) {
        // Only a complete prefix can stand in for the top-level catalog.
        if (index !== 0 || !Array.isArray(item["tools"]))
          throw new Error(
            "The provider adapter requires a complete tool catalog. Start a new scan with features.incremental_tools=false.",
          );
        catalog = item["tools"];
      }
      return [];
    });
  }
  const flattened = tools(catalog);
  body["tools"] = flattened;
  if (
    isRecord(choice) &&
    (choice["type"] === "function" || choice["type"] === "custom")
  ) {
    const tool = identity(choice);
    if (tool.alias !== tool.name)
      body["tool_choice"] = { type: "function", name: tool.alias };
  }
  if (flattened.length === 0) delete body["tool_choice"];
  function restore(value: Item, calls?: Map<string, Item>) {
    const { type, namespace, name } = value;
    if (type !== "function_call" || namespace != null)
      throw new Error("Expected a flattened function call from the provider.");
    if (calls && value["status"] != null && value["status"] !== "completed")
      return;
    const tool = typeof name === "string" ? identities.get(name) : undefined;
    if (!tool) throw new Error(`Provider returned an unknown tool: ${name}`);
    const args = value["arguments"];
    const payload =
      calls && typeof args === "string"
        ? asRecord(parseJson(() => args))
        : undefined;
    if (calls) {
      if (!payload)
        throw new Error(
          `Invalid input for tool ${tool.name}. Expected a JSON object.`,
        );
      const id = value["call_id"];
      if (typeof id !== "string" || !id.trim() || calls.has(id))
        throw new Error("Expected distinct xAI tool call IDs.");
      calls.set(id, { name, payload });
    }
    if (tool.alias === tool.name) return value;
    const restored: Item = { ...value, name: tool.name };
    if (tool.namespace != null) restored["namespace"] = tool.namespace;
    // Codex treats an absent list as an encrypted collaboration message.
    // Provider returned plain JSON, so mark the arguments explicitly as plaintext.
    if (tool.message) {
      requirePlaintext(value["encrypted_function_args"]);
      restored["encrypted_function_args"] = [];
    }
    if (tool.custom) {
      const input = calls ? payload?.["input"] : "";
      if (typeof input !== "string")
        throw new Error(`Invalid input for custom tool ${tool.name}.`);
      delete restored["arguments"];
      restored["type"] = "custom_tool_call";
      restored["input"] = input;
    }
    return restored;
  }
  async function* events(frames: AsyncIterable<Item>) {
    // Codex dispatches tools on the done event. Validate the terminal
    // output before releasing the first such event and everything after it.
    const pending: Item[] = [];
    for await (const event of frames) {
      const { type, item } = event;
      if (type === "response.completed") {
        const response = asRecord(event["response"]);
        if (
          !response ||
          (response["status"] != null && response["status"] !== "completed")
        )
          throw new Error("Invalid xAI completion status.");
        const items = response["output"];
        if (items !== undefined && !Array.isArray(items))
          throw new Error("Invalid xAI output.");
        const streamed = new Map<string, Item>();
        const validated = pending.filter((frame) => {
          const item = frame["item"];
          if (!isCall(item)) return true;
          const done = frame["type"] === "response.output_item.done";
          frame["item"] = restore(item, done ? streamed : undefined);
          if (frame["item"] === undefined) return false;
          // Parallel calls can finish out of order. Compare their declared positions.
          const index = frame["output_index"];
          if (
            done &&
            items &&
            index !== undefined &&
            (typeof index !== "number" ||
              asRecord(items[index])?.["call_id"] !== item["call_id"])
          )
            throw new Error("Conflicting xAI tool call output index.");
          return true;
        });
        if (items !== undefined) {
          const final = new Map<string, Item>();
          response["output"] = items.flatMap((item: unknown) =>
            isCall(item) ? (restore(item, final) ?? []) : [item],
          );
          if (!isDeepStrictEqual(streamed, final))
            throw new Error(
              "Conflicting xAI tool calls in the completed response.",
            );
        }
        yield* validated;
        yield event;
        return;
      }
      if (
        type === "response.failed" ||
        type === "response.incomplete" ||
        type === "error"
      ) {
        yield event;
        return;
      }
      if (pending.length || isCall(item)) {
        pending.push(event);
        yield null;
      } else yield event;
    }
    throw new Error("Incomplete xAI response.");
  }
  return { body, events };
}
