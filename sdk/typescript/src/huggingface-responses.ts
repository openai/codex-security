import { createHash } from "node:crypto";
import { startProviderTransport } from "./provider-transport.js";
import { isRecord } from "./record.js";
import { errorMessage } from "./errors.js";
import {
  huggingFaceChatRequest,
  huggingFaceChatResponse,
} from "./huggingface-chat.js";

interface ToolIdentity {
  name: string;
  namespace?: string;
  custom: boolean;
}

function isCollaborationMessage(tool: ToolIdentity) {
  return (
    tool.namespace === "collaboration" &&
    ["spawn_agent", "send_message", "followup_task"].includes(tool.name)
  );
}

function parameters(tool: ToolIdentity, value: unknown) {
  if (!isCollaborationMessage(tool) || !isRecord(value)) return value;
  const schema = structuredClone(value);
  const fields = schema["properties"];
  if (isRecord(fields) && isRecord(fields["message"]))
    delete fields["message"]["encrypted"];
  return schema;
}

/** HF chat accepts flat function tools; Codex uses namespaces and freeform tools. */
export function huggingFaceRequest(request: Record<string, unknown>) {
  const identities = new Map<string, ToolIdentity>();
  function alias(identity: ToolIdentity): string {
    // Chat tool names are limited to 64 characters. Keep names readable without
    // letting truncation or namespace separators merge distinct tool identities.
    const label = [identity.namespace, identity.name]
      .filter(Boolean)
      .join("__")
      .replace(/[^a-zA-Z0-9_-]/g, "_")
      .slice(0, 48);
    return `${label}_${createHash("sha256").update(JSON.stringify(identity)).digest("hex").slice(0, 12)}`;
  }
  function identity(
    tool: Record<string, unknown>,
    namespace?: string,
  ): ToolIdentity {
    if (typeof tool["name"] !== "string")
      throw new Error("HF tool has no name.");
    return {
      name: tool["name"],
      ...(namespace === undefined ? {} : { namespace }),
      custom: tool["type"] === "custom" || tool["type"] === "custom_tool_call",
    };
  }
  function tools(values: unknown[], namespace?: string): unknown[] {
    return values.flatMap((value) => {
      if (!isRecord(value)) throw new Error("Invalid HF tool declaration.");
      if (value["type"] === "namespace" && Array.isArray(value["tools"])) {
        return tools(value["tools"], String(value["name"]));
      }
      if (value["type"] !== "function" && value["type"] !== "custom") {
        throw new Error(
          `Hugging Face does not support the ${value["type"]} tool. Disable hosted web search with web_search="disabled".`,
        );
      }
      const tool = identity(value, namespace);
      const name = alias(tool);
      const format = value["format"];
      identities.set(name, tool);
      return [
        {
          type: "function",
          name,
          description: `${namespace ? namespace + "." : ""}${tool.name}: ${value["description"] ?? ""}`,
          parameters: tool.custom
            ? {
                type: "object",
                properties: {
                  input: {
                    type: "string",
                    description:
                      isRecord(format) && format["type"] === "grammar"
                        ? `The complete freeform tool input, matching this ${format["syntax"]} grammar:\n${format["definition"]}`
                        : "The complete freeform tool input.",
                  },
                },
                required: ["input"],
                additionalProperties: false,
              }
            : parameters(tool, value["parameters"]),
          strict: tool.custom ? true : value["strict"],
        },
      ];
    });
  }
  function input(raw: unknown): unknown {
    if (!isRecord(raw)) return raw;
    const { internal_chat_message_metadata_passthrough: _metadata, ...value } =
      raw;
    if (
      value["type"] === "function_call" ||
      value["type"] === "custom_tool_call"
    ) {
      const tool = identity(
        value,
        typeof value["namespace"] === "string" ? value["namespace"] : undefined,
      );
      if (isCollaborationMessage(tool)) {
        const encrypted = value["encrypted_function_args"];
        if (
          encrypted != null &&
          !(Array.isArray(encrypted) && encrypted.length === 0)
        )
          throw new Error(
            "HF chat can replay only plaintext collaboration arguments.",
          );
        delete value["encrypted_function_args"];
      }
      const { namespace: _namespace, input: freeform, ...rest } = value;
      return {
        ...rest,
        type: "function_call",
        name: alias(tool),
        arguments: tool.custom
          ? JSON.stringify({ input: freeform })
          : value["arguments"],
      };
    }
    if (value["type"] === "custom_tool_call_output")
      return { ...value, type: "function_call_output" };
    return value;
  }
  const body = {
    ...request,
    stream: request["stream"],
    tool_choice: request["tool_choice"],
    tools: tools(Array.isArray(request["tools"]) ? request["tools"] : []),
    input: Array.isArray(request["input"])
      ? request["input"].map(input)
      : request["input"],
  };
  const choice = request["tool_choice"];
  if (isRecord(choice)) {
    if (choice["type"] !== "function" && choice["type"] !== "custom") {
      throw new Error(`HF does not support tool choice ${choice["type"]}.`);
    }
    body["tool_choice"] = {
      type: "function",
      function: {
        name: alias(
          identity(
            choice,
            typeof choice["namespace"] === "string"
              ? choice["namespace"]
              : undefined,
          ),
        ),
      },
    };
  }
  function output(value: Record<string, unknown>): Record<string, unknown> {
    if (value["type"] !== "function_call") return value;
    const tool = identities.get(String(value["name"]));
    if (tool === undefined)
      throw new Error(`HF returned an unknown tool: ${value["name"]}`);
    const { arguments: args, ...rest } = value;
    const restored = {
      ...rest,
      // Codex treats collaboration messages as encrypted unless the list is explicit.
      ...(isCollaborationMessage(tool) ? { encrypted_function_args: [] } : {}),
      name: tool.name,
      ...(tool.namespace === undefined ? {} : { namespace: tool.namespace }),
    };
    if (!tool.custom) return { ...restored, arguments: args };
    const input = JSON.parse(String(args))?.input;
    if (typeof input !== "string")
      throw new Error(
        `HF returned invalid input for custom tool ${tool.name}.`,
      );
    return { ...restored, type: "custom_tool_call", input };
  }
  return { body, output };
}

function translate(parsed: Record<string, unknown>) {
  if (parsed["stream"] !== true)
    throw new Error(
      "The HF scan adapter requires a streaming Responses request.",
    );
  const translation = huggingFaceRequest(parsed);
  const body = huggingFaceChatRequest(translation.body);
  async function* events(frames: AsyncIterable<string>) {
    try {
      const completion = huggingFaceChatResponse();
      for await (const data of frames) {
        if (data === "[DONE]") break;
        const chunk: unknown = JSON.parse(data);
        if (!isRecord(chunk))
          throw new Error("Invalid Hugging Face stream event.");
        if (chunk["error"]) {
          const error = isRecord(chunk["error"])
            ? chunk["error"]
            : { message: String(chunk["error"]) };
          yield `data: ${JSON.stringify({ type: "response.failed", response: { status: "failed", error } })}\n\n`;
          return;
        }
        completion.add(chunk);
        yield ": upstream\n\n";
      }
      const generation = completion.finish();
      // Validate the entire generation before emitting tool calls.
      const completed = {
        ...generation,
        output: generation.output.map(translation.output),
      };
      yield `data: ${JSON.stringify({ type: "response.created", response: { ...completed, status: "in_progress", output: [] } })}\n\n`;
      for (const [output_index, item] of completed.output.entries()) {
        for (const type of [
          "response.output_item.added",
          "response.output_item.done",
        ]) {
          const eventItem =
            type === "response.output_item.added" &&
            item["type"] === "custom_tool_call"
              ? { ...item, input: "" }
              : item;
          yield `data: ${JSON.stringify({ type, output_index, item: eventItem })}\n\n`;
        }
      }
      yield `data: ${JSON.stringify({ type: "response.completed", response: completed })}\n\n`;
    } catch (error) {
      yield `data: ${JSON.stringify({ type: "response.failed", response: { status: "failed", error: { message: errorMessage(error) } } })}\n\n`;
    }
  }

  return { body, events };
}

export function startHuggingFaceResponsesAdapter(
  upstream: string,
  environment: NodeJS.ProcessEnv = process.env,
) {
  return startProviderTransport(
    upstream,
    "/chat/completions",
    translate,
    environment,
  );
}
