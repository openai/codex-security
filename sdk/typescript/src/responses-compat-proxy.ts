import { isDeepStrictEqual } from "node:util";
import { environmentEntry } from "./auth.js";
import type { JsonObject } from "./config.js";
import { ConfigurationError } from "./errors.js";
import { startProviderTransport } from "./provider-transport.js";
import { prepareProviderTools } from "./provider-tools.js";
import { asRecord, isRecord } from "./record.js";

type Item = Record<string, unknown>;

function unfinished({ status }: Item) {
  return status != null && status !== "completed";
}

function translate(request: Item) {
  const { body, output } = prepareProviderTools(request);
  const streamed = new Map<string, Item>();
  function restore(item: Item, calls?: Map<string, Item>) {
    if (calls && item["type"] === "function_call") {
      const id = item["call_id"];
      if (unfinished(item)) return;
      if (typeof id !== "string" || !id.trim() || calls.has(id))
        throw new Error("Expected distinct xAI tool call IDs.");
      calls.set(id, item);
    }
    return output(item, calls !== undefined);
  }

  function response(value: unknown) {
    if (!isRecord(value)) throw new Error("Invalid xAI response.");
    // Preserve truncated arguments and the provider's failure reason.
    const items = value["output"];
    if (!unfinished(value) && Array.isArray(items) && items.length) {
      const calls = new Map<string, Item>();
      value["output"] = items.flatMap((item: unknown) =>
        isRecord(item) ? (restore(item, calls) ?? []) : [item],
      );
      // Some completion events carry only metadata. When the provider
      // supplies output, Codex needs a matching done event for each call.
      if (calls.size !== streamed.size)
        throw new Error("Incomplete xAI tool calls in the completed response.");
      for (const [id, earlier] of streamed) {
        const final = calls.get(id);
        if (
          !final ||
          final["name"] !== earlier["name"] ||
          (final["arguments"] !== earlier["arguments"] &&
            !isDeepStrictEqual(
              JSON.parse(String(earlier["arguments"])),
              JSON.parse(String(final["arguments"])),
            ))
        )
          throw new Error(
            "Conflicting xAI tool call in the completed response.",
          );
      }
    }
    return value;
  }

  async function* events(frames: AsyncIterable<Item>) {
    // Codex dispatches tools on the done event. Validate the terminal
    // output before releasing the first such event and everything after it.
    const pending: Item[] = [];
    for await (const event of frames) {
      const { type, item } = event;
      if (type === "response.completed") {
        const validated = pending.filter((frame) => {
          const item = frame["item"];
          if (!isRecord(item)) return true;
          const done = frame["type"] === "response.output_item.done";
          frame["item"] = restore(item, done ? streamed : undefined);
          return frame["item"] !== undefined;
        });
        if (unfinished(response(event["response"])))
          throw new Error("Invalid xAI completion status.");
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
      if (
        pending.length ||
        (isRecord(item) &&
          (item["type"] === "function_call" ||
            item["type"] === "custom_tool_call"))
      ) {
        pending.push(event);
        yield null;
      } else yield event;
    }
    throw new Error("Incomplete xAI response.");
  }
  return { body, events };
}

function loopbackEnvironment(
  environment: NodeJS.ProcessEnv,
): Record<string, string> {
  const upper = environmentEntry(environment, "NO_PROXY");
  const lower = environmentEntry(environment, "no_proxy");
  const exclude = (value?: string) => {
    if (!value) return "127.0.0.1";
    if (value === "*" || value.split(",").includes("127.0.0.1")) return value;
    return `${value},127.0.0.1`;
  };
  return {
    NO_PROXY: exclude(upper ?? lower),
    ...(process.platform !== "win32" && { no_proxy: exclude(lower ?? upper) }),
  };
}

export async function startXaiAdapter(
  settings: JsonObject,
  environment: NodeJS.ProcessEnv = process.env,
  selected: unknown = settings["model_provider"],
) {
  if (typeof selected !== "string") return;
  const definition = asRecord(settings["model_providers"])?.[selected];
  if (!isRecord(definition)) return;
  const { base_url, wire_api, supports_websockets } = definition;
  const upstream = "https://api.x.ai/v1";
  if (
    typeof base_url !== "string" ||
    URL.parse(base_url)?.href.replace(/\/$/, "") !== upstream ||
    (wire_api ?? "responses") !== "responses" ||
    supports_websockets === true
  )
    return;
  // Codex expands literal keys as CLI overrides, above the private profile.
  // Reject conflicting routes before sending the selected provider's credentials.
  for (const key of Object.keys(settings)) {
    if (key === "model_providers") continue;
    const [table, id] = key
      .split("=", 1)[0]!
      .split(".")
      .map((part) => part.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, ""))
      .filter(Boolean);
    if (table === "model_providers" && (!id || id === selected))
      throw new ConfigurationError(
        "Use a nested model_providers table for the xAI endpoint and credentials.",
      );
  }
  const proxy = await startResponsesCompatProxy(upstream, environment);
  return {
    // Translation needs the complete tool catalog on each request.
    config: {
      features: { incremental_tools: false },
      model_providers: { [selected]: { base_url: proxy.baseUrl } },
    },
    environment: loopbackEnvironment(environment),
    close: proxy.close,
  };
}

export function startResponsesCompatProxy(
  upstream: string,
  environment: NodeJS.ProcessEnv = process.env,
) {
  return startProviderTransport(upstream, "/responses", translate, environment);
}
