import { isDeepStrictEqual } from "node:util";
import { startProviderTransport } from "./provider-transport.js";
import { prepareProviderTools } from "./provider-tools.js";
import { isRecord } from "./record.js";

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
      // supplies output, every call about to dispatch must agree with it.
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
  return { body, response, events };
}

/** Gate the adapter on the selected endpoint and transport, regardless of provider ID. */
export async function startXaiAdapter(
  definition: unknown,
  environment?: NodeJS.ProcessEnv,
) {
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
  return startResponsesCompatProxy(upstream, environment);
}

export function startResponsesCompatProxy(
  upstream: string,
  environment: NodeJS.ProcessEnv = process.env,
) {
  return startProviderTransport(upstream, "/responses", translate, environment);
}
