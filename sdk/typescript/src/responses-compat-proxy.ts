import { startProviderTransport } from "./provider-transport.js";
import { prepareProviderTools } from "./provider-tools.js";
import { isRecord } from "./record.js";

type Item = Record<string, unknown>;
type RestoreTool = (item: Item, completedIds?: Set<string>) => Item | undefined;

function unfinished({ status }: Item) {
  return status != null && status !== "completed";
}

function restoreOutput(response: unknown, restore: RestoreTool) {
  if (!isRecord(response)) throw new Error("Invalid xAI response.");
  // An unfinished response can contain truncated JSON in a tool's arguments.
  // Keep that evidence and the provider's failure or interruption reason.
  if (!unfinished(response) && Array.isArray(response["output"])) {
    const completedIds = new Set<string>();
    response["output"] = response["output"].flatMap((item: unknown) =>
      isRecord(item) ? (restore(item, completedIds) ?? []) : [item],
    );
  }
  return response;
}

async function* translateEvents(
  frames: AsyncIterable<Item>,
  restore: RestoreTool,
) {
  // Codex launches a tool as soon as its done event arrives. After the
  // first call, preserve event order while validating the full generation.
  const pending: Item[] = [];
  const completedIds = new Set<string>();
  for await (const event of frames) {
    const { type, item } = event;
    if (isRecord(item)) {
      event["item"] = restore(
        item,
        type === "response.output_item.done" ? completedIds : undefined,
      );
      if (!event["item"]) continue;
    }
    if (type === "response.completed") {
      if (unfinished(restoreOutput(event["response"], restore)))
        throw new Error("Invalid xAI completion status.");
      yield* pending;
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
    if (completedIds.size) {
      pending.push(event);
      yield null;
    } else yield event;
  }
  if (pending.length) throw new Error("Incomplete xAI response.");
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
  return startProviderTransport(
    upstream,
    "/responses",
    (request) => {
      const { body, output } = prepareProviderTools(request);
      // Codex dispatches done items even when the call is marked incomplete.
      const restore: RestoreTool = (item, completedIds) => {
        if (completedIds && item["type"] === "function_call") {
          if (unfinished(item)) return;
          const id = item["call_id"];
          if (typeof id !== "string" || !id.trim() || completedIds.has(id))
            throw new Error("Expected distinct xAI tool call IDs.");
          completedIds.add(id);
        }
        return output(item, completedIds !== undefined);
      };
      return {
        body,
        response: (value) => restoreOutput(value, restore),
        events: (frames) => translateEvents(frames, restore),
      };
    },
    environment,
  );
}
