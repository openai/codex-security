import { startProviderTransport } from "./provider-transport.js";
import { prepareProviderTools } from "./provider-tools.js";
import { isRecord } from "./record.js";

type Item = Record<string, unknown>;
type RestoreTool = (item: Item, done?: boolean) => Item | undefined;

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
  frames: AsyncIterable<Item>,
  restore: RestoreTool,
) {
  for await (const event of frames) {
    const { type, item } = event;
    if (isRecord(item)) {
      event["item"] = restore(item, type === "response.output_item.done");
      if (!event["item"]) continue;
    }
    if (type === "response.completed")
      restoreOutput(event["response"], restore);
    yield event;
  }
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
      const restore: RestoreTool = (item, done = true) =>
        done && item["type"] === "function_call" && unfinished(item)
          ? undefined
          : output(item, done);
      return {
        body,
        response: (value) => restoreOutput(value, restore),
        events: (frames) => translateEvents(frames, restore),
      };
    },
    environment,
  );
}
