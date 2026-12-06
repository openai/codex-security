import { HUGGINGFACE_CODEX_PROVIDER, usesHuggingFaceRouter } from "./config.js";
import { prepareProviderTools } from "./provider-tools.js";
import { startProviderTransport } from "./provider-transport.js";
import { isRecord } from "./record.js";
import {
  huggingFaceChatRequest,
  huggingFaceChatResponse,
} from "./huggingface-chat.js";

function translate(parsed: Record<string, unknown>) {
  if (parsed["stream"] !== true)
    throw new Error(
      "The HF scan adapter requires a streaming Responses request.",
    );
  const translation = prepareProviderTools(parsed);
  const body = huggingFaceChatRequest(translation.body);
  async function* events(frames: AsyncIterable<Record<string, unknown>>) {
    const completion = huggingFaceChatResponse();
    for await (const chunk of frames) {
      if (chunk["error"]) {
        const error = isRecord(chunk["error"])
          ? chunk["error"]
          : { message: String(chunk["error"]) };
        yield {
          type: "response.failed",
          response: { status: "failed", error },
        };
        return;
      }
      completion.add(chunk);
      yield null; // Keep Codex connected while assembling the complete generation.
    }
    const generation = completion.finish();
    // Validate the entire generation before emitting tool calls.
    const completed = {
      ...generation,
      output: generation.output.map((item) => translation.output(item)),
    };
    yield {
      type: "response.created",
      response: { ...completed, status: "in_progress", output: [] },
    };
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
        yield { type, output_index, item: eventItem };
      }
    }
    yield { type: "response.completed", response: completed };
  }

  return { body, events };
}

export async function startHuggingFaceAdapter(
  definition: unknown,
  environment?: NodeJS.ProcessEnv,
) {
  if (
    !isRecord(definition) ||
    !usesHuggingFaceRouter(definition) ||
    (definition["wire_api"] ?? "responses") !== "responses" ||
    definition["supports_websockets"] === true
  )
    return;
  return startHuggingFaceResponsesAdapter(
    HUGGINGFACE_CODEX_PROVIDER.base_url,
    environment,
  );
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
