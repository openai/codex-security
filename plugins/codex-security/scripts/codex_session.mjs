/** Reduce a single stream; callers retain error, retry and acceptance policy. */
export async function readCodexSessionTurn(options) {
  let threadId = options.thread.id;
  let status = "in_progress";
  let finalResponse = "";
  let usage = null;
  let lastStreamError = null;
  for await (const event of eventsWithOptionalUsage(options.events)) {
    await options.onEvent(event);
    if (
      event.type === "thread.started" &&
      typeof event["thread_id"] === "string"
    ) {
      threadId = event["thread_id"];
    } else if (
      event.type === "item.completed" &&
      isRecord(event["item"]) &&
      event["item"]["type"] === "agent_message" &&
      typeof event["item"]["text"] === "string"
    ) {
      finalResponse = event["item"]["text"];
    } else if (event.type === "turn.completed") {
      status = "completed";
      usage = event["usage"] ?? null;
      if (options.stopOnCompletion) break;
    } else if (event.type === "error" && typeof event["message"] === "string") {
      lastStreamError = event["message"];
    }
  }
  return { threadId, status, finalResponse, usage, lastStreamError };
}

async function* eventsWithOptionalUsage(events) {
  try {
    yield* events;
  } catch (error) {
    // The pinned SDK accesses this field before yielding a completion with
    // absent usage. Preserve completion without inventing a zero-token receipt.
    if (
      error instanceof TypeError &&
      /\b(?:null|undefined)\b/u.test(error.message) &&
      /\bcache_write_input_tokens\b/u.test(error.message)
    ) {
      yield { type: "turn.completed", usage: null };
      return;
    }
    throw error;
  }
}

function isRecord(value) {
  return typeof value === "object" && value !== null;
}

// Codex exec exposes only the message. Commands quoting it must still be retryable.
const DAYBREAK_REFUSAL =
  "This content was flagged for possible cybersecurity risk. If this seems wrong, try rephrasing your request. If you’re doing authorized security work that requires more cyber permissive safeguards, apply for Daybreak access via https://platform.openai.com/settings/organization/status-and-access before retrying.";
const POLICY_REFUSAL_MESSAGES = new Set([
  DAYBREAK_REFUSAL,
  `stream disconnected before completion: ChatGPT: ${DAYBREAK_REFUSAL} (cyber_policy)`,
  "This content was flagged for possible biological risk.",
  "Request blocked by cyberPolicy.",
  "Request blocked by a safety policy violation.",
  "This content was flagged for possible cybersecurity risk.",
  "This content was flagged for possible cybersecurity risk. If this seems wrong, try rephrasing your request. To get authorized for security work, join the Trusted Access for Cyber program: https://chatgpt.com/cyber",
  "This content was flagged for potentially high-risk cyber activity.",
  "This request has been flagged for possible biological risk.",
  "This request has been flagged for possible cybersecurity risk.",
  "This request has been flagged for potentially high-risk cyber activity.",
  "The input was rejected by the content policy.",
  "Content policy violation",
  "This request was blocked due to a misalignment policy violation.",
]);

export function isPolicyRefusal(message) {
  return POLICY_REFUSAL_MESSAGES.has(
    message.trimEnd().replace(/^Error running remote compact task: /, ""),
  );
}
