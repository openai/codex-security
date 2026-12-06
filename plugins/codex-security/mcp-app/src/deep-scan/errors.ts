import { asRecord } from "../record.js";
import type { DeepScanRunState } from "./types.js";

const STALE_COORDINATOR_GENERATION_MESSAGE =
  "Deep Scan coordinator lease belongs to a newer generation.";

// The SDK currently exposes only the message for turn errors. Match known
// terminal messages exactly so repository output embedded in another error
// cannot be mistaken for a permanent failure.
const CYBERSECURITY_POLICY_REFUSAL_MESSAGES = new Set([
  "Request blocked by cyberPolicy.",
  "Request blocked by a safety policy violation.",
  "This content was flagged for possible cybersecurity risk.",
  "This content was flagged for possible cybersecurity risk. If this seems wrong, try rephrasing your request. To get authorized for security work, join the Trusted Access for Cyber program: https://chatgpt.com/cyber",
  "This content was flagged for potentially high-risk cyber activity.",
  "This request has been flagged for possible cybersecurity risk.",
  "This request has been flagged for potentially high-risk cyber activity.",
  "This request was blocked due to a misalignment policy violation.",
]);

/** A confirmed terminal worker failure that stops the scan without retries. */
export class DeepScanNonRetryableError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "DeepScanNonRetryableError";
  }
}

const USAGE_LIMIT_MESSAGES = new Set([
  "Quota exceeded. Check your plan and billing details.",
  "To use Codex with your ChatGPT plan, upgrade to Plus: https://chatgpt.com/explore/plus.",
  "Your workspace is out of credits. Add credits to continue.",
  "Your workspace is out of credits. Ask your workspace owner to refill in order to continue.",
  "You hit your spend cap set in your workspace. Increase your spend cap to continue.",
  "You hit your spend cap set by the owner of your workspace. Ask an owner to increase your spend cap to continue.",
]);

// Codex exec exposes a message on turn.failed. A streamed denial uses the
// default message, HTTP 400 surfaces the API body, and HTTP 403 adds metadata.
function isPermanentAccessDenial(reason: string): boolean {
  if (reason === "Your workspace inference hook blocked this request.")
    return true;
  const forbidden =
    /^unexpected status 403 Forbidden: (\{.*\}|.*?)(?:, url: https?:\/\/\S|, (?:cf-ray|request id|auth error(?: code)?): \S|$)/s.exec(
      reason,
    );
  const body = forbidden?.[1] ?? reason;
  if (
    body === "The requested access program is not enabled." ||
    body === "The requested access program cannot be used with this model."
  )
    return true;
  // On 403 Codex checks detail.code, then error.code, then the auth header.
  const headerDenial =
    forbidden !== null &&
    reason.endsWith(", auth error code: access_program_not_enabled");
  if (!body.trimStart().startsWith("{")) return headerDenial;
  try {
    const payload = asRecord(JSON.parse(body));
    const detail = forbidden && asRecord(payload?.detail)?.code;
    const code =
      typeof detail === "string" ? detail : asRecord(payload?.error)?.code;
    if (typeof code !== "string") return headerDenial;
    return (
      code === "access_program_not_enabled" ||
      code === "invalid_access_program" ||
      code === "unsupported_access_program"
    );
  } catch {
    return headerDenial;
  }
}

// Classify only terminal turn failures; diagnostics can contain arbitrary output.
export function codexWorkerTurnError(message: string): Error {
  const reason = message.replace(/^Error running remote compact task: /, "");
  if (isPermanentAccessDenial(reason))
    return new DeepScanNonRetryableError(message);
  if (
    CYBERSECURITY_POLICY_REFUSAL_MESSAGES.has(message) ||
    USAGE_LIMIT_MESSAGES.has(reason) ||
    reason.startsWith("You’ve hit your usage limit.") ||
    reason.startsWith("You’ve hit your usage limit for ")
  ) {
    return new DeepScanNonRetryableError(message);
  }
  return new Error(message);
}

/** A store read confirmed that this coordinator no longer owns the scan. */
export class DeepScanOwnershipChangedError extends Error {
  constructor(
    readonly run: DeepScanRunState,
    cause: unknown,
  ) {
    super(errorMessage(cause), { cause });
    this.name = "DeepScanOwnershipChangedError";
  }
}

/** Only a store-confirmed state for this scan establishes ownership loss. */
export function confirmedOwnershipChange(
  error: unknown,
  scanId: string,
): DeepScanOwnershipChangedError | undefined {
  for (let cause = error; cause instanceof Error; cause = cause.cause) {
    if (
      cause instanceof DeepScanOwnershipChangedError &&
      cause.run.scanId === scanId
    )
      return cause;
  }
}

export function deepScanErrorMessage(error: unknown): string {
  return (
    (error instanceof Error ? error.message : String(error)).trim() ||
    "Codex Security Deep Scan failed."
  );
}

export function isStaleCoordinatorGenerationError(error: unknown): boolean {
  for (let current = error; current instanceof Error; current = current.cause) {
    if (current.message.includes(STALE_COORDINATOR_GENERATION_MESSAGE))
      return true;
  }
  return false;
}

export function classifyCodexWorkerError(error: unknown): Error {
  // OS error codes alone do not establish a permanent failure, and SDK errors
  // can contain arbitrary command output. Leave both on the normal retry path
  // unless a producer explicitly identifies the failure as nonretryable.
  return error instanceof Error ? error : new Error(String(error));
}

export function abortError(reason?: unknown): Error {
  const error = new Error("Deep Scan worker was aborted.", { cause: reason });
  error.name = "AbortError";
  return error;
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function exceedsContext(error: unknown) {
  if (asRecord(error)?.code === "context_length_exceeded") return true;
  const message = errorMessage(error);
  return (
    /\binput exceeds the maximum length of \d+(?:,\d{3})* characters\b/i.test(
      message,
    ) ||
    /\b(?:context_length_exceeded|context (?:length|window) exceeded|maximum context length is|exceeds? (?:the |this model's |the model's )?context (?:length|window)|(?:ran out of room in|exceeded) (?:the |this model's |the model's )?context window)\b/i.test(
      message,
    )
  );
}

export function errorNameWithCode(error: Error): string {
  const code =
    "code" in error && typeof error.code === "string" ? error.code : undefined;
  return code ? `${error.name}:${code}` : error.name;
}
