import { isPolicyRefusal } from "../../../scripts/codex_session.mjs";
import { asRecord } from "../record.js";
import type { DeepScanRunState } from "./types.js";

const STALE_COORDINATOR_GENERATION_MESSAGE =
  "Deep Scan coordinator lease belongs to a newer generation.";

/** A confirmed terminal worker failure that stops the scan without retries. */
export class DeepScanNonRetryableError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "DeepScanNonRetryableError";
  }
}

/** Writer absence confirmed while discovery was active, before optional diagnostics. */
export class ConfirmedWriterUnavailableError extends DeepScanNonRetryableError {}

export class DeepScanUsageLimitError extends DeepScanNonRetryableError {}

export function shouldPauseForUsageLimit(
  run: DeepScanRunState,
  error: unknown,
) {
  return !run.sdkOwnsCompletion && error instanceof DeepScanUsageLimitError;
}

// Keep the first terminal cause unless a sibling denial rules out a pause.
export function terminalError(run: DeepScanRunState, ...errors: unknown[]) {
  const stops = errors.filter(
    (error) => error instanceof DeepScanNonRetryableError,
  );
  return (
    stops.find((error) => !shouldPauseForUsageLimit(run, error)) ?? stops.at(0)
  );
}

const USAGE_LIMIT_MESSAGES = new Set([
  "Quota exceeded. Check your plan and billing details.",
  "To use Codex with your ChatGPT plan, upgrade to Plus: https://chatgpt.com/explore/plus.",
  "Your workspace is out of credits. Add credits to continue.",
  "Your workspace is out of credits. Ask your workspace owner to refill in order to continue.",
  "You hit your spend cap set in your workspace. Increase your spend cap to continue.",
  "You hit your spend cap set by the owner of your workspace. Ask an owner to increase your spend cap to continue.",
]);

export function isSubscriptionLimit(message: unknown) {
  return (
    typeof message === "string" &&
    /^(?:Error running remote compact task: )?You’ve hit your usage limit(?:\.| for )/u.test(
      message,
    )
  );
}

// Classify only terminal turn failures; diagnostics can contain arbitrary output.
export function codexWorkerTurnError(message: string): Error {
  const reason = message.replace(/^Error running remote compact task: /, "");
  if (isSubscriptionLimit(message)) return new DeepScanUsageLimitError(message);
  if (
    isPolicyRefusal(message) ||
    isAccessDenied(reason) ||
    USAGE_LIMIT_MESSAGES.has(reason)
  )
    return new DeepScanNonRetryableError(message);
  return new Error(message);
}

function isAccessDenied(reason: string): boolean {
  // Codex exec emits bare HTTP 400 bodies and wraps 403 bodies with metadata.
  const forbidden =
    /^unexpected status 403 Forbidden: (\s*\{.*\}\s*|.*?)(?:, (?:url|cf-ray|request id|auth error(?: code)?): \S|$)/s.exec(
      reason,
    );
  const body = forbidden?.[1] ?? reason;
  if (
    body === "Your workspace inference hook blocked this request." ||
    body === "The requested access program is not enabled." ||
    body ===
      "The requested Cyber access program is not authorized for this workspace." ||
    body === "The requested access program cannot be used with this model."
  )
    return true;

  let code: unknown;
  if (body.trimStart().startsWith("{")) {
    try {
      const { detail, error } = JSON.parse(body);
      // Native 403s prefer detail.code to error.code, then the auth header.
      const [first, second] = forbidden ? [detail, error] : [error, detail];
      code = typeof first?.code === "string" ? first.code : second?.code;
    } catch {
      // Codex can truncate the body before appending the headers.
    }
  }
  if (forbidden && typeof code !== "string")
    code = /, auth error code: (\w+)$/u.exec(reason)?.[1];
  return (
    code === "inference_hook_denied" ||
    code === "access_program_not_enabled" ||
    code === "invalid_access_program" ||
    code === "unsupported_access_program"
  );
}

/** Interpret the error attached to a completed native parent turn. */
export function parentPolicyRefusal(error: unknown): string | undefined {
  const { codex_error_info: code, message } = asRecord(error) ?? {};
  if (typeof message !== "string") return;
  if (
    code === "cyber_policy" ||
    code === "bio_policy" ||
    code === "misalignment_policy_violation"
  )
    return message || code;
  if (code != null && code !== "invalid_prompt" && code !== "other") return;
  if (isPolicyRefusal(message)) return message;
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

// Before thread.started, Codex exec can fail without emitting turn.failed.
export function codexWorkerStartupError(error: unknown): Error {
  const original = classifyCodexWorkerError(error);
  const prefix = "Codex Exec exited with code 1: ";
  if (!original.message.startsWith(prefix)) return original;
  const last = original.message
    .slice(prefix.length)
    .trimEnd()
    .split("\n")
    .at(-1);
  if (
    !last?.startsWith("Error: thread/start: thread/start failed: ") ||
    !last.endsWith(
      "failed to prepare Windows sandbox: windows unelevated restricted-token sandbox cannot enforce deny-read restrictions directly; refusing to run unsandboxed (code -32603)",
    )
  )
    return original;
  return new DeepScanNonRetryableError(
    'Ask your administrator to set up the elevated Codex Windows sandbox for this account (windows.sandbox = "elevated"). Keep the required read restrictions in place.\n' +
      original.message,
    { cause: original },
  );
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
