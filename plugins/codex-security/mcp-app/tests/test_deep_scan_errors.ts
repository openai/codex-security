import { test } from "node:test";
import assert from "node:assert/strict";
import { importSource } from "./import-module.ts";

const {
  classifyCodexWorkerError,
  codexWorkerStartupError,
  codexWorkerTurnError,
  parentPolicyRefusal,
  DeepScanNonRetryableError,
  exceedsContext,
} = await importSource("src/deep-scan/errors.ts");

test("only an explicit terminal classification survives a worker exception", () => {
  for (const original of [
    new DeepScanNonRetryableError("Rejected worker permission profile."),
    new Error("Request blocked by cyberPolicy."),
    new Error("Codex Exec exited with code 2: failed to load configuration"),
    new Error("authentication required"),
    Object.assign(new Error("spawn codex ENOENT"), { code: "ENOENT" }),
  ]) {
    assert.equal(classifyCodexWorkerError(original), original);
  }
});

test("a Windows worker that cannot enforce deny-read stops at startup", () => {
  const reason =
    "failed to prepare Windows sandbox: windows unelevated restricted-token sandbox cannot enforce deny-read restrictions directly; refusing to run unsandboxed";
  const prefix =
    "Codex Exec exited with code 1: Reading prompt from stdin...\r\n";
  const last = `Error: thread/start: thread/start failed: error creating thread: ${reason} (code -32603)`;
  const failure = new Error(prefix + last + "\r\n");
  const classified = codexWorkerStartupError(failure);
  assert.ok(classified instanceof DeepScanNonRetryableError);
  assert.ok(classified.message.includes('windows.sandbox = "elevated"'));
  assert.ok(classified.message.endsWith(failure.message));
  assert.equal(classified.cause, failure);
  assert.equal(classifyCodexWorkerError(failure), failure);
  for (const message of [
    last,
    prefix + reason,
    prefix + last + "\nError: timeout",
  ]) {
    const unrelated = new Error(message);
    assert.equal(codexWorkerStartupError(unrelated), unrelated);
  }
});

test("only policy failures from completed parent turns stop a scan", () => {
  const fallback =
    "Error running remote compact task: The input was rejected by the content policy.";
  for (const [code, message, expected] of [
    ["cyber_policy", "", "cyber_policy"],
    ["other", "", undefined],
    ["cyber_policy", "Synthetic refusal", "Synthetic refusal"],
    ["bio_policy", "Synthetic refusal", "Synthetic refusal"],
    ["misalignment_policy_violation", "Synthetic refusal", "Synthetic refusal"],
    ["invalid_prompt", fallback, fallback],
    ["invalid_prompt", fallback + "\n", fallback + "\n"],
    ["invalid_prompt", "Content policy violation", "Content policy violation"],
    ["invalid_prompt", "Command failed: " + fallback, undefined],
    ["policy_capacity_unavailable", fallback, undefined],
    ["policy_capacity_unavailable", fallback + "\n", undefined],
  ]) {
    assert.equal(
      parentPolicyRefusal({ codex_error_info: code, message }),
      expected,
    );
  }
});

test(function testNativeTurnFailureClassification() {
  const daybreakRefusal =
    "This content was flagged for possible cybersecurity risk. If this seems wrong, try rephrasing your request. If you’re doing authorized security work that requires more cyber permissive safeguards, apply for Daybreak access via https://platform.openai.com/settings/organization/status-and-access before retrying.";
  const streamRefusal = `stream disconnected before completion: ChatGPT: ${daybreakRefusal} (cyber_policy)`;
  for (const message of [
    daybreakRefusal,
    streamRefusal,
    "Request blocked by cyberPolicy.",
    "Request blocked by a safety policy violation.",
    "This content was flagged for possible biological risk.",
    "This content was flagged for possible cybersecurity risk.",
    "This content was flagged for possible cybersecurity risk. ",
    "This content was flagged for possible cybersecurity risk. If this seems wrong, try rephrasing your request. To get authorized for security work, join the Trusted Access for Cyber program: https://chatgpt.com/cyber",
    "This content was flagged for potentially high-risk cyber activity.",
    "This request has been flagged for possible biological risk.",
    "This request has been flagged for possible cybersecurity risk.",
    "This request has been flagged for potentially high-risk cyber activity.",
    "The input was rejected by the content policy.",
    "Content policy violation",
    "This request was blocked due to a misalignment policy violation.",
    "Your workspace inference hook blocked this request.",
    'unexpected status 403 Forbidden: {"detail":{"code":"inference_hook_denied","message":"Restricted."}}, url: https://example.test/responses',
    "Error running remote compact task: The requested access program cannot be used with this model.",
    'unexpected status 403 Forbidden:  {"detail":{"code":"access_program_not_enabled","message":"Denied, request id: nested"}}\n, request id: synthetic',
    "unexpected status 403 Forbidden: Denied, url: https://example.test/responses, auth error code: access_program_not_enabled",
    "unexpected status 403 Forbidden: The requested access program is not enabled., url: https://example.test/responses",
    "unexpected status 403 Forbidden: The requested Cyber access program is not authorized for this workspace.",
    "unexpected status 403 Forbidden: The requested Cyber access program is not authorized for this workspace., request id: synthetic",
    '{"error":{"code":"invalid_access_program","message":"Invalid selection"}}',
    '{"detail":{"code":"invalid_access_program","message":"Invalid selection"}}',
    "unexpected status 403 Forbidden: Denied, auth error code: unsupported_access_program",
    "Quota exceeded. Check your plan and billing details.",
    "To use Codex with your ChatGPT plan, upgrade to Plus: https://chatgpt.com/explore/plus.",
    "Your workspace is out of credits. Add credits to continue.",
    "Your workspace is out of credits. Ask your workspace owner to refill in order to continue.",
    "You hit your spend cap set in your workspace. Increase your spend cap to continue.",
    "You hit your spend cap set by the owner of your workspace. Ask an owner to increase your spend cap to continue.",
    "You’ve hit your usage limit. Try again later.",
    "You’ve hit your usage limit for the selected model. Switch to another model to continue.",
    "Error running remote compact task: You’ve hit your usage limit. Try again later.",
    "Error running remote compact task: Request blocked by cyberPolicy.",
  ]) {
    const error = codexWorkerTurnError(message);
    assert.ok(error instanceof DeepScanNonRetryableError, message);
    assert.equal(error.message, message);
  }
  for (const message of [
    `Command failed: ${daybreakRefusal}`,
    `Command failed: ${streamRefusal}`,
    "Command failed: Request blocked by cyberPolicy.",
    "Error running remote compact task: Command failed: Request blocked by cyberPolicy.",
    "Request blocked by cyberPolicy. See the fixture.",
    " Request blocked by cyberPolicy.",
    "429 Too Many Requests",
    "Command failed: Your workspace inference hook blocked this request.",
    "Your access token could not be refreshed because you have since logged out or signed in to another account. Please sign in again.",
    "unexpected status 403 Forbidden: Select another program., url: https://example.test/responses",
    "unexpected status 503 Service Unavailable: The requested Cyber access program is not authorized for this workspace.",
    "Command failed: The requested Cyber access program is not authorized for this workspace.",
    '{"error":{"code":"other"},"detail":{"code":"inference_hook_denied"}}',
    'unexpected status 403 Forbidden: {"detail":{"code":"other"},"error":{"code":"access_program_not_enabled"}}, auth error code: access_program_not_enabled',
    'unexpected status 503 Service Unavailable: {"error":{"code":"unsupported_access_program"}}, auth error code: access_program_not_enabled',
    '{"error":{"code":"invalid_access_program"}',
    "Command failed: Quota exceeded. Check your plan and billing details.",
    "Error running remote compact task: stream disconnected before completion: synthetic reset",
  ]) {
    const error = codexWorkerTurnError(message);
    assert.ok(!(error instanceof DeepScanNonRetryableError), message);
    assert.equal(error.message, message);
  }
});

test("context limits include token and character caps with complete error codes", () => {
  for (const message of [
    "Your input exceeds the context window of this model.",
    "This model's maximum context length is 128000 tokens.",
    "compaction service context window exceeded",
    "The request exceeded the model's context window.",
    "Context length exceeded",
    "Input exceeds the maximum length of 1,280,000 characters.",
    "Input exceeds the maximum length of 128000 characters.",
  ]) {
    assert.equal(exceedsContext(message), true, message);
  }
  for (const message of [
    "Keep the context window small when writing prompts.",
    "Input exceeds the maximum length of 1,280,00 characters.",
    "Input exceeds the maximum length of 128000 bytes.",
    "unknown_context_length_exceeded",
    "context_length_exceeded_status",
  ]) {
    assert.equal(exceedsContext(message), false, message);
  }
});
