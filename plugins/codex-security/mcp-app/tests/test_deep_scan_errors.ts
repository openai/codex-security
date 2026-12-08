import { test } from "node:test";
import assert from "node:assert/strict";
import { importSource } from "./import-module.ts";

const {
  classifyCodexWorkerError,
  codexWorkerTurnError,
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

test(function testNativeTurnFailureClassification() {
  for (const message of [
    "Request blocked by cyberPolicy.",
    "Request blocked by a safety policy violation.",
    "This content was flagged for possible cybersecurity risk.",
    "This content was flagged for possible cybersecurity risk. If this seems wrong, try rephrasing your request. To get authorized for security work, join the Trusted Access for Cyber program: https://chatgpt.com/cyber",
    "This content was flagged for potentially high-risk cyber activity.",
    "This request has been flagged for possible cybersecurity risk.",
    "This request has been flagged for potentially high-risk cyber activity.",
    "This request was blocked due to a misalignment policy violation.",
    "Your workspace inference hook blocked this request.",
    "unexpected status 403 Forbidden: Your workspace inference hook blocked this request., request id: synthetic",
    "Error running remote compact task: Your workspace inference hook blocked this request.",
    "The requested access program is not enabled.",
    'unexpected status 403 Forbidden:  {"detail":{"code":"access_program_not_enabled","message":"Denied, request id: nested"}}\n, request id: synthetic',
    "unexpected status 403 Forbidden: Denied, url: https://example.test/responses, auth error code: access_program_not_enabled",
    "unexpected status 403 Forbidden: The requested access program is not enabled.",
    'unexpected status 403 Forbidden: {"error":{"code":"access_program_not_enabled"}}, url: https://example.test/responses, request id: synthetic',
    "unexpected status 403 Forbidden: The requested access program is not enabled., url: https://example.test/responses",
    '{"error":{"code":"invalid_access_program","message":"Invalid selection"}}',
    '{"error":{"code":"unsupported_access_program"}}',
    "The requested access program cannot be used with this model.",
    "Quota exceeded. Check your plan and billing details.",
    "To use Codex with your ChatGPT plan, upgrade to Plus: https://chatgpt.com/explore/plus.",
    "Your workspace is out of credits. Add credits to continue.",
    "Your workspace is out of credits. Ask your workspace owner to refill in order to continue.",
    "You hit your spend cap set in your workspace. Increase your spend cap to continue.",
    "You hit your spend cap set by the owner of your workspace. Ask an owner to increase your spend cap to continue.",
    "You’ve hit your usage limit. Try again later.",
    "You’ve hit your usage limit for the selected model. Switch to another model to continue.",
    "Error running remote compact task: You’ve hit your usage limit. Try again later.",
  ]) {
    const error = codexWorkerTurnError(message);
    assert.ok(error instanceof DeepScanNonRetryableError, message);
    assert.equal(error.message, message);
  }
  for (const message of [
    "Command failed: Request blocked by cyberPolicy.",
    "Error running remote compact task: Request blocked by cyberPolicy.",
    "Request blocked by cyberPolicy. See the fixture.",
    " Request blocked by cyberPolicy.",
    "429 Too Many Requests",
    "Command failed: Your workspace inference hook blocked this request.",
    "unexpected status 401 Unauthorized: Denied, auth error code: access_program_not_enabled",
    "unexpected status 403 Forbidden: Denied, auth error code: access_program_not_enabled_suffix",
    'unexpected status 403 Forbidden: {"detail":{"code":"other"}}, auth error code: access_program_not_enabled',
    'Command failed: {"error":{"code":"invalid_access_program"}}',
    'unexpected status 403 Forbidden: {"error":{"message":"access_program_not_enabled"}}, url: https://example.test/responses',
    'unexpected status 503 Service Unavailable: {"error":{"code":"unsupported_access_program"}}, url: https://example.test/responses',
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
