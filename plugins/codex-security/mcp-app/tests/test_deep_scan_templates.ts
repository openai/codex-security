import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { importSource } from "./import-module.ts";

const { deepRoleDigests, renderDiscoveryPrompt } = await importSource(
  "src/deep-scan/templates.ts",
);

const discoveryInput = {
  scanId: "a0d89285-66b7-4e4f-b51a-e21b93b7081b",
  pluginRoot: "/fixture/plugins/codex-security",
  targetPath: "/fixture/repository",
  scope: ".",
  userContext: "user context",
  workerLabel: "discovery-0001",
  subagents: 3,
};

const rendered = renderDiscoveryPrompt(discoveryInput);
assert.doesNotMatch(rendered, /false_positive_feedback\.json|severityRubric/);
assert.match(rendered, /default-severity-rubric\.md/);
assert.doesNotMatch(rendered, /\{\{[A-Z0-9_]+\}\}/);
assert.match(rendered, /record_codex_security_scan_draft/);
assert.match(rendered, /reviewState\.deferred/);
const discoveryContext = firstJsonBlock(rendered);
const { scope, ...expectedContext } = discoveryInput;
assert.deepEqual(discoveryContext, {
  ...expectedContext,
  includePaths: [scope],
});

const scoped = {
  previousFindings: ["src/api/send.ts:12 Unchecked destination $&"],
  includePaths: ["src/api", "background jobs/worker.py"],
  userContext: "preserve literal {{DISCOVERY_CONTEXT_JSON}} and $&",
};
const feedbackPath = "/fixture/false_positive_feedback.json";
const withFeedback = renderDiscoveryPrompt(
  { ...discoveryInput, ...scoped },
  feedbackPath,
);
assert.deepEqual(firstJsonBlock(withFeedback), {
  ...discoveryContext,
  ...scoped,
});
assert.ok(withFeedback.includes(JSON.stringify(feedbackPath)));

function firstJsonBlock(prompt: string) {
  const match = prompt.match(/```json\n([\s\S]*?)\n```/);
  assert.ok(match, "prompt should contain a JSON context block");
  return JSON.parse(match[1]);
}

const bytes = await readFile(
  new URL("../../references/deep-scan/discovery.md", import.meta.url),
);
assert.equal(
  deepRoleDigests.discovery,
  createHash("sha256").update(bytes).digest("hex"),
);
