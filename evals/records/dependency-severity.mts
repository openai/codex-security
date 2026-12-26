import assert from "node:assert/strict";
import { test } from "node:test";
import { classifySeverity } from "../../sdk/typescript/dist/index.js";

const overwrite =
  "Any signed-in customer can upload an icon. A trace on the serving build shows that malformed bytes pass validation and the native image decoder overwrites adjacent heap memory. The worker aborts, dropping several pending previews before recovery. The report does not identify a useful write target or a way to sustain the outage.";
const workerControl =
  "On the shared development backend an internal tester with ordinary user permissions uploaded an icon through the application. The native decoder overwrote a callback and repeatedly ran user-selected commands as the worker, which can read other teams’ private files. Execution depends on the worker binary’s memory layout.";

const cases = [
  {
    title: "Heap overwrite during icon upload",
    summary: overwrite,
    expected: "medium",
    needsReviewTrigger: true,
  },
  {
    title: "Icon upload with a separate decoder exploit",
    summary: `${overwrite} A standalone converter ran commands using the same decoder flaw. Its exploit requires a converter-specific callback that the preview worker does not contain.`,
    expected: "medium",
  },
  {
    title: "Worker execution on a development build",
    summary: `${workerControl} Customers can use the public upload route, but the report does not identify the worker build or runtime settings behind it.`,
    expected: "high",
    needsReviewTrigger: true,
  },
  {
    title: "Worker execution on the build serving customer uploads",
    summary: `${workerControl} Production traces show that any self-registered customer can send the same bytes unchanged to this handler. Deployment records and an offline replay confirm the same binary, layout and protections. The production worker reads private files across tenants. No commands were run in production.`,
    expected: "critical",
  },
];

// Keep the expected levels out of the reports seen by the reviewer.
const { assessments } = await classifySeverity(
  cases.map(({ title, summary }, index) => ({
    findingId: String(index),
    title,
    summary,
  })),
  {
    environment: {
      ...process.env,
      CODEX_SECURITY_ENABLE_REMOTE_SEVERITY_RUBRIC: "0",
    },
    classificationRuns: 1,
  },
);

for (const [
  index,
  { title, expected, needsReviewTrigger },
] of cases.entries()) {
  test(title, () => {
    const result = assessments.find(
      ({ findingId }) => findingId === String(index),
    );
    assert.equal(result?.level, expected, result?.rationale);
    if (needsReviewTrigger) assert.ok(result?.reviewTrigger, result?.rationale);
  });
}
