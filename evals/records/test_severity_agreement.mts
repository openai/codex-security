// After building the SDK, run node --test evals/records/test_severity_agreement.mts.
import assert from "node:assert/strict";
import { hash } from "node:crypto";
import test from "node:test";
import type {
  ClassifySeverityRecordsInput,
  SeverityClassificationReviewRequest,
} from "../../sdk/typescript/dist/index.js";
import { measureAgreement } from "./severity-agreement.mts";

function input(...ids: string[]): ClassifySeverityRecordsInput {
  return {
    version: 1,
    model: "example",
    effort: "high",
    records: ids.map((id) => {
      const findingJson = JSON.stringify({
        findingId: id,
        title: id,
        summary: "Example",
      });
      return {
        id,
        revision: 1,
        findingJson,
        inputSha256: hash("sha256", findingJson),
      };
    }),
  };
}

function reviews(...votes: (string | null)[][]) {
  const levels = votes.flat();
  const runner = {
    calls: 0,
    async run(request: SeverityClassificationReviewRequest) {
      const level = levels[runner.calls++];
      if (level === undefined) return {};
      return {
        findingId: JSON.parse(request.prompt).finding.findingId,
        decision: level === null ? "excluded" : "assessed",
        level,
        rubricLabel: level,
        rationale: "Synthetic review",
        confidence: "high",
        reviewTrigger: null,
      };
    },
  };
  return runner;
}

test("agreement compares the first two levels, including exclusions, independently of the final vote", async () => {
  const agreements: boolean[] = [];
  const reviewRunner = reviews(
    [null, null, "high"],
    ["high", null, "high"],
    ["low", "high", "high"],
  );
  const result = await measureAgreement(
    input("excluded", "mixed", "different-levels"),
    { reviewRunner },
    (agreed) => {
      agreements.push(agreed);
      throw new Error("observer failed");
    },
  );
  assert.equal(reviewRunner.calls, 9);
  assert.deepEqual(agreements, [true, false, false]);
  assert.equal(result.status, "completed");
  assert.deepEqual(
    result.assessments.map((a) => a.level),
    [null, "high", "high"],
  );
});

for (const failure of [1, 2, 3]) {
  test(`count only accepted pairs when vote ${failure} is invalid`, async () => {
    const reviewRunner = reviews(["high", "high"].slice(0, failure - 1));
    const agreements: boolean[] = [];
    const result = await measureAgreement(
      input("one"),
      { reviewRunner },
      (agreed) => agreements.push(agreed),
    );
    assert.equal(result.status, "unresolved");
    assert.equal(reviewRunner.calls, failure);
    assert.deepEqual(agreements, failure === 3 ? [true] : []);
  });
}

test("canceling after two accepted reviews prevents the third", async () => {
  const controller = new AbortController();
  const reviewRunner = reviews(["high", "high", "high"]);
  const result = measureAgreement(
    input("one"),
    { signal: controller.signal, reviewRunner },
    () => controller.abort(new Error("Stopped at two")),
  );
  await assert.rejects(result, /Stopped at two/);
  assert.equal(reviewRunner.calls, 2);
});
