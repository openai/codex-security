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

function vote(request: SeverityClassificationReviewRequest, excluded = false) {
  return {
    findingId: JSON.parse(request.prompt).finding.findingId,
    decision: excluded ? "excluded" : "assessed",
    level: excluded ? null : "high",
    rubricLabel: excluded ? null : "High",
    rationale: "Synthetic review",
    confidence: "high",
    reviewTrigger: null,
  };
}

test("two exclusions agree and each record gets all three reviews", async () => {
  const agreements: boolean[] = [];
  let calls = 0;
  const result = await measureAgreement(
    input("first", "second"),
    {
      reviewRunner: {
        async run(request) {
          return vote(request, [1, 2, 5].includes(++calls));
        },
      },
    },
    (agreed) => {
      agreements.push(agreed);
      throw new Error("observer failed");
    },
  );
  assert.equal(calls, 6);
  assert.deepEqual(agreements, [true, false]);
  assert.equal(result.status, "completed");
  assert.deepEqual(
    result.assessments.map((a) => a.level),
    [null, "high"],
  );
});

for (const failure of [1, 2, 3]) {
  test(`count only accepted pairs when vote ${failure} is invalid`, async () => {
    let calls = 0;
    const agreements: boolean[] = [];
    const result = await measureAgreement(
      input("one"),
      {
        reviewRunner: {
          async run(request) {
            return ++calls === failure ? {} : vote(request);
          },
        },
      },
      (agreed) => agreements.push(agreed),
    );
    assert.equal(result.status, "unresolved");
    assert.equal(calls, failure);
    assert.deepEqual(agreements, failure === 3 ? [true] : []);
  });
}

test("canceling after two accepted reviews prevents the third", async () => {
  const controller = new AbortController();
  let calls = 0;
  const result = measureAgreement(
    input("one"),
    {
      signal: controller.signal,
      reviewRunner: {
        async run(request) {
          calls++;
          return vote(request);
        },
      },
    },
    () => controller.abort(new Error("Stopped at two")),
  );
  await assert.rejects(result, /Stopped at two/);
  assert.equal(calls, 2);
});
