import { expect, test } from "bun:test";
import { validationRecord } from "../src/validation-batch.js";
import {
  assessBatch,
  assessFinding,
  type ValidationProviderAssessment,
} from "../src/validation-provider.js";

const context = { repositoryPath: "." };
const provider = { name: "example", version: "1" };
const provenance = {
  provider: provider.name,
  providerVersion: provider.version,
};
const valid = {
  disposition: "reportable",
  report: "Confirmed in the source.",
  provenance,
} satisfies ValidationProviderAssessment;

test("malformed JavaScript provider replies are deferred without echoing their payloads", async () => {
  for (const reply of [
    null,
    { ...valid, disposition: "raw response" },
    { ...valid, report: "  " },
    { ...valid, provenance: { provider: "raw response" } },
    { ...valid, record: { reasons: "raw response" } },
    { ...valid, record: validationRecord(provider.name, " ", "high") },
  ]) {
    const result = await assessFinding(
      {
        ...provider,
        // @ts-expect-error JavaScript providers can return malformed replies.
        validate: async () => reply,
      },
      "finding",
      context,
    );
    expect(result.disposition).toBe("deferred");
    expect(result.provenance).toEqual(provenance);
    expect(result.unavailable).toBeTruthy();
    expect(JSON.stringify(result)).not.toContain("raw response");
  }
});

const findings = [{ occurrenceId: "one" }, { occurrenceId: "two" }];
function batch(replies: ValidationProviderAssessment[]) {
  return assessBatch(
    {
      ...provider,
      validate: async () => valid,
      validateBatch: async () => replies,
    },
    findings,
    context,
  );
}

test("a batch of the wrong length cannot be aligned with the submitted findings", async () => {
  for (const replies of [[valid], [valid, valid, valid]]) {
    const results = await batch(replies);
    expect(results.map(({ disposition }) => disposition)).toEqual([
      "deferred",
      "deferred",
    ]);
  }
});

test("an invalid or misplaced reply cannot invalidate a valid peer or detach its retry evidence", async () => {
  const record = validationRecord(provider.name, "one", "high");
  record.findingId = "external-id";
  const first = { ...valid, record };
  for (const second of [
    first,
    {
      ...valid,
      record: { ...record, itemId: "two", disposition: "suppressed" as const },
    },
    { ...valid, record: { ...record, itemId: "two", issueFindingCount: -1 } },
    { ...valid, report: "" },
  ]) {
    const [accepted, deferred] = await batch([first, second]);
    expect(accepted?.record).toBe(record);
    expect(deferred?.disposition).toBe("deferred");
    expect(deferred?.record).toBeUndefined();
  }
  expect(await batch([valid, valid])).toEqual([valid, valid]);
});
