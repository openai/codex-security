import { expect, test } from "bun:test";
import { continuumObservations } from "../src/continuum-validation-evidence.js";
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

test("an invalid or misplaced reply cannot invalidate a valid peer", async () => {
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
    expect(accepted?.record).toEqual(record);
    expect(deferred?.disposition).toBe("deferred");
    expect(deferred?.record).toBeUndefined();
  }
  expect(await batch([valid, valid])).toEqual([valid, valid]);
});

test("a single provider cannot change the submitted occurrence or its evidence", async () => {
  const finding = { occurrenceId: "one", evidence: ["original"] };
  const controller = new AbortController();
  let liveSignal: AbortSignal | undefined;
  const result = await assessFinding(
    {
      ...provider,
      async validate(input, { signal }) {
        liveSignal = signal;
        if (
          typeof input === "string" ||
          !("evidence" in input) ||
          !Array.isArray(input["evidence"])
        )
          throw new Error("Missing evidence");
        input["evidence"].push("edited");
        input["occurrenceId"] = "two";
        return {
          ...valid,
          record: validationRecord(provider.name, "two", "high"),
        };
      },
    },
    finding,
    { ...context, signal: controller.signal },
  );
  controller.abort();
  expect(liveSignal?.aborted).toBe(true);
  expect(finding).toEqual({ occurrenceId: "one", evidence: ["original"] });
  expect(result.unavailable).toContain("different occurrence");
});

test("a provider cannot reorder a batch by rewriting the supplied findings", async () => {
  const inputs = structuredClone(findings);
  const results = await assessBatch(
    {
      ...provider,
      validate: async () => valid,
      async validateBatch(items) {
        return items.map((item, index) => {
          const id = index === 0 ? "two" : "one";
          Object.assign(item, { occurrenceId: id });
          return {
            ...valid,
            record: validationRecord(provider.name, id, "high"),
          };
        });
      },
    },
    inputs,
    context,
  );
  expect(inputs).toEqual(findings);
  expect(results.map(({ disposition }) => disposition)).toEqual([
    "deferred",
    "deferred",
  ]);
});

test("single-item providers see the original order across a batch", async () => {
  const inputs = structuredClone(findings);
  const results = await assessBatch(
    {
      ...provider,
      async validate(item) {
        inputs.reverse();
        if (typeof item === "string") throw new Error("Missing occurrence");
        return {
          ...valid,
          record: validationRecord(
            provider.name,
            String(item["occurrenceId"]),
            "high",
          ),
        };
      },
    },
    inputs,
    context,
  );
  expect(results.map((item) => item.record?.itemId)).toEqual(["one", "two"]);
});

test("accepted replies retain extension data and private retry evidence without sharing mutable state", async () => {
  const record = validationRecord(provider.name, "one", "high");
  const observation = { siblingArtifacts: ["private-id"] };
  continuumObservations.set(record, observation);
  const reply = {
    ...valid,
    record,
    provenance: { ...provenance },
    extension: ["original"],
  };
  const [accepted] = await batch([reply, valid]);
  record.freshness.reasons.push("edited");
  observation.siblingArtifacts.length = 0;
  reply.provenance.provider = "edited";
  reply.extension.push("edited");
  expect(accepted).toMatchObject({ provenance, extension: ["original"] });
  expect(accepted?.record?.freshness.reasons).toEqual([]);
  expect(
    accepted?.record && continuumObservations.get(accepted.record),
  ).toEqual({
    siblingArtifacts: ["private-id"],
  });
  expect(JSON.stringify(accepted)).not.toContain("private-id");
});

test("unencodable record extensions defer only the affected item", async () => {
  const cycle: unknown[] = [];
  cycle.push(cycle);
  for (const extension of [1n, cycle]) {
    const record = {
      ...validationRecord(provider.name, "one", "high"),
      extension,
    };
    const results = await batch([{ ...valid, record }, valid]);
    expect(results[0]?.disposition).toBe("deferred");
    expect(results[1]).toEqual(valid);
    expect(() => JSON.stringify(results)).not.toThrow();
  }
});

test("uncopyable inputs skip submission and uncopyable replies defer only their slot", async () => {
  const extension = () => "raw payload";
  let calls = 0;
  const invalid = { ...valid, extension };
  const skipped = await assessBatch(
    {
      ...provider,
      validate: async () => valid,
      async validateBatch() {
        calls++;
        return [valid, valid];
      },
    },
    ["finding", { extension }],
    context,
  );
  expect(calls).toBe(0);
  expect(skipped.map(({ disposition }) => disposition)).toEqual([
    "deferred",
    "deferred",
  ]);
  const results = await batch([invalid, valid]);
  expect(results[0]?.disposition).toBe("deferred");
  expect(results[1]).toEqual(valid);
  expect(JSON.stringify([...skipped, ...results])).not.toContain("raw payload");
});
