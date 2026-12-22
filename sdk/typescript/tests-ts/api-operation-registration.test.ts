import { afterEach, expect, spyOn, test } from "bun:test";
import { TestClient } from "./support/api-client.js";
import { throwing } from "./support/errors.js";
import * as targets from "../src/targets.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(
  afterEach,
  "operation-registration-",
);

const invalid = { repositoryPath: "/synthetic-never-read", finding: "" };
const invalidFinding = "A finding must be nonempty text or a JSON object";
const busy = "operation is already in progress";

async function client() {
  return TestClient.withDependencies({
    environment: { CODEX_SECURITY_STATE_DIR: await temporaryDirectory() },
    createOperationTelemetry: undefined,
    prepareRuntime: throwing("Unexpected runtime or model boundary"),
  });
}

test.each(["validate", "patch"] as const)(
  "%s reserves its operation before serializing a finding",
  async (method) => {
    await using security = await client();
    const gate = Promise.withResolvers<void>();
    let signal: AbortSignal | undefined;
    using normalize = spyOn(targets, "normalizeRepository").mockImplementation(
      async (_path, requestSignal) => {
        signal = requestSignal;
        await gate.promise;
        throw new Error("Synthetic repository boundary");
      },
    );
    let nested: Promise<unknown> | undefined;
    let pending: Promise<unknown> | undefined;
    try {
      pending = security[method]({
        repositoryPath: "/synthetic-outer-never-read",
        finding: {
          toJSON() {
            nested = security[method === "validate" ? "patch" : "validate"]({
              repositoryPath: "/synthetic-inner-never-read",
              finding: "Synthetic finding",
            });
            return { title: "Synthetic outer finding" };
          },
        },
      });
      expect(nested).toBeDefined();
      expect(normalize).toHaveBeenCalledTimes(1);
      await expect(nested!).rejects.toThrow(busy);
      let closed = false;
      const closing = security.close().then(() => {
        closed = true;
      });
      await Promise.resolve();
      expect(closed).toBe(false);
      expect(signal?.aborted).toBe(true);
      gate.resolve();
      await expect(pending).rejects.toThrow("CodexSecurity is closed");
      await closing;
    } finally {
      gate.resolve();
      await Promise.allSettled([pending, nested]);
    }
  },
);

test("a synchronous operation callback failure permits same-turn retry", async () => {
  await using security = await client();
  const failure = new Error("Synthetic option getter");
  const beforeRegistration = security.run(invalid.repositoryPath, {
    get workflowId(): string {
      throw failure;
    },
  });
  let nested: Promise<unknown> | undefined;
  const pending = security.validate({
    ...invalid,
    get signal(): AbortSignal {
      nested = security.validate(invalid);
      throw failure;
    },
  });
  const immediate = security.validate(invalid);
  const concurrent = security.validate(invalid);
  await Promise.allSettled([
    beforeRegistration,
    nested,
    pending,
    immediate,
    concurrent,
  ]);
  await expect(beforeRegistration).rejects.toBe(failure);
  await expect(nested!).rejects.toThrow(busy);
  await expect(pending).rejects.toBe(failure);
  await expect(immediate).rejects.toThrow(invalidFinding);
  await expect(concurrent).rejects.toThrow(busy);
});

test("an asynchronously rejected operation owns its slot until settlement", async () => {
  await using security = await client();
  const failure = new Error("Synthetic finding serialization");
  const pending = security.validate({
    ...invalid,
    finding: {
      toJSON() {
        throw failure;
      },
    },
  });
  const concurrent = security.validate(invalid);
  await Promise.allSettled([pending, concurrent]);
  await expect(pending).rejects.toBe(failure);
  await expect(concurrent).rejects.toThrow(busy);
  await expect(security.validate(invalid)).rejects.toThrow(invalidFinding);
});
