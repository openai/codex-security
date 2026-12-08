import { afterEach, expect, spyOn, test } from "bun:test";
import { CodexSecurity } from "../src/api.js";
import * as targets from "../src/targets.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "operation-registration-",
);
afterEach(cleanup);

const invalid = { repositoryPath: "/synthetic-never-read", finding: "" };
const invalidFinding = "A finding must be nonempty text or a JSON object";
const busy = "operation is already in progress";

async function client() {
  const forbidden = () => {
    throw new Error("Unexpected runtime or model boundary");
  };
  return new CodexSecurity(
    {},
    {
      environment: { CODEX_SECURITY_STATE_DIR: await temporaryDirectory() },
      createCodex: forbidden,
      prepareRuntime: forbidden,
    },
    { surface: "sdk" },
  );
}

test.each(["validate", "patch"] as const)(
  "%s reserves its operation and reads the finding once for serialization",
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
    let reads = 0;
    try {
      pending = security[method]({
        repositoryPath: "/synthetic-outer-never-read",
        get finding() {
          reads++;
          return {
            toJSON() {
              nested = security[method === "validate" ? "patch" : "validate"]({
                repositoryPath: "/synthetic-inner-never-read",
                finding: "Synthetic finding",
              });
              return { title: "Synthetic outer finding" };
            },
          };
        },
      });
      expect(nested).toBeDefined();
      expect(reads).toBe(1);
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
  const pending = security.run(invalid.repositoryPath, {
    get workflowId(): string {
      throw failure;
    },
  });
  const immediate = security.validate(invalid);
  const concurrent = security.validate(invalid);
  await Promise.allSettled([pending, immediate, concurrent]);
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
