import { expect, mock, test } from "bun:test";
import { PassThrough } from "node:stream";
import { main } from "../src/cli.js";
import { DEFAULT_CODEX_CONFIG } from "../src/config.js";
import { bundledPluginRoot } from "../src/runtime.js";
import { standaloneValidationPrompt } from "../src/standalone-validation-prompt.js";
import {
  validateRecords,
  type ValidateRecordsInput,
  type ValidationReviewRequest,
} from "../src/validation-records.js";
import { capture, dependencies } from "./cli-fixtures.js";
import { rejecting, throwing } from "./support/errors.js";

const input: ValidateRecordsInput = {
  version: 1,
  findings: [{ id: "finding-1", finding: { title: "Synthetic unsafe URL" } }],
  context: "Only authenticated tenants can configure URLs.",
  knowledgeBasePath: "/validation/context",
  outputSchema: {
    type: "object",
    properties: { rationale: { type: "string", minLength: 1 } },
    required: ["rationale"],
    additionalProperties: false,
  },
};
const result = {
  rationale: "Authentication does not restrict the destination.",
};

test("rejects invalid input and duplicate host identities before execution", async () => {
  const run = mock(async () => result);
  for (const invalid of [
    { ...input, findings: [] },
    { ...input, findings: [...input.findings, ...input.findings] },
    { ...input, outputSchema: { type: "not-a-json-schema-type" } },
    { ...input, outputSchema: { ...input.outputSchema, $async: true } },
  ]) {
    await expect(
      validateRecords(invalid, { reviewRunner: { run } }),
    ).rejects.toThrow();
  }
  expect(run).not.toHaveBeenCalled();
});

test("rejects malformed results and propagates operational failures", async () => {
  await expect(
    validateRecords(input, {
      reviewRunner: { run: async () => ({ rationale: 7 }) },
    }),
  ).rejects.toThrow("does not match");
  await expect(
    validateRecords(input, {
      reviewRunner: { run: rejecting("Source unavailable") },
    }),
  ).rejects.toThrow("Source unavailable");
});

test("aborts a stuck host review and passes cancellation to the host", async () => {
  const controller = new AbortController();
  await expect(
    validateRecords(input, {
      signal: controller.signal,
      reviewRunner: {
        async run(_request, options) {
          expect(options?.signal).toBe(controller.signal);
          controller.abort(new Error("Host canceled"));
          return await new Promise(() => {});
        },
      },
    }),
  ).rejects.toThrow("Host canceled");
});

test.each([undefined, "", " synthetic-effort "])(
  "validate --records sends effort %p and source context to one host review",
  async (effort) => {
    const stdin = new PassThrough();
    const send = (message: unknown) =>
      stdin.write(JSON.stringify(message) + "\n");
    const reviews: ValidationReviewRequest[] = [];
    const replies: unknown[] = [];
    const stdout = new PassThrough();
    stdout.on("data", (chunk: Buffer) => {
      const message = JSON.parse(chunk.toString());
      if (message.method === "review.run") {
        expect(message.id).toBe(message.params.requestId);
        reviews.push(message.params);
        queueMicrotask(() => send({ jsonrpc: "2.0", id: message.id, result }));
      } else replies.push(message);
    });
    const deps = dependencies();
    deps.recordsInput = stdin;
    deps.runCodex = mock(throwing("Local execution is forbidden"));
    const stderr = capture(true);
    const completion = main(
      ["validate", "--records=true"],
      stdout,
      stderr.stream,
      deps,
    );
    send({
      jsonrpc: "2.0",
      id: "validation",
      method: "run",
      params: { ...input, model: "example-model", effort },
    });
    expect(await completion).toBe(0);
    expect(reviews).toHaveLength(1);
    const review = reviews[0]!;
    expect(review).toMatchObject({
      model: "example-model",
      effort: effort ?? DEFAULT_CODEX_CONFIG["model_reasoning_effort"],
      schema: input.outputSchema,
      trustedInstructions: await standaloneValidationPrompt(
        await bundledPluginRoot(),
        "json",
      ),
    });
    for (const value of [
      input.findings,
      input.context,
      input.knowledgeBasePath,
    ]) {
      expect(review.prompt).toContain(JSON.stringify(value));
      expect(review.trustedInstructions).not.toContain(JSON.stringify(value));
    }
    expect(replies).toEqual([
      {
        jsonrpc: "2.0",
        id: "validation",
        result: { status: "completed", result },
      },
    ]);
    expect(deps.runCodex).not.toHaveBeenCalled();
    expect(stderr.text()).toBe("");
    stdin.destroy();
  },
);

test.each([
  { args: ["--records", "--context", "example"] },
  { args: ["example candidate", "--records=true"] },
])("rejects local validation arguments in $args", async ({ args }) => {
  const deps = dependencies();
  deps.runCodex = mock(rejecting("Unexpected local review"));
  const stderr = capture(true);
  expect(
    await main(["validate", ...args], capture().stream, stderr.stream, deps),
  ).toBe(2);
  expect(stderr.text()).toContain("must be used alone with validate");
  expect(deps.runCodex).not.toHaveBeenCalled();
});

test("host schema edits cannot change which verdicts are valid", async () => {
  const keep = { verdict: { value: "keep" } };
  const drop = { verdict: { value: "drop" } };
  const outputSchema = { enum: [structuredClone(keep)] };
  const review = (response: typeof keep) =>
    validateRecords(
      { ...input, outputSchema },
      {
        reviewRunner: {
          async run(request) {
            const schema = request.schema as typeof outputSchema;
            schema.enum[0]!.verdict.value = "drop";
            return response;
          },
        },
      },
    );
  await expect(review(drop)).rejects.toThrow("does not match");
  await expect(review(keep)).resolves.toEqual(keep);
  expect(outputSchema.enum).toEqual([keep]);
});

test("requires own properties and finite review numbers", async () => {
  const outputSchema = {
    type: "object",
    required: ["constructor", "score"],
    properties: { score: { type: "number" } },
  };
  const review = (value: unknown) =>
    validateRecords(
      { ...input, outputSchema },
      { reviewRunner: { run: async () => value } },
    );
  await expect(review({ score: 1 })).rejects.toThrow();
  await expect(
    review({ constructor: "ok", score: Infinity }),
  ).rejects.toThrow();
  await expect(
    review({ constructor: "ok", score: 1, extra: [NaN] }),
  ).rejects.toThrow();
  const good = { constructor: "ok", score: 1 };
  expect(await review(good)).toEqual(good);
});
