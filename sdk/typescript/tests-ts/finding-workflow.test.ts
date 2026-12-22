import type { JsonValue, JsonObject } from "../src/config.js";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, test, mock, spyOn } from "bun:test";
import { FindingWorkflow, workflowDigest } from "../src/finding-workflow.js";
import {
  workflowStages,
  type WorkflowReceipts,
  type WorkflowStages,
} from "../src/workflow-receipts.js";
import type { CodexReview } from "../src/deduplication/codex-review.js";
import {
  CheckpointedReviewRunner,
  reviewSettingsDigest,
} from "../src/deduplication/checkpointed-review.js";
import type { DuplicateDecision } from "../src/deduplication/deduplication-reviewer.js";
import { workflowFixture } from "./support/workflow-fixture.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const review: CodexReview<DuplicateDecision> = {
  stage: "pair-review",
  model: "gpt-5.6-sol",
  effort: "ultra",
  prompt: "First finding",
  schema: { type: "object" },
  validate: () => distinct,
};
const distinct: DuplicateDecision = {
  decision: "DISTINCT",
  rationale: "Independent corrections are required.",
};

test("resuming a persisted review requires the current review contract, inputs and scope", async () => {
  await using fixture = await workflowFixture();
  const { environment, repository } = fixture;
  const workflow = new FindingWorkflow("binding", environment);
  await workflow.bind({});
  let source = await workflow.sourceSnapshot(repository);
  // Before the decision contract, the same inputs named a version-4 checkpoint.
  const save = workflow.saveReview.bind(workflow);
  spyOn(workflow, "saveReview").mockImplementationOnce((_, binding, result) => {
    const old = { ...binding, version: 4 };
    return save(workflowDigest(old), old, result);
  });
  const calls = mock(() => distinct);
  const run = (
    override: Partial<typeof review> = {},
    repositoryId = "first-repository",
  ) =>
    new CheckpointedReviewRunner(
      workflow,
      {
        async run<T>(review: CodexReview<T>) {
          return review.validate(calls());
        },
      },
      source,
      { repositoryId },
    ).run({ ...review, ...override });
  await run();
  await run();
  expect(calls).toHaveBeenCalledTimes(2);
  await run();
  expect(calls).toHaveBeenCalledTimes(2);
  const unavailable = new Error("No fresh review available");
  calls.mockImplementation(() => {
    throw unavailable;
  });
  for (const override of [
    { stage: "screening" as const },
    { model: "gpt-5.6-luna" },
    { effort: "high" as const },
    { prompt: "Second finding" },
    { schema: { type: "object", required: ["decision"] } },
  ])
    await expect(run(override)).rejects.toBe(unavailable);
  await expect(run({}, "second-repository")).rejects.toBe(unavailable);
  await writeFile(join(repository, "input"), "modified");
  source = await workflow.sourceSnapshot(repository);
  await expect(run()).rejects.toBe(unavailable);
});

const blankHome = "blank home digests follow effective Codex configuration";
test(blankHome, async () => {
  await using root = await scopedTemporaryDirectory("review-settings-");
  if (
    runTestInSubprocess(
      import.meta.path,
      blankHome,
      {
        HOME: root.path,
        USERPROFILE: root.path,
        CODEX_SECURITY_STATE_DIR: join(root.path, "state"),
      },
      root.path,
    )
  )
    return;
  const environment = { ...process.env, CODEX_HOME: "" };
  await mkdir(".codex");
  await writeFile(join(".codex", "config.toml"), 'model="first"\n');
  const first = await reviewSettingsDigest(environment);
  await writeFile(join(".codex", "config.toml"), 'model="second"\n');
  const second = await reviewSettingsDigest(environment);
  expect(second).not.toBe(first);
  expect(
    await reviewSettingsDigest({
      ...environment,
      OPENAI_API_KEY: "rotated",
      CODEX_API_KEY: "rotated",
    }),
  ).toBe(second);
  await writeFile("config.toml", 'model="irrelevant"\n');
  expect(await reviewSettingsDigest(environment)).toBe(second);
  expect(await reviewSettingsDigest({ ...environment, CODEX_HOME: "  " })).toBe(
    second,
  );
});

test("workflow digests retain canonical JSON bytes", () => {
  const input = {
    z: undefined,
    a: [{ b: "雪", a: null }, undefined],
    "10": 10,
    "2": 2,
  };
  expect(workflowDigest(input)).toBe(
    new Bun.CryptoHasher("sha256")
      .update('{"2":2,"10":10,"a":[{"a":null,"b":"雪"},null]}')
      .digest("hex"),
  );
});

const published = {
  scanId: "scan",
  repositoryId: "repo",
  findingIds: ["id"],
  findingCount: 1,
};
const deduped = {
  scanId: "scan",
  uniqueFindingIds: ["a"],
  duplicateGroups: [["a", "b"]],
  deduplicationStatus: "completed",
} satisfies WorkflowReceipts["dedupe"];

test.each([
  ["incomplete publication", { findingIds: ["id"] }, deduped],
  ["preview", { ...published, dryRun: true }, deduped],
  ["foreign publication", { ...published, scanId: "other" }, deduped],
  ["foreign deduplication", published, { ...deduped, scanId: "other" }],
  [
    "missing representative",
    published,
    { ...deduped, scanRepresentativeFindingIds: [] },
  ],
])(
  "replay rejects %s before any operation can run",
  async (_, publish, dedupe) => {
    const run = mock(async () => {
      throw new Error("Unexpected operation");
    });
    const workflow = new FindingWorkflow(
      "invalid",
      process.env,
      async () => ({
        workflow: {
          id: "invalid",
          scanId: "scan",
          stages: {
            scan: { status: "completed", result: null },
            publish: { status: "completed", result: publish },
            dedupe: { status: "completed", result: dedupe },
          },
        },
      }),
      { workbenchOptions: { pluginRoot: ".", environment: {} } },
    );
    await expect(workflow.run("publish", run)).rejects.toThrow(
      "Invalid saved findings workflow receipt",
    );
    expect(run).not.toHaveBeenCalled();
  },
);

test("workflow recovery requires the registered ID and rejects malformed seal metadata", async () => {
  const scanId = "workflow-scan";
  const recover = (scan: JsonObject, recipe: JsonValue = null) =>
    new FindingWorkflow("workflow", {}, async () => ({ scan, recipe }), {
      workbenchOptions: { pluginRoot: ".", environment: {} },
    }).registeredScan(scanId);
  await expect(recover({ scanId: scanId + "-other" })).rejects.toThrow(
    "different scan",
  );
  await expect(recover({ scanId, sealManifestDigest: 42 })).rejects.toThrow(
    "Invalid registered workflow scan",
  );
  await expect(recover({ scanId }, [])).rejects.toThrow(
    "Invalid registered workflow scan",
  );
  const legacy = {
    scanId,
    progress: { status: "complete" },
    lifecycle: { scanId },
  };
  expect((await recover(legacy)).scan).toEqual(legacy);
});

test("a pending group write must agree with its saved deduplication", () => {
  const stages = {
    scan: { status: "completed", result: null },
    publish: { status: "pending" },
    dedupe: {
      status: "running",
      previousError: "Lost acknowledgement",
      result: deduped,
      pendingWrite: { groups: [["a", "b"]] },
    },
  } satisfies WorkflowStages;
  expect(workflowStages.parse(stages)).toEqual(stages);
  stages.dedupe.pendingWrite.groups = [["a", "c"]];
  expect(workflowStages.safeParse(stages).success).toBe(false);
});

test("review snapshots preserve extensions and reject malformed required fields and paths", async () => {
  const source = {
    repository: "/repo",
    revision: "head",
    refsDigest: "refs",
    content: "tree",
    extra: "retained for digest",
  };
  const snapshot = (reply: JsonValue) =>
    new FindingWorkflow(
      "review",
      process.env,
      async () => ({ source: reply }),
      {
        workbenchOptions: { pluginRoot: ".", environment: {} },
      },
    ).sourceSnapshot("/repo", { optional: true });

  expect(await snapshot(null)).toBeNull();
  expect(await snapshot(source)).toEqual(source);
  for (const invalid of [{}, { ...source, privateStatePaths: [1] }])
    await expect(snapshot(invalid)).rejects.toThrow(
      "Invalid workflow source snapshot",
    );
});
