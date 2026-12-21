import { afterEach, expect, test } from "bun:test";
import { git } from "./git-fixture.js";
import {
  appendFile,
  mkdir,
  readdir,
  readFile,
  rename,
  link,
  writeFile,
} from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import {
  OperationTelemetry,
  readOperationTelemetry,
  summarizeOperationTelemetry,
  type OperationTelemetryEvent,
} from "../src/operation-telemetry.js";
import { measurementFromUsage } from "../src/scan-measurement.js";
import type { WorkflowState } from "../src/finding-workflow.js";
import { TestClient } from "./support/api-client.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { workflowFixture } from "./support/workflow-fixture.js";

const temporaryDirectory = useTestDirectory(afterEach, "telemetry-");

type Dependencies = Parameters<typeof TestClient.withDependencies>[0];
function trackedClient(
  environment: NodeJS.ProcessEnv,
  dependencies: Dependencies = {},
) {
  return TestClient.withDependencies({
    environment,
    createOperationTelemetry: (options) => new OperationTelemetry(options),
    ...dependencies,
  });
}
const journalOptions = { command: "scan", surface: "sdk" } as const;

test("journals early failures without copying target paths or diagnostic text", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "missing-synthetic-repository");
  const observed: OperationTelemetryEvent[] = [];
  await using client = trackedClient({ CODEX_SECURITY_STATE_DIR: root });

  await expect(
    client.run(repository, {
      onTelemetry: (event) => observed.push(event),
    }),
  ).rejects.toThrow();
  const saved = await readOperationTelemetry(root);
  expect(saved.parseFailures).toBe(0);
  expect(saved.events.map((event) => event.type)).toEqual([
    "attempt_started",
    "attempt_finished",
  ]);
  expect(saved.events[1]).toMatchObject({
    outcome: "failed",
    command: "scan",
    surface: "sdk",
    failureCategory: "input",
  });
  expect(saved.events[1]!.durationMs).toBeGreaterThanOrEqual(0);
  expect(observed).toEqual(saved.events);
  expect(JSON.stringify(saved.events)).not.toContain(
    "missing-synthetic-repository",
  );
});

test("SDK patch receipts include the mode even when input validation fails", async () => {
  const root = await temporaryDirectory();
  await using client = trackedClient({ CODEX_SECURITY_STATE_DIR: root });
  await expect(
    client.patch({ repositoryPath: join(root, "missing"), finding: "issue" }),
  ).rejects.toThrow();
  const { events } = await readOperationTelemetry(root);
  expect(events).toMatchObject([
    { type: "attempt_started", command: "patch", mode: "standard" },
    { type: "attempt_finished", command: "patch", mode: "standard" },
  ]);
});

test.each(["scan", "validate", "policy"] as const)(
  "explicit %s output stays empty through runtime preparation",
  async (command) => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const state = join(root, "state");
    const outputDir = join(state, "telemetry");
    await mkdir(repository);
    await mkdir(outputDir, { recursive: true, mode: 0o700 });
    const observed: OperationTelemetryEvent[] = [];
    const failure = new Error("Synthetic runtime boundary reached");
    await using client = trackedClient(
      { CODEX_SECURITY_STATE_DIR: state, CODEX_HOME: join(root, "codex") },
      {
        prepareRuntime: async () => {
          throw failure;
        },
      },
    );
    const options = {
      outputDir,
      onTelemetry: (event: Readonly<OperationTelemetryEvent>) =>
        observed.push(event),
    };

    const operation =
      command === "scan"
        ? client.run(repository, { ...options, mode: "standard" })
        : command === "validate"
          ? client.validate({
              ...options,
              repositoryPath: repository,
              finding: "Synthetic candidate finding",
            })
          : client.generatePolicy(repository, options);
    await expect(operation).rejects.toBe(failure);
    expect(await readdir(outputDir)).toEqual([]);
    expect(observed.map((event) => event.type)).toEqual([
      "attempt_started",
      "attempt_finished",
    ]);
    expect(observed[1]).toMatchObject({
      operationId: observed[0]!.operationId,
      attemptId: observed[0]!.attemptId,
      outcome: "failed",
      collection: { persisted: 0 },
    });
  },
);

test("rejected explicit scan output keeps its completed artifacts unchanged", async () => {
  await using fixture = await workflowFixture();
  const state = fixture.environment.CODEX_SECURITY_STATE_DIR;
  await mkdir(state, { mode: 0o700 });
  const outputDir = join(state, "telemetry");
  await rename(fixture.scanDir, outputDir);
  const entries = await readdir(outputDir, { recursive: true });
  await using client = trackedClient(fixture.environment);

  await expect(
    client.run(fixture.repository, { mode: "standard", outputDir }),
  ).rejects.toThrow("Scan output directory is not empty");
  expect((await readdir(outputDir, { recursive: true })).sort()).toEqual(
    entries.sort(),
  );
});

test("rejected workflow state paths leave sealed artifacts unchanged", async () => {
  await using fixture = await workflowFixture();
  const state = join(fixture.scanDir, "state");
  const entries = await readdir(fixture.scanDir, { recursive: true });
  const observed: OperationTelemetryEvent[] = [];
  await using client = trackedClient({
    ...fixture.environment,
    CODEX_SECURITY_STATE_DIR: state,
  });

  await expect(
    client.run(fixture.repository, {
      mode: "standard",
      workflowId: "synthetic-workflow",
      outputDir: fixture.scanDir,
      onTelemetry: (event) => observed.push(event),
    }),
  ).rejects.toThrow(
    "Workflow state must be outside the sealed scan artifacts.",
  );
  expect((await readdir(fixture.scanDir, { recursive: true })).sort()).toEqual(
    entries.sort(),
  );
  expect(existsSync(state)).toBe(false);
  expect(observed.map((event) => event.type)).toEqual([
    "attempt_started",
    "attempt_finished",
  ]);
  expect(observed[1]).toMatchObject({
    outcome: "failed",
    collection: { persisted: 0, writeFailures: 0 },
  });
});

test.each([2, 0, undefined])(
  "reports the saved deferred count (%p) in scan receipts",
  async (deferredCount) => {
    await using fixture = await workflowFixture("completed-scan");
    const { scanDir } = fixture;
    const path = join(scanDir, "scan-manifest.json");
    const manifest = JSON.parse(await readFile(path, "utf8"));
    manifest.scan.review.deferredCount = deferredCount;
    await writeFile(path, JSON.stringify(manifest));
    await using client = trackedClient(fixture.environment, {
      runWorkbench: async () => ({
        workflow: {
          id: "synthetic-workflow",
          scanId: manifest.scan.id,
          scanDir,
          stages: {
            scan: { status: "completed", result: null },
            publish: { status: "pending" },
            dedupe: { status: "pending" },
          },
        } satisfies WorkflowState,
      }),
    });

    const observed: OperationTelemetryEvent[] = [];
    await client.run(fixture.repository, {
      mode: "standard",
      workflowId: "synthetic-workflow",
      onTelemetry: (event) => observed.push(event),
    });
    const { events } = await readOperationTelemetry(
      fixture.environment.CODEX_SECURITY_STATE_DIR,
    );
    expect(observed.at(-1)).toEqual(events.at(-1));
    const finished = events.find((event) => event.type === "attempt_finished");
    expect(finished).toMatchObject({
      outcome: "completed",
      reusedResult: true,
    });
    expect(finished?.deferredCount).toBe(deferredCount);
  },
);

test.each(["saved", "requested"])(
  "%s workflow artifacts cannot become the journal directory",
  async (source) => {
    await using fixture = await workflowFixture();
    const state = fixture.environment.CODEX_SECURITY_STATE_DIR;
    await mkdir(state, { mode: 0o700 });
    const journalDir = join(state, "telemetry");
    const scanDir = source === "saved" ? journalDir : fixture.scanDir;
    if (source === "saved") await rename(fixture.scanDir, journalDir);
    else await mkdir(journalDir, { mode: 0o700 });
    const entries = await readdir(journalDir, { recursive: true });
    const observed: OperationTelemetryEvent[] = [];
    const warnings: string[] = [];
    await using client = trackedClient(fixture.environment, {
      runWorkbench: async () => ({
        workflow: {
          id: "synthetic-workflow",
          scanId: fixture.document.scanId,
          scanDir,
          stages: {
            scan: {
              status: "completed",
              result: {
                threadId: "synthetic-thread",
                turnResult: { status: "completed" },
              },
            },
            publish: { status: "pending" },
            dedupe: { status: "pending" },
          },
        },
      }),
    });

    const result = await client.run(fixture.repository, {
      mode: "standard",
      workflowId: "synthetic-workflow",
      outputDir: source === "requested" ? journalDir : undefined,
      onTelemetry: (event) => observed.push(event),
      onWarning: (message) => warnings.push(message),
    });
    expect(result.manifest.scan.id).toBe(fixture.document.scanId);
    expect((await readdir(journalDir, { recursive: true })).sort()).toEqual(
      entries.sort(),
    );
    expect(observed.map((event) => event.type)).toEqual([
      "attempt_started",
      "attempt_finished",
    ]);
    expect(observed[1]).toMatchObject({
      outcome: "completed",
      reusedResult: true,
      collection: { persisted: 0, writeFailures: 1 },
    });
    expect(summarizeOperationTelemetry(observed)).toMatchObject({
      operations: 0,
      successfulOperations: 0,
      attempts: 1,
      reusedAttempts: 1,
      outcomes: { completed: 1 },
      durationMs: [observed[1]!.durationMs],
    });
    expect(warnings).toHaveLength(1);
  },
);

test("reports corrupt records, including an interrupted final write, while retaining valid receipts", async () => {
  const directory = await temporaryDirectory();
  const journal = new OperationTelemetry({ directory, ...journalOptions });
  await journal.start();
  await journal.finish("completed");
  const { events } = await readOperationTelemetry(directory);
  const terminal = events[1]!;
  expect(terminal.type).toBe("attempt_finished");
  const invalid = [
    { schemaVersion: 2 },
    { command: 42 },
    { command: "unknown" },
    { surface: "other" },
    { packageVersion: undefined },
    { occurredAt: undefined },
    { observedAt: "yesterday" },
    { collection: undefined },
    { collection: { persisted: 1, writeFailures: -1 } },
    { mode: "other" },
    { findingCount: 0.5 },
    { validationDisposition: "other" },
    { measurement: { coverage: "partial", usage: { input_tokens: "5" } } },
    { operationId: undefined },
    { usageScopeId: undefined },
    { attemptId: "" },
    { type: "attempt_started" },
    { outcome: "unknown" },
    { outcome: undefined },
    { reusedResult: "false" },
    { resumed: "false" },
    { durationMs: "five" },
    { durationMs: -1 },
    { measurement: { coverage: "unknown" } },
  ];
  // Malformed records must not consume the IDs of the valid receipts.
  const corrupt = [
    ...invalid.map((patch) => ({ ...terminal, ...patch })),
    { ...events[0]!, failureCategory: "input" },
    { ...events[0]!, findingCount: 0 },
    { ...events[0]!, artifactComplete: false },
    { ...events[0]!, durationMs: 0 },
  ];
  const lines = corrupt.map((event) => JSON.stringify(event));
  await appendFile(
    join(directory, "telemetry", `${journal.attemptId}.jsonl`),
    [...lines, '{"partial":'].join("\n"),
  );
  expect(await readOperationTelemetry(directory)).toEqual({
    events,
    parseFailures: corrupt.length + 1,
  });
  expect(
    summarizeOperationTelemetry([
      ...(corrupt as OperationTelemetryEvent[]),
      ...events,
    ]),
  ).toEqual(summarizeOperationTelemetry(events));
});

test("concurrent workflow validations share a review but keep separate attempts", async () => {
  const directory = await temporaryDirectory();
  const start = async (bindingId: string) => {
    const journal = new OperationTelemetry({
      directory,
      command: "validate",
      surface: "sdk",
      deferPersistence: "workflow",
    });
    await journal.start();
    await journal.activatePersistence([], { bindingId });
    await journal.finish("completed");
    return journal.operationId;
  };
  const [first, second] = await Promise.all([start("review"), start("review")]);
  expect(second).toBe(first);
  expect(await start("other-review")).not.toBe(first);
  const { events } = await readOperationTelemetry(directory);
  expect(summarizeOperationTelemetry(events)).toMatchObject({
    operations: 2,
    attempts: 3,
  });
});

test.each(["scan", "validate"] as const)(
  "%s retries restore caller operation IDs and ignore malformed bindings",
  async (command) => {
    const directory = await temporaryDirectory();
    const options = {
      directory,
      command,
      surface: "sdk",
      deferPersistence: "workflow",
    } as const;
    const journal = new OperationTelemetry({
      ...options,
      context: { operationId: "sdk-operation" },
    });
    await journal.start();
    await journal.activatePersistence([], { bindingId: "saved" });
    if (command === "scan") await journal.bindScan("saved");
    await journal.finish("completed");
    const restored = new OperationTelemetry(options);
    await restored.start();
    await restored.activatePersistence([], { bindingId: "saved" });
    expect(restored.operationId).toBe("sdk-operation");
    await restored.finish("completed");

    const root = join(directory, "telemetry");
    const name = (await readdir(root)).find((name) =>
      name.endsWith(".binding.json"),
    )!;
    await writeFile(
      join(root, name),
      JSON.stringify({
        operationId: 42,
        usageScopeId: journal.attemptId,
      }),
    );
    const retry = new OperationTelemetry(options);
    const initialId = retry.operationId;
    await retry.start();
    await retry.activatePersistence([], { bindingId: "saved" });
    expect(retry.context.operationId).toBe(initialId);
    await retry.finish("completed");
  },
);

test("reads older and extended receipts around malformed events without losing partial usage", async () => {
  const directory = await temporaryDirectory();
  const journal = new OperationTelemetry({ directory, ...journalOptions });
  await journal.start();
  await journal.finish("completed");
  const { events } = await readOperationTelemetry(directory);
  const start = {
    ...events[0]!,
    command: "exploitability check" as const,
    resumed: undefined,
    extension: { retained: true },
    collection: { ...events[0]!.collection, extension: 3 },
    validationDisposition: "deferred" as const,
  };
  const measurement = {
    ...measurementFromUsage({ input_tokens: 3, output_tokens: 1 }, "unpriced"),
    coverage: "partial" as const,
    missingThreadCount: 1,
    extension: 2,
  };
  const end = {
    ...events[1]!,
    command: start.command,
    measurement: { ...measurement, cost: {} },
  };
  const corrupt = { ...end, attemptId: "bad", eventId: "bad", command: 42 };
  await writeFile(
    join(directory, "telemetry", `${journal.attemptId}.jsonl`),
    [start, corrupt, end].map((e) => JSON.stringify(e)).join("\n"),
  );
  const saved = await readOperationTelemetry(directory);
  expect(saved.parseFailures).toBe(1);
  expect(saved.events).toEqual([
    { ...start, resumed: false },
    { ...end, measurement: { ...measurement, cost: null } },
  ]);
  expect(summarizeOperationTelemetry(saved.events)).toMatchObject({
    attempts: 1,
    outcomes: { completed: 1 },
    observedTokens: 4,
    totalTokens: null,
    pricedAttempts: 0,
  });
});

test.each([{}, { estimatedUsd: -1 }])(
  "a saved cost with no valid estimate leaves the attempt unpriced: %p",
  async (cost) => {
    const directory = await temporaryDirectory();
    const journal = new OperationTelemetry({ directory, ...journalOptions });
    await journal.start();
    await journal.finish("failed");
    const { events } = await readOperationTelemetry(directory);
    await writeFile(
      join(directory, "telemetry", `${journal.attemptId}.jsonl`),
      JSON.stringify({
        ...events[1],
        measurement: { coverage: "complete", cost },
      }),
    );
    const saved = await readOperationTelemetry(directory);
    expect(saved.parseFailures).toBe(0);
    expect(saved.events[0]).not.toHaveProperty("measurement");
    expect(summarizeOperationTelemetry(saved.events)).toMatchObject({
      attempts: 1,
      pricedAttempts: 0,
      observedCostUsd: 0,
      totalEstimatedCostUsd: null,
    });
  },
);

test.each(["operationId", "usageScopeId"] as const)(
  "an incomplete resume binding preserves its %s",
  async (field) => {
    const directory = await temporaryDirectory();
    const options = { directory, ...journalOptions };
    const first = new OperationTelemetry({
      ...options,
      context: { operationId: "" },
    });
    await first.start();
    await first.bindScan("scan");
    await first.finish("failed");
    const store = join(directory, "telemetry");
    const binding = (await readdir(store)).find((name) =>
      name.endsWith(".binding.json"),
    )!;
    const value = field === "operationId" ? first.operationId : first.attemptId;
    await writeFile(join(store, binding), JSON.stringify({ [field]: value }));
    const resumed = new OperationTelemetry({
      ...options,
      resumeScanId: "scan",
    });
    await resumed.start();
    await resumed.bindScan("scan");
    await resumed.finish("completed");
    const { events, parseFailures } = await readOperationTelemetry(directory);
    expect(parseFailures).toBe(0);
    expect(summarizeOperationTelemetry(events)).toMatchObject({
      operations: 1,
      successfulOperations: 1,
    });
    expect(events.find((event) => event.resumed)).toMatchObject({
      [field]: value,
      collection: { writeFailures: 1 },
    });
  },
);

test("deferred resume failures emit matching in-memory start and terminal events", async () => {
  const directory = join(await temporaryDirectory(), "not-created");
  const observed: OperationTelemetryEvent[] = [];
  const journal = new OperationTelemetry({
    directory,
    command: "scan",
    surface: "sdk",
    deferPersistence: "workflow",
    resumeScanId: "synthetic-scan",
    onEvent: (event) => observed.push(structuredClone(event)),
  });
  await journal.start();
  await journal.finish("failed", { failureCategory: "input" });
  expect(observed.map((event) => event.type)).toEqual([
    "attempt_started",
    "attempt_finished",
  ]);
  expect(observed[1]).toMatchObject({
    operationId: observed[0]!.operationId,
    usageScopeId: observed[0]!.usageScopeId,
    attemptId: observed[0]!.attemptId,
    collection: { persisted: 0, writeFailures: 0 },
  });
  expect(existsSync(directory)).toBe(false);
});

test.each([false, true])(
  "journal and observer failures cannot stop an operation, deferred %j",
  async (deferPersistence) => {
    const directory = await temporaryDirectory();
    await writeFile(join(directory, "telemetry"), "occupied");
    const observed: OperationTelemetryEvent[] = [];
    const errors: unknown[] = [];
    const journal = new OperationTelemetry({
      directory,
      ...journalOptions,
      deferPersistence: deferPersistence ? "paths" : undefined,
      onEvent(event) {
        observed.push(event);
        throw new Error("observer failed");
      },
      onError(error) {
        errors.push(error);
        throw new Error("warning observer failed");
      },
    });
    await journal.start();
    await journal.activatePersistence([]);
    await journal.finish("canceled");
    expect(errors).toHaveLength(1);
    expect(observed.map((event) => event.type)).toEqual([
      "attempt_started",
      "attempt_finished",
    ]);
    expect(observed[1]).toMatchObject({
      outcome: "canceled",
      collection: { persisted: 0, writeFailures: 1 },
    });
  },
);

test.each([false, true])(
  "protects the repository before validation, missing target %j",
  async (missing) => {
    const repository = await temporaryDirectory();
    if (missing) await mkdir(join(repository, ".git"), { mode: 0o700 });
    const state = join(repository, "state");
    const errors: unknown[] = [];
    const observed: OperationTelemetryEvent[] = [];
    const journal = new OperationTelemetry({
      directory: state,
      protectedRepository: missing
        ? join(repository, "missing-target")
        : repository,
      command: "scan",
      surface: "sdk",
      onError: (error) => errors.push(error),
      onEvent: (event) => observed.push(event),
    });
    await journal.start();
    await journal.finish("failed");
    expect(errors).toHaveLength(1);
    expect(existsSync(state)).toBe(false);
    expect(observed.map((event) => event.type)).toEqual([
      "attempt_started",
      "attempt_finished",
    ]);
    expect(observed[1]!.collection).toEqual({
      persisted: 0,
      writeFailures: 1,
    });
  },
);

test.each([
  "separate",
  "linked",
  "nested",
  "objects",
  "nested-objects",
] as const)(
  "policy journals leave external %s Git metadata untouched",
  async (kind) => {
    const root = await temporaryDirectory();
    let repository = join(root, "repository");
    await mkdir(repository, { mode: 0o700 });
    let metadata = join(root, "metadata");
    if (kind === "linked") {
      git(repository, "init", "--quiet");
      git(repository, "commit", "--allow-empty", "--quiet", "-m", "initial");
      const linked = join(root, "linked");
      git(repository, "worktree", "add", "--quiet", "--detach", linked);
      metadata = join(repository, ".git", "worktrees", "linked");
      repository = linked;
    } else {
      const checkout = kind.startsWith("nested")
        ? join(repository, "component")
        : repository;
      git(root, "init", "--quiet", "--separate-git-dir", metadata, checkout);
      git(checkout, "config", "core.worktree", checkout);
      if (kind.endsWith("objects")) {
        const objects = join(root, "external-objects");
        await mkdir(join(objects, "info"), { recursive: true, mode: 0o700 });
        await writeFile(
          join(metadata, "objects", "info", "alternates"),
          `${objects}\n`,
        );
        metadata = objects;
      }
    }
    const state = join(metadata, "state");
    const observed: OperationTelemetryEvent[] = [];
    await using client = trackedClient({ CODEX_SECURITY_STATE_DIR: state });

    await expect(
      client.generatePolicy(repository, {
        onTelemetry: (event) => observed.push(event),
      }),
    ).rejects.toThrow("outside the protected scan root");
    expect(existsSync(state)).toBe(false);
    expect(observed.map((event) => event.type)).toEqual([
      "attempt_started",
      "attempt_finished",
    ]);
    expect(observed[1]!.outcome).toBe("failed");
  },
);

test("deferred journals persist the original start once after path validation", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  await mkdir(repository, { mode: 0o700 });
  const state = join(root, "state");
  const observed: OperationTelemetryEvent[] = [];
  const journal = new OperationTelemetry({
    directory: state,
    protectedRepository: repository,
    protectedOutput: `${join(root, "missing")}/../new-output`,
    command: "policy",
    surface: "sdk",
    deferPersistence: "paths",
    onEvent: (event) => observed.push(event),
  });
  await journal.start();
  expect(observed).toHaveLength(1);
  // A host may enrich its own copy before local persistence is activated.
  Object.assign(observed[0]!, { localContext: repository });
  expect(existsSync(state)).toBe(false);
  await journal.activatePersistence([repository]);
  await journal.activatePersistence([repository]);
  journal.describe({ codex_security_plugin_version: "1" });
  await journal.finish("completed");
  const saved = await readOperationTelemetry(state);
  expect(saved.events).toHaveLength(2);
  expect(observed).toHaveLength(2);
  expect(saved.events[0]).not.toHaveProperty("localContext");
  expect(saved.events[0]).toMatchObject({
    eventId: observed[0]!.eventId,
    occurredAt: observed[0]!.occurredAt,
    observedAt: observed[0]!.observedAt,
    collection: { persisted: 1, writeFailures: 0 },
  });
  expect(saved.events[1]!.collection.persisted).toBe(2);
  expect(summarizeOperationTelemetry(observed)).toEqual(
    summarizeOperationTelemetry(saved.events),
  );
});

const measurement = (tokens: number) => ({
  ...measurementFromUsage(
    { input_tokens: tokens, output_tokens: 0, cache_write_input_tokens: 0 },
    "unpriced",
  ),
  cost: {
    model: "gpt-5.6-sol",
    inputTokens: tokens,
    cachedInputTokens: 0,
    cacheWriteInputTokens: 0,
    outputTokens: 0,
    estimatedUsd: tokens,
  },
});

test("a canceled scan, cumulative resume and fresh retry charge each usage scope once", async () => {
  const directory = await temporaryDirectory();
  const options = { directory, ...journalOptions };
  const scan = new OperationTelemetry(options);
  await scan.start();
  await scan.bindScan("canceled-scan");
  scan.measurement = measurement(4);
  await scan.finish("canceled");

  const resume = new OperationTelemetry({
    ...options,
    resumeScanId: "canceled-scan",
  });
  await resume.start();
  await resume.bindScan("canceled-scan");
  resume.measurement = measurement(7);
  await resume.finish("completed", { findingCount: 1 });
  await resume.finish("canceled");

  const retry = new OperationTelemetry({
    ...options,
    context: { operationId: scan.operationId },
  });
  await retry.start();
  retry.measurement = measurement(2);
  await retry.finish("completed", { findingCount: 2 });

  const { events } = await readOperationTelemetry(directory);
  expect(events).toHaveLength(6);
  for (const input of [events, [...events].reverse().concat(events)]) {
    expect(summarizeOperationTelemetry(input)).toMatchObject({
      attempts: 3,
      operations: 1,
      successfulOperations: 1,
      outcomes: { canceled: 1, completed: 2, failed: 0, unresolved: 0 },
      totalTokens: 9,
      totalEstimatedCostUsd: 9,
    });
  }
});

test.each([false, true])(
  "counts cumulative resume costs, retries, cached results and interrupted calls, deferred resume %j",
  checkAttemptSummary,
);

async function checkAttemptSummary(deferred: boolean) {
  const directory = await temporaryDirectory();
  const options = { directory, ...journalOptions };
  const first = new OperationTelemetry(options);
  await first.start();
  await first.bindScan("synthetic-scan");
  first.measurement = { ...measurement(10), coverage: "partial" };
  await first.finish("failed");
  await first.finish("completed");
  const observed: OperationTelemetryEvent[] = [];
  const resume = { ...options, resumeScanId: "synthetic-scan" };
  const resumed = new OperationTelemetry({
    ...resume,
    deferPersistence: deferred ? "workflow" : undefined,
    onEvent: (event) => observed.push(structuredClone(event)),
  });
  await resumed.start();
  if (deferred) {
    expect(observed).toEqual([]);
    await resumed.activatePersistence([]);
  }
  const dir = join(directory, "telemetry");
  const name = (await readdir(dir)).find((n) => n.endsWith(".binding.json"))!;
  const binding = join(dir, name);
  const prior = join(directory, "old-binding");
  await link(binding, prior);
  await resumed.bindScan("synthetic-scan");
  expect((await Bun.file(prior).json()).attemptId).toBe(first.attemptId);
  expect((await Bun.file(binding).json()).attemptId).toBe(resumed.attemptId);
  resumed.measurement = measurement(15);
  await resumed.finish("completed");
  const retry = new OperationTelemetry({
    ...options,
    context: { operationId: first.operationId },
  });
  await retry.start();
  retry.measurement = measurement(3);
  await retry.finish("completed");
  const cachedEvents: OperationTelemetryEvent[] = [];
  const cached = new OperationTelemetry({
    ...options,
    deferPersistence: "workflow",
    onEvent: (event) => cachedEvents.push(structuredClone(event)),
  });
  await cached.start();
  await cached.activatePersistence([], { bindingId: "synthetic-scan" });
  cached.reusedResult = true;
  await cached.finish("completed", { findingCount: 2 });
  const interrupted = new OperationTelemetry(options);
  await interrupted.start();

  const { events } = await readOperationTelemetry(directory);
  expect(events).toHaveLength(9);
  expect(observed).toEqual(
    events.filter((e) => e.attemptId === resumed.attemptId),
  );
  expect(cachedEvents).toEqual(
    events.filter((e) => e.attemptId === cached.attemptId),
  );
  for (const attempt of [resumed, cached]) {
    const receipts = events.filter((e) => e.attemptId === attempt.attemptId);
    expect(receipts).toHaveLength(2);
    for (const event of receipts) {
      expect(event.operationId).toBe(first.operationId);
      expect(event.resumed).toBe(attempt === resumed);
      expect(event.usageScopeId).toBe(
        attempt === resumed ? first.attemptId : cached.attemptId,
      );
    }
  }
  const complete = observed.find((e) => e.type === "attempt_finished")!;
  expect(complete.outcome).toBe("completed");
  const lateCancel = {
    ...complete,
    eventId: "late",
    outcome: "canceled" as const,
  };
  expect(summarizeOperationTelemetry([...events, lateCancel])).toEqual(
    summarizeOperationTelemetry(events),
  );
  const reused = events.find((e) => e.reusedResult);
  expect(reused).toMatchObject({
    attemptId: cached.attemptId,
    findingCount: 2,
  });
  expect(reused?.measurement).toBeUndefined();
  const priced = events.filter((event) => event.attemptId === retry.attemptId);
  const cachedPrice = { ...reused!, measurement: measurement(20) };
  expect(summarizeOperationTelemetry([]).totalEstimatedCostUsd).toBeNull();
  expect(summarizeOperationTelemetry([cachedPrice])).toMatchObject({
    pricedAttempts: 0,
    observedCostUsd: 0,
    totalEstimatedCostUsd: null,
    observedTokens: 0,
    totalTokens: null,
  });
  expect(summarizeOperationTelemetry([...priced, cachedPrice])).toMatchObject({
    pricedAttempts: 1,
    totalEstimatedCostUsd: 3,
    observedTokens: 3,
    totalTokens: 3,
  });
  const terminal = priced.find((event) => event.type === "attempt_finished")!;
  expect(
    summarizeOperationTelemetry([{ ...terminal, measurement: measurement(0) }]),
  ).toMatchObject({ totalEstimatedCostUsd: 0, totalTokens: 0 });
  expect(
    summarizeOperationTelemetry([
      { ...terminal, measurement: { ...measurement(3), coverage: "partial" } },
    ]).totalEstimatedCostUsd,
  ).toBeNull();
  const unpriced = {
    ...terminal,
    eventId: "unpriced",
    attemptId: "unpriced",
    usageScopeId: "unpriced",
    measurement: { ...measurement(5), cost: null },
  };
  expect(summarizeOperationTelemetry([terminal, unpriced])).toMatchObject({
    observedCostUsd: 3,
    totalEstimatedCostUsd: null,
    observedTokens: 8,
    totalTokens: 8,
  });
  const partial = {
    ...unpriced,
    outcome: "failed" as const,
    measurement: { ...unpriced.measurement, coverage: "partial" as const },
  };
  expect(summarizeOperationTelemetry([terminal, partial])).toMatchObject({
    observedTokens: 8,
    totalTokens: null,
  });
  expect(
    summarizeOperationTelemetry([
      terminal,
      { ...unpriced, measurement: measurement(Number.MAX_SAFE_INTEGER) },
    ]),
  ).toMatchObject({ observedTokens: null, totalTokens: null });
  for (const usage of [null, { ...measurement(3).usage!, total_tokens: 4 }]) {
    expect(
      summarizeOperationTelemetry([
        { ...terminal, measurement: { ...measurement(3), usage } },
      ]),
    ).toMatchObject({
      observedTokens: 0,
      totalTokens: null,
      observedCostUsd: 3,
      totalEstimatedCostUsd: null,
    });
  }
  const unlinked = { ...unpriced, resumed: true, measurement: measurement(5) };
  const later = { ...unlinked, attemptId: "later", eventId: "later" };
  const linkedIds = [
    terminal,
    unlinked,
    { ...later, operationId: "replacement" },
    ...["replacement", "third"].map((id) => ({
      ...unlinked,
      attemptId: id,
      eventId: id,
      operationId: id,
      usageScopeId: "other",
    })),
  ];
  for (const events of [linkedIds, [...linkedIds].reverse()]) {
    expect(summarizeOperationTelemetry(events)).toMatchObject({
      operations: 1,
      successfulOperations: 1,
    });
  }
  for (const resumes of [[later, unlinked], [later]]) {
    expect(summarizeOperationTelemetry([terminal, ...resumes])).toMatchObject({
      pricedAttempts: resumes.length + 1,
      observedTokens: 3,
      totalTokens: null,
      observedCostUsd: 3,
      totalEstimatedCostUsd: null,
    });
  }
  for (const receipts of [events, [...events].reverse()]) {
    expect(summarizeOperationTelemetry(receipts.concat(events))).toMatchObject({
      attempts: 5,
      operations: 2,
      successfulOperations: 1,
      reusedAttempts: 1,
      duplicates: 9,
      outcomes: { failed: 1, completed: 3, canceled: 0, unresolved: 1 },
      usageCoverage: { complete: 2, partial: 1, unavailable: 1 },
      pricedAttempts: 3,
      observedCostUsd: 18,
      observedTokens: 18,
      totalTokens: null,
      totalEstimatedCostUsd: null,
    });
  }
}
