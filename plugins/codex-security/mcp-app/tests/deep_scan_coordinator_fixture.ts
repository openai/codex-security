import type { ScanDraftInput } from "../src/artifact-scan-draft.js";
import { writeJson } from "./support/json.ts";
import type { CoordinatorOptions } from "../src/deep-scan/coordinator.js";
import type { CompareReports } from "../src/deep-scan/iteration.js";
import type {
  DeepScanConfig,
  DeepScanRunState,
  DeepScanStore,
  PersistedDeepScanWorker,
  DeepScanWorkerMutation,
  CodexWorkerRequest,
  CodexWorkerResult,
  CodexWorkerDiagnostic,
  DeepScanClock,
} from "../src/deep-scan/types.js";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import { once } from "node:events";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import { importModule } from "./import-module.ts";

export const {
  DeepScanCoordinator,
  DeepScanCoordinatorRegistry,
  WorkbenchDeepScanStore,
  DeepScanNonRetryableError,
  DeepScanRemoteCoordinator,
  codexWorkerTurnError,
  startOrJoinDeepScanCoordinator,
  recordCodexSecurityWorkerScanDraft,
} = await importModule({
  stdin: {
    contents: `
      export * from "./registry.ts";
      export { WorkbenchDeepScanStore } from "./store.ts";
      export { codexWorkerTurnError } from "./errors.ts";
      export { recordCodexSecurityWorkerScanDraft } from "../artifact-scan-draft.ts";
    `,
    resolveDir: path.join(import.meta.dirname, "../src/deep-scan/"),
  },
});
export const iterationInputs = (claim: StoreInput<"recordIteration">) =>
  claim.workerIds.map((discoveryWorkerId, inputOrder) => ({
    dedupWorkerId: claim.id,
    discoveryWorkerId,
    inputOrder,
  }));

export const temporaryDirectories = createTemporaryDirectories(true);
export async function fixtureRun(
  config: Partial<DeepScanConfig> = {},
): Promise<{ pluginRoot: string; run: DeepScanRunState }> {
  const root = await temporaryDirectories.create(
    "codex-security-deep-coordinator-",
  );
  const scanId = randomUUID();
  const stateDirectory = path.join(root, "state");
  await mkdir(stateDirectory, { mode: 0o700 });
  return {
    pluginRoot: path.join(root, "plugin"),
    run: {
      scanId,
      status: "running" as const,
      targetPath: path.join(root, "target"),
      scope: ".",
      scanDir: path.join(root, "scan"),
      workerUsageDirectory: path.join(
        stateDirectory,
        "codex-home",
        "worker-usage",
        scanId,
      ),
      config: {
        workers: 1,
        subagents: 0,
        stopAfterNoNew: 1,
        maxDiscoveryRuns: 1,
        ...config,
        stopAfterConsecutiveErrors:
          config.stopAfterConsecutiveErrors ?? config.stopAfterNoNew ?? 1,
      },
      dispatchedCount: 0,
      noNewStreak: 0,
      consecutiveErrors: 0,
    },
  };
}

export type TestWorker = PersistedDeepScanWorker &
  Pick<DeepScanWorkerMutation, "replaceableFailureKind">;
type StoreInput<Method extends keyof DeepScanStore> = Parameters<
  DeepScanStore[Method]
>[0];

export function pausePoint() {
  const entered = Promise.withResolvers<void>();
  const released = Promise.withResolvers<void>();
  return {
    entered: entered.promise,
    release: released.resolve,
    pause() {
      entered.resolve();
      return released.promise;
    },
  };
}

export class FakeStore {
  run: DeepScanRunState;
  failNextProgress = false;
  constructor(run: DeepScanRunState) {
    this.run = structuredClone(run);
  }

  workerUpdates: DeepScanWorkerMutation[] = [];
  workers = new Map<string, TestWorker>();
  completionSequence = 0;
  iterations: StoreInput<"recordIteration">[] = [];
  failureMessages: string[] = [];
  finishCalls: StoreInput<"finish">[] = [];
  rejectFailurePersistence = false;
  iterationResponseGate?: PromiseWithResolvers<void>;
  discoverySuccess?: ReturnType<typeof pausePoint>;
  iterationCommitted = Promise.withResolvers<void>();
  failNextTerminalGet = false;
  publicationFailureMessages: string[] = [];

  async get(_scanId?: string, _threadId?: string): Promise<DeepScanRunState> {
    if (this.failNextTerminalGet && this.run.status !== "running") {
      this.failNextTerminalGet = false;
      throw new Error("database is locked");
    }
    return structuredClone({
      ...this.run,
      ...(this.workers.size > 0
        ? { persistedWorkers: [...this.workers.values()] }
        : {}),
    });
  }

  async claimCoordinator(_input?: StoreInput<"claimCoordinator">) {
    return { run: structuredClone(this.run), acquired: true };
  }

  async heartbeatCoordinator(_input?: StoreInput<"heartbeatCoordinator">) {
    this.run.updatedAt = new Date().toISOString();
    return structuredClone(this.run);
  }

  async updateWorker(update: DeepScanWorkerMutation) {
    if (
      update.kind === "discovery" &&
      update.status === "succeeded" &&
      this.discoverySuccess
    ) {
      await this.discoverySuccess.pause();
      if (this.run.status !== "running") {
        throw new Error(
          "Only a running Deep Scan can update orchestration state.",
        );
      }
    }
    this.workerUpdates.push(structuredClone(update));
    const previous = this.workers.get(update.id);
    const persisted: TestWorker = {
      mergeState: "none" as const,
      ...previous,
      ...structuredClone(update),
    };
    if (
      update.kind === "discovery" &&
      update.status === "queued" &&
      !previous
    ) {
      this.run.dispatchedCount += 1;
    }
    if (
      update.kind === "discovery" &&
      update.status === "canceled" &&
      update.replaceableFailureKind &&
      previous?.status === "running"
    ) {
      this.run.consecutiveErrors += 1;
    }
    if (
      update.kind === "discovery" &&
      update.status === "succeeded" &&
      !persisted.completionSequence
    ) {
      persisted.completionSequence = ++this.completionSequence;
      persisted.mergeState = "buffered";
      this.run.consecutiveErrors = 0;
    }
    persisted.consecutiveErrors = this.run.consecutiveErrors;
    this.workers.set(update.id, persisted);
    if (update.terminalFailure) {
      assert.equal(update.status, "failed");
      assert.ok(update.error);
      this.run.error ??= update.error;
    }
    return structuredClone(persisted);
  }

  async checkRepairTarget(_scanId: string) {}

  async recordIteration(input: StoreInput<"recordIteration">) {
    for (const id of input.workerIds) {
      const worker = this.workers.get(id)!;
      assert.equal(worker.mergeState, "buffered");
      this.workers.set(id, { ...worker, mergeState: "merged" });
    }
    this.workers.set(input.id, {
      id: input.id,
      kind: "dedup",
      status: "succeeded",
      mergeState: "none",
      attempt: 0,
      promptPath: input.resultPath,
      artifactDir: path.dirname(input.resultPath),
      resultManifestPath: input.resultPath,
    });
    this.iterations.push(structuredClone(input));
    this.run.noNewStreak = input.noNewStreak;
    this.run.consecutiveErrors = input.consecutiveErrors;
    this.iterationCommitted.resolve();
    await this.iterationResponseGate?.promise;
    return structuredClone(this.run);
  }

  async finish(input: StoreInput<"finish">) {
    this.finishCalls.push(structuredClone(input));
    if (this.run.status === "succeeded") return structuredClone(this.run);
    this.run.status = "succeeded";
    this.run.terminalReason = input.reason;
    this.run.manifestPath = input.manifestPath;
    return structuredClone(this.run);
  }

  async fail(
    _scanId: string,
    message: string,
    status: "failed" | "interrupted" = "failed",
    manifestPath?: string,
    stagedManifestPath?: string,
  ) {
    this.failureMessages.push(message);
    if (this.rejectFailurePersistence) {
      throw new DeepScanNonRetryableError(
        "fixture rejected stale failure persistence",
      );
    }
    if (stagedManifestPath && manifestPath)
      await rename(stagedManifestPath, manifestPath);
    this.run.status = status;
    this.run.error = message;
    this.run.manifestPath = manifestPath;
    return structuredClone(this.run);
  }

  async recordStoppedPublicationFailure(_scanId: string, message: string) {
    this.publicationFailureMessages.push(message);
    const original = this.run.error?.trim();
    this.run.error = original
      ? `${message}\nOriginal Deep Scan failure:\n${original}`
      : message;
    return structuredClone(this.run);
  }

  async updateProgress(_input: StoreInput<"updateProgress">) {
    if (this.failNextProgress) {
      this.failNextProgress = false;
      throw new Error("fixture progress persistence failure");
    }
  }
}

interface ExecutorOptions {
  failFirstDiscoveryAttempt?: boolean;
  blockDiscoveryAfterCalls?: number;
  missingResults?: number;
  discoveryCandidateId?: string;
  nonRetryableDiscoveryMessage?: string;
  discoveryDiagnostics?: CodexWorkerDiagnostic[];
  discoveryFailureMessages?: Record<string, string>;
  discoveryGates?: Record<string, Promise<void>>;
}

export class FakeExecutor {
  options: ExecutorOptions;
  discoveryStarted = Promise.withResolvers<void>();
  constructor(options: ExecutorOptions = {}) {
    this.options = options;
  }

  attempts: (CodexWorkerRequest & { threadId: string; label: string })[] = [];
  get discoveryCalls() {
    return this.attempts.length;
  }
  runningDiscovery = 0;

  async run(request: CodexWorkerRequest): Promise<CodexWorkerResult> {
    const threadId = request.resumeThreadId ?? randomUUID();
    await request.onThreadStarted?.(threadId);
    assert.equal(request.kind, "discovery");
    const context = await promptContext(request.promptPath);
    const workerId: string = context.workerLabel;
    this.attempts.push({ ...request, threadId, label: workerId });
    this.runningDiscovery += 1;
    this.discoveryStarted.resolve();
    try {
      const message = this.options.discoveryFailureMessages?.[workerId];
      if (message) throw new Error(message);
      if (this.options.failFirstDiscoveryAttempt) {
        this.options.failFirstDiscoveryAttempt = false;
        await writeFile(
          path.join(request.workingDirectory, "partial-progress.txt"),
          "preserve me\n",
        );
        throw new Error("transient worker failure");
      }
      if (this.options.nonRetryableDiscoveryMessage) {
        throw new DeepScanNonRetryableError(
          this.options.nonRetryableDiscoveryMessage,
        );
      }
      await this.options.discoveryGates?.[workerId];
      if (
        this.options.blockDiscoveryAfterCalls !== undefined &&
        this.discoveryCalls > this.options.blockDiscoveryAfterCalls
      ) {
        await waitForAbort(request.signal);
      }
      const omitArtifact = (this.options.missingResults ?? 0) > 0;
      if (omitArtifact) this.options.missingResults! -= 1;
      const candidateId = this.options.discoveryCandidateId;
      const { workingDirectory, artifactContext } = request;
      assert.equal(artifactContext?.layout, "worker");
      assert.equal(artifactContext.root, workingDirectory);
      if (!omitArtifact) {
        const draft = standardScanDraft(
          context.scanId,
          candidateId,
          context.workerLabel,
        );
        await writeJson(path.join(artifactContext.root, "result.json"), draft);
      }
      return {
        threadId,
        diagnostics: this.options.discoveryDiagnostics,
      };
    } finally {
      this.runningDiscovery -= 1;
    }
  }
}

export async function workerIdFromPrompt(promptPath: string) {
  return (await promptContext(promptPath)).workerLabel ?? promptPath;
}

export async function promptContext(promptPath: string) {
  const prompt = await readFile(promptPath, "utf8");
  const encoded = prompt.match(/```json\n([\s\S]*?)\n```/)?.[1];
  if (!encoded) throw new Error(`Missing JSON context in ${promptPath}`);
  return JSON.parse(encoded);
}

export function standardScanDraft(
  scanId: string,
  candidateId: string | undefined,
  workerLabel: string,
): ScanDraftInput {
  return {
    scanId,
    threatModel: { summary: `Independent threat model for ${workerLabel}.` },
    findings: candidateId
      ? [
          {
            ruleId: "sql-injection.fixture",
            title: "Unsafe fixture query",
            summary:
              "A request-controlled value reaches a security-sensitive sink.",
            severity: { level: "high" },
            confidence: {
              level: "high",
              rationale: "Source evidence establishes reachability.",
            },
            taxonomy: { category: "sql-injection", cwe: ["CWE-89"] },
            locations: [{ path: "fixture.py", startLine: 1, endLine: 1 }],
            codeEvidence: [
              {
                id: "query-sink",
                label: "Query sink",
                path: "fixture.py",
                startLine: 1,
                code: "connection.execute(query)",
                explanation: "The query is passed directly to SQL execution.",
              },
            ],
            rootCause: {
              summary:
                "The query uses request-controlled text without parameterization.",
            },
            attackPath: {
              dataflow: "Request input reaches the query execution sink.",
            },
            validation: {
              method: "Static source inspection",
              summary: "The query execution uses unparameterized input.",
              evidence:
                "The query argument is passed directly to connection.execute.",
            },
            remediation: "Use a parameterized query.",
            provenance: {
              source: "local_plugin",
              candidateId,
              workerId: workerLabel,
            },
          },
        ]
      : [],
    reviewState: {
      surfaces: [
        {
          label: "Fixture query",
          disposition: candidateId ? "reported" : "no_issue_found",
        },
      ],
      explicitExclusions: [],
      deferred: [],
    },
  };
}

async function waitForAbort(signal: AbortSignal) {
  if (!signal.aborted) await once(signal, "abort");
  throw new DOMException("aborted", "AbortError");
}

export async function eventually(predicate: () => boolean) {
  const deadline = Date.now() + 2_000;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  assert.fail("condition did not become true");
}

export const immediateClock: DeepScanClock = {
  now: () => 1_700_000_000_000,
  sleep: async (_delayMs, signal) => {
    if (signal.aborted) throw new DOMException("aborted", "AbortError");
  },
};

export function createCoordinator(
  fixture: Awaited<ReturnType<typeof fixtureRun>>,
  store: FakeStore,
  executor: CoordinatorOptions["executor"],
  options: Partial<CoordinatorOptions> = {},
) {
  return new DeepScanCoordinator({
    run: fixture.run,
    store,
    executor,
    pluginRoot: fixture.pluginRoot,
    clock: immediateClock,
    ...options,
  });
}

export function startCoordinator(
  ...args: Parameters<typeof createCoordinator>
) {
  const coordinator = createCoordinator(...args);
  coordinator.start();
  return coordinator;
}

export function runCoordinator(...args: Parameters<typeof createCoordinator>) {
  return startCoordinator(...args).wait(undefined, 5_000);
}

export function recordingClock(sleeps: number[]): DeepScanClock {
  return {
    now: immediateClock.now,
    sleep: async (delayMs) => void sleeps.push(delayMs),
  };
}

export async function coordinatorFixture(config: Partial<DeepScanConfig> = {}) {
  const fixture = await fixtureRun(config);
  return { fixture, store: new FakeStore(fixture.run) };
}

export function captureDrafts() {
  const drafts: ScanDraftInput[] = [];
  return {
    drafts,
    async onComplete(draft: ScanDraftInput) {
      drafts.push(draft);
    },
  };
}

export function fakeComparison(
  reply: (prompt: string, schema: { properties: object }) => Promise<string>,
): CompareReports {
  return async (prompt, schema, read) => read(await reply(prompt, schema));
}
