import { readReviewState } from "./support/review-state.js";
import { execFileSync, spawn } from "node:child_process";
import {
  appendFile,
  mkdir,
  readFile,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, expect, test } from "bun:test";
import type { ThreadEvent } from "@openai/codex-sdk";
import {
  ScanCostLimitExceededError,
  ScanInterruptedError,
} from "../src/errors.js";
import { prepareScanArtifactRestorer, runWorkbench } from "../src/runtime.js";
import { resumeSelectedDeepScan } from "../src/deep-scan-finalization.js";
import { OperationTelemetry } from "../src/operation-telemetry.js";
import { git } from "./git-fixture.js";
import { TestClient } from "./support/api-client.js";
import { completedEvents, preparedRuntime } from "./support/api-events.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures();
afterEach(cleanup);
const threadId = "1af317a1-c9ed-4c73-b428-cb0d160cf8e8";
const followUp = "Explain the selected finding.";

async function readSealedArtifacts(scanDir: string) {
  const head = await readFile(join(scanDir, "checkpoint-head.json"));
  const { checkpoint } = JSON.parse(head.toString("utf8"));
  const artifacts = await Promise.all(
    [
      "scan-manifest.json",
      "findings.json",
      "report.md",
      join("checkpoints", checkpoint),
    ].map((name) => readFile(join(scanDir, name))),
  );
  return [head, ...artifacts];
}

for (const boundary of ["registration", "stream-start"] as const) {
  test(`SDK cancels registered Deep Scan before first thread event: ${boundary}`, async () => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const scanDir = join(root, "scan");
    const codexHome = join(root, "codex-home");
    await Promise.all([
      mkdir(repository),
      mkdir(scanDir, { mode: 0o700 }),
      mkdir(codexHome),
    ]);
    await writeFile(join(repository, "source.py"), "# Synthetic source\n");
    const environment = {
      ...process.env,
      CODEX_HOME: codexHome,
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
    };
    const cancellation = new AbortController();
    const reason = new Error(
      "Synthetic cancellation before first thread event",
    );
    const commands: string[][] = [];
    let scanId = "";
    let savedOptions: Parameters<typeof runWorkbench>[0];
    let startedTurns = 0;
    const client = new TestClient(
      {},
      {
        environment,
        prepareRuntime: async () => ({
          ...preparedRuntime(codexHome),
          environment,
        }),
        resolvePluginPython: async () => "python3",
        prepareOutputDir: async () => scanDir,
        runWorkbench: async (options, args, input) => {
          savedOptions = options;
          commands.push([...args]);
          const result = await runWorkbench(options, args, input);
          if (args[0] === "register-cli-scan") {
            scanId = result["scanId"] as string;
            if (boundary === "registration") cancellation.abort(reason);
          }
          return result;
        },
        createCodex: () => ({
          startThread: () => ({
            id: null,
            runStreamed: async () => {
              startedTurns++;
              cancellation.abort(reason);
              throw reason;
            },
          }),
        }),
      },
    );
    try {
      const error = await client
        .run(repository, {
          mode: "deep",
          signal: cancellation.signal,
          postScanPrompt: followUp,
        })
        .catch((error: unknown) => error);
      expect(error).toBeInstanceOf(ScanInterruptedError);
      expect((error as ScanInterruptedError).cause).toBe(reason);
      const stopped = await runWorkbench(
        { ...savedOptions!, signal: undefined },
        ["get-scan", "--scan-id", scanId],
      );
      expect(stopped["scan"]).toMatchObject({
        progress: { status: "canceled" },
      });
      expect(commands.filter((args) => args[0] === "cancel-scan")).toEqual([
        ["cancel-scan", "--scan-id", scanId],
      ]);
      expect(commands.some((args) => args[0] === "fail-scan")).toBe(false);
      expect(commands.some((args) => args[0] === "set-scan-thread")).toBe(
        false,
      );
      expect(startedTurns).toBe(boundary === "registration" ? 0 : 1);
    } finally {
      await client.close();
    }
  }, 30_000);
}

async function seedAcceptedSelection({
  workbenchOptions,
  scanId,
  scanDir,
  environment,
  historicalFindings,
  terminalReason,
}: {
  workbenchOptions: Parameters<typeof runWorkbench>[0];
  scanId: string;
  scanDir: string;
  environment: NodeJS.ProcessEnv & { CODEX_SECURITY_STATE_DIR: string };
  historicalFindings?: boolean;
  terminalReason: "capped" | "saturated";
}): Promise<{ resultPath: string }> {
  const owner = ["--scan-id", scanId, "--thread-id", threadId];
  await runWorkbench(workbenchOptions, ["begin-deep-scan", ...owner]);
  const claim = await runWorkbench(workbenchOptions, [
    "claim-deep-scan-coordinator",
    ...owner,
  ]);
  expect(claim["coordinatorDisposition"]).toBe("claimed");
  const { coordinatorGeneration } = claim["deepScan"] as {
    coordinatorGeneration: number;
  };
  const draft = {
    scanId,
    complete: true,
    findings: [
      {
        ruleId: "path-traversal.archive",
        title: "Unsafe archive extraction",
        summary: "An untrusted entry reaches a filesystem write.",
        severity: { level: "high" },
        confidence: {
          level: "high",
          rationale: "Source evidence.",
        },
        taxonomy: {
          category: "path-traversal",
          cwe: ["CWE-22"],
        },
        locations: [{ path: "extract.py", startLine: 1 }],
        remediation: "Validate the resolved destination before writing.",
        provenance: {
          source: "local_plugin",
          candidateId: "archive-entry",
        },
        ...(historicalFindings
          ? {
              root_cause: {
                summary: "The original destination is unchecked.",
                evidence_refs: ["legacy-proof"],
              },
              code_evidence: [
                {
                  id: "legacy-proof",
                  code: "write(destination)",
                },
              ],
            }
          : {}),
      },
    ],
    coverage: {
      completeness: "partial",
      surfaces: [],
      explicitExclusions: [],
      deferred: [
        {
          id: "dependency",
          reason: "A dependency remains unreviewed.",
        },
      ],
    },
  };
  const seeded = JSON.parse(
    execFileSync(
      "python3",
      [
        fileURLToPath(
          new URL("./fixtures/selected-deep-scan.py", import.meta.url),
        ),
      ],
      {
        input: JSON.stringify({
          scanId,
          scanDir,
          database: join(
            environment.CODEX_SECURITY_STATE_DIR,
            "workbench.sqlite3",
          ),
          draft,
        }),
        encoding: "utf8",
        env: environment,
      },
    ),
  );
  // Exercise the dedicated function bridge, without extending CLI arguments.
  const selectionOutput = execFileSync(
    "python3",
    [
      "-c",
      "import runpy, sys; script = sys.argv.pop(1); runpy.run_path(script)['main'](select_finalization=True)",
      join(PLUGIN_ROOT, "scripts/workbench_db.py"),
      "finish-deep-scan",
      "--scan-id",
      scanId,
      "--coordinator-generation",
      String(coordinatorGeneration),
      "--terminal-reason",
      terminalReason,
      "--manifest-path",
      join(scanDir, "scan-manifest.json"),
    ],
    {
      input: JSON.stringify({
        resultPath: seeded.resultPath,
      }),
      encoding: "utf8",
      env: environment,
    },
  );
  return JSON.parse(selectionOutput).deepScan.finalizationInput;
}

interface PublicationScenario {
  resume?: "replay" | "missing-input" | "missing-runtime";
  stop?: "cancel" | "close" | "budget";
  cancelFollowUp?: boolean;
  loseCompletionResponse?: boolean;
}

const scenarios = {
  failed: {},
  completed: {},
  "completed-owner-suffix": {},
  "completed-owner-explicit": {},
  restart: { resume: "replay" },
  "restart-missing-logs": { resume: "missing-input" },
  "restart-missing-knowledge": { resume: "missing-input" },
  "restart-deleted-target": { resume: "missing-input" },
  "restart-changed-target": { resume: "replay" },
  "restart-corrupt-selection": { resume: "missing-input" },
  "restart-replaced-staged-draft": { resume: "missing-input" },
  "restart-unavailable-runtime": { resume: "missing-runtime" },
  "restart-canceled-runtime": { resume: "missing-runtime" },
  "canceled-before-publication": { stop: "cancel" },
  "canceled-during-publication": { stop: "cancel" },
  "canceled-during-resumed-publication": { resume: "replay", stop: "cancel" },
  "published-before-cancellation": {},
  "closed-during-publication": { stop: "close" },
  "budget-during-publication": { stop: "budget" },
  "budget-after-deep-finish": { stop: "budget" },
  "budget-during-resumed-publication": { resume: "replay", stop: "budget" },
  "closed-during-resumed-publication": { resume: "replay", stop: "close" },
  "lost-completion-response": { loseCompletionResponse: true },
  "lost-completion-response-followup-canceled": {
    loseCompletionResponse: true,
    cancelFollowUp: true,
  },
  "completion-before-commit-fails": {},
  "followup-canceled": { cancelFollowUp: true },
} satisfies Record<string, PublicationScenario>;

const outcomes = Object.keys(scenarios) as (keyof typeof scenarios)[];
type BudgetCompletionFault = "lost" | "before-commit" | "lost-and-canceled";
const cases: {
  outcome: (typeof outcomes)[number];
  budgetCompletionFault?: BudgetCompletionFault;
  initialResumeUsage?: boolean;
  unpricedUsage?: boolean;
  statusReadFault?: boolean;
  resumeStatusFault?: "transport" | "missing-selection" | "stopped";
  cancellationFault?:
    | "status-read"
    | "deep-state-read"
    | "cancel-response"
    | "cancel-before-commit";
  historicalFindings?: boolean;
  changedHistoricalFollowUp?: boolean;
  completeBeforePreparation?: boolean;
  resumeValidation?: "inline" | "file";
}[] = [
  ...outcomes.map((outcome) => ({ outcome })),
  { outcome: "restart", resumeValidation: "inline" },
  { outcome: "restart-deleted-target", resumeValidation: "file" },
  {
    outcome: "restart",
    historicalFindings: true,
    completeBeforePreparation: true,
  },
  {
    outcome: "completed",
    historicalFindings: true,
    changedHistoricalFollowUp: true,
  },
  { outcome: "restart-corrupt-selection", historicalFindings: true },
  { outcome: "restart", statusReadFault: true },
  { outcome: "restart", resumeStatusFault: "transport" },
  { outcome: "restart", resumeStatusFault: "missing-selection" },
  { outcome: "restart", resumeStatusFault: "stopped" },
  {
    outcome: "restart-unavailable-runtime",
    initialResumeUsage: true,
    unpricedUsage: true,
  },
  {
    outcome: "restart-unavailable-runtime",
    initialResumeUsage: true,
    budgetCompletionFault: "lost",
  },
  { outcome: "budget-during-publication", unpricedUsage: true },
  { outcome: "budget-after-deep-finish", budgetCompletionFault: "lost" },
  {
    outcome: "budget-during-resumed-publication",
    unpricedUsage: true,
    budgetCompletionFault: "lost",
  },
  {
    outcome: "budget-after-deep-finish",
    budgetCompletionFault: "before-commit",
  },
  {
    outcome: "budget-after-deep-finish",
    budgetCompletionFault: "lost-and-canceled",
  },
  {
    outcome: "canceled-during-publication",
    cancellationFault: "status-read",
  },
  ...(
    [
      "canceled-during-publication",
      "canceled-during-resumed-publication",
    ] as const
  ).map((outcome) => ({
    outcome,
    cancellationFault: "cancel-before-commit" as const,
  })),
  {
    outcome: "canceled-during-publication",
    cancellationFault: "cancel-response",
  },
  {
    outcome: "canceled-during-publication",
    cancellationFault: "deep-state-read",
  },
  {
    outcome: "canceled-during-resumed-publication",
    cancellationFault: "deep-state-read",
  },
  {
    outcome: "canceled-before-publication",
    cancellationFault: "deep-state-read",
  },
  {
    outcome: "canceled-during-resumed-publication",
    initialResumeUsage: true,
  },
];
for (const {
  outcome,
  budgetCompletionFault,
  cancellationFault,
  initialResumeUsage,
  unpricedUsage,
  statusReadFault,
  resumeStatusFault,
  historicalFindings,
  changedHistoricalFollowUp,
  completeBeforePreparation,
  resumeValidation,
} of cases) {
  const scenario: PublicationScenario = scenarios[outcome];
  const restart = scenario.resume !== undefined;
  const resumedStop = restart && scenario.stop !== undefined;
  const excludePaths =
    outcome === "restart-deleted-target" && !resumeValidation
      ? ["examples"]
      : undefined;
  const unavailableStartup =
    scenario.resume === "missing-input" ||
    scenario.resume === "missing-runtime";
  const recoveryBudget =
    outcome === "restart-unavailable-runtime" && initialResumeUsage === true;
  const closed = scenario.stop === "close";
  const budgeted = scenario.stop === "budget";
  const canceledFollowUp = scenario.cancelFollowUp === true;
  const loseCompletionResponse = scenario.loseCompletionResponse === true;
  const name =
    outcome === "followup-canceled"
      ? "SDK preserves a selected aggregate when its follow-up is canceled"
      : `SDK handles selected aggregate: ${outcome}${budgetCompletionFault ? ` (budget completion ${budgetCompletionFault})` : ""}${cancellationFault ? ` (cancellation ${cancellationFault})` : ""}${statusReadFault ? " (selection status unavailable)" : ""}${resumeStatusFault ? ` (resume status ${resumeStatusFault})` : ""}${initialResumeUsage ? " (initial resume cost)" : ""}${unpricedUsage ? " (unpriced remainder)" : ""}${historicalFindings ? " (historical findings)" : ""}${changedHistoricalFollowUp ? " (changed follow-up)" : ""}${completeBeforePreparation ? " (concurrent completion)" : ""}${resumeValidation ? ` (${resumeValidation} validation on resume)` : ""}`;
  const runCase = async () => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const scanDir = join(root, "scan");
    const stateDir = join(root, "state");
    const codexHome = unavailableStartup
      ? join(stateDir, "codex-home")
      : join(root, "codex-home");
    await Promise.all([
      mkdir(repository),
      mkdir(scanDir, { mode: 0o700 }),
      mkdir(codexHome, { recursive: true }),
    ]);
    await writeFile(join(repository, "extract.py"), "# Synthetic source\n");
    const recoverOwners =
      outcome === "restart-missing-logs" ||
      outcome === "restart-deleted-target";
    if (recoverOwners) {
      git(repository, "init", "-q");
      git(repository, "add", "extract.py");
      git(repository, "commit", "-qm", "Add synthetic source");
    }
    const environment = {
      ...process.env,
      CODEX_HOME: codexHome,
      CODEX_SECURITY_STATE_DIR: stateDir,
    };
    const cancellation = new AbortController();
    const parentError = new Error(
      "Parent turn ended before its final completion tool call",
    );
    let scanId = "";
    let workbenchOptions: Parameters<typeof runWorkbench>[0];
    let publicationFails = restart && !statusReadFault;
    let replacedStagedDraft = false;
    let selectionReadLost = false;
    let resumeStatusInjected = false;
    let completedBeforePreparation = false;
    let concurrentlyCompletedArtifacts: Buffer<ArrayBuffer>[] | undefined;
    const resumeStatusError = new Error(
      "Synthetic selected resume status unavailable",
    );
    let completionReceiptLost = loseCompletionResponse;
    let budgetReceiptLost =
      budgetCompletionFault === "lost" ||
      budgetCompletionFault === "lost-and-canceled";
    let budgetTriggered = false;
    let cancellationReadLost = false;
    let lostCancellationDeepState: unknown;
    const ownerSuffix =
      outcome === "completed-owner-suffix" ||
      outcome === "completed-owner-explicit";
    let nativeOwnerStatus: unknown;
    let originalFinalizationInput!: { resultPath: string };
    let selectedPath = "";
    let selectedBytes: Buffer<ArrayBuffer>;
    let originalResumeSignal: AbortSignal | undefined;
    let acceptedReport = "";
    let completedArtifacts: Buffer<ArrayBuffer>[] = [];
    const modelInputs: string[] = [];
    const commands: string[] = [];
    const callCount = (name: string) =>
      commands.filter((command) => command === name).length;
    const reportedCosts: number[] = [];
    const usagePath = join(
      codexHome,
      "sessions",
      "2026",
      "01",
      "01",
      `rollout-${threadId}.jsonl`,
    );
    function recordBudgetUsage(
      inputTokens = 1_250,
      outputTokens = 30,
      timestamp = new Date().toISOString(),
    ) {
      function usage(model: string, tokens: number) {
        return [
          {
            timestamp,
            type: "turn_context",
            payload: { turn_id: "synthetic-scan-turn", model },
          },
          {
            timestamp,
            type: "event_msg",
            payload: {
              type: "token_count",
              info: {
                total_token_usage: {
                  input_tokens: tokens,
                  cached_input_tokens: 200,
                  output_tokens: outputTokens,
                },
              },
            },
          },
        ];
      }
      const events = usage("gpt-5.6-sol", inputTokens);
      if (unpricedUsage)
        events.push(...usage("synthetic-unpriced-model", 1_350));
      return appendFile(
        usagePath,
        events.map((event) => JSON.stringify(event) + "\n").join(""),
      );
    }
    let closePromise: Promise<void> | undefined;
    let resumedStartup = false;
    const warnings: string[] = [];

    function readReportAndManifest() {
      return Promise.all(
        ["report.md", "scan-manifest.json"].map((name) =>
          readFile(join(scanDir, name)),
        ),
      );
    }

    function withoutSignal() {
      return { ...workbenchOptions, signal: undefined };
    }

    function readScan(options = workbenchOptions) {
      return runWorkbench(options, ["get-scan", "--scan-id", scanId]);
    }

    function readDeepScan(options = workbenchOptions) {
      return runWorkbench(options, [
        "get-deep-scan",
        "--scan-id",
        scanId,
        "--thread-id",
        threadId,
      ]);
    }

    const workbenchWithFaults: typeof runWorkbench = async (
      options,
      args,
      input,
    ) => {
      const command = args[0]!;
      workbenchOptions = options;
      if (command === "get-cli-scan-resume")
        originalResumeSignal = options.signal;
      commands.push(command);
      if (
        completeBeforePreparation &&
        resumedStartup &&
        !completedBeforePreparation &&
        command === "prepare-scan-completion"
      ) {
        // Another resume can complete after registration, before this call acquires its lock.
        completedBeforePreparation = true;
        await runWorkbench(options, ["complete-scan", ...args.slice(1)]);
        const saved = await readScan(options);
        expect(saved["scan"]).toMatchObject({
          progress: { status: "complete" },
        });
        concurrentlyCompletedArtifacts = await readSealedArtifacts(scanDir);
      }
      if (
        command === "get-deep-scan" &&
        resumedStartup &&
        resumeStatusFault &&
        !resumeStatusInjected
      ) {
        resumeStatusInjected = true;
        if (resumeStatusFault === "transport") throw resumeStatusError;
        if (resumeStatusFault === "missing-selection") {
          const result = await runWorkbench(options, args, input);
          delete (result["deepScan"] as Record<string, unknown>)[
            "finalizationInput"
          ];
          return result;
        }
        await runWorkbench(options, [
          "cancel-scan",
          "--scan-id",
          scanId,
          "--thread-id",
          threadId,
        ]);
      }
      if (
        command === "get-deep-scan" &&
        statusReadFault &&
        originalFinalizationInput !== undefined &&
        !selectionReadLost
      ) {
        selectionReadLost = true;
        throw new Error("Synthetic SQLite status lookup failure");
      }
      if (
        command === "get-scan" &&
        cancellation.signal.aborted &&
        cancellationFault === "status-read"
      ) {
        throw new Error("Synthetic lost cancellation status response");
      }
      if (
        command === "write-scan-draft" &&
        outcome === "restart-replaced-staged-draft" &&
        resumedStartup &&
        !replacedStagedDraft
      ) {
        const path = args[args.indexOf("--draft-path") + 1]!;
        const draft = JSON.parse(await readFile(path, "utf8"));
        draft.findings.findings[0].remediation = "Substituted remediation.";
        const replacement = path + ".replacement";
        await writeFile(replacement, JSON.stringify(draft));
        await rename(replacement, path);
        replacedStagedDraft = true;
      }
      if (command === "write-scan-draft" && publicationFails) {
        publicationFails = false;
        throw new Error("Synthetic publication write failure");
      }
      if (
        command === "complete-scan" &&
        outcome === "completion-before-commit-fails"
      )
        throw new Error("Synthetic completion failure before commit");
      if (
        command === "complete-budget-exhausted-scan" &&
        budgetCompletionFault === "before-commit"
      )
        throw new Error("Synthetic budget completion failure before commit");
      if (
        command === "cancel-scan" &&
        cancellationFault === "cancel-before-commit" &&
        callCount("cancel-scan") === 1
      )
        throw new Error("Synthetic cancellation failure before commit");
      const result = await runWorkbench(options, args, input);
      if (
        command === "get-deep-scan" &&
        cancellation.signal.aborted &&
        cancellationFault === "deep-state-read" &&
        !cancellationReadLost
      ) {
        cancellationReadLost = true;
        lostCancellationDeepState = result["deepScan"];
        throw new Error("Synthetic lost cancellation Deep state response");
      }
      if (
        command === "cancel-scan" &&
        cancellationFault === "cancel-response"
      ) {
        completedArtifacts = await readReportAndManifest();
        throw new Error("Synthetic lost cancellation response");
      }
      if (command === "complete-budget-exhausted-scan" && budgetReceiptLost) {
        budgetReceiptLost = false;
        if (budgetCompletionFault === "lost-and-canceled") {
          completedArtifacts = await readReportAndManifest();
          cancellation.abort("Synthetic cancellation after budget completion");
        }
        throw Object.assign(
          new Error("Synthetic lost budget completion response"),
          { code: "ETIMEDOUT" },
        );
      }
      if (command === "complete-scan" && completionReceiptLost) {
        completionReceiptLost = false;
        throw new Error("Synthetic lost completion response");
      }
      if (
        !budgetTriggered &&
        ((command === "write-scan-draft" &&
          (outcome === "budget-during-publication" ||
            outcome === "budget-during-resumed-publication")) ||
          (command === "finish-deep-scan" &&
            outcome === "budget-after-deep-finish"))
      ) {
        budgetTriggered = true;
        await recordBudgetUsage();
        await new Promise<void>((resolve) => {
          if (options.signal?.aborted) resolve();
          else
            options.signal!.addEventListener("abort", () => resolve(), {
              once: true,
            });
        });
      }
      if (command === "write-scan-draft" && closed) {
        closePromise = client.close();
      }
      if (
        command === "write-scan-draft" &&
        (outcome === "canceled-during-publication" ||
          outcome === "canceled-during-resumed-publication" ||
          outcome === "restart-canceled-runtime")
      ) {
        const published = await readDeepScan(options);
        const { finalizationInput: bound } = published["deepScan"] as {
          finalizationInput: typeof originalFinalizationInput;
        };
        expect(bound).toMatchObject(originalFinalizationInput);
        expect(bound).toMatchObject({
          publicationSha256: expect.stringMatching(/^[a-f0-9]{64}$/u),
        });
        originalFinalizationInput = bound;
        if (initialResumeUsage) {
          expect(originalResumeSignal?.reason).toBeInstanceOf(
            ScanCostLimitExceededError,
          );
          expect(options.signal?.aborted).toBe(false);
        }
        cancellation.abort("Synthetic user cancellation");
      }
      if (
        command === "complete-scan" &&
        outcome === "published-before-cancellation"
      ) {
        cancellation.abort("Synthetic user cancellation after completion");
      }
      if (command === "register-cli-scan") scanId = result["scanId"] as string;
      return result;
    };
    const makeClient = () =>
      new TestClient(
        {},
        {
          environment,
          prepareScanArtifactRestorer,
          prepareRuntime: async () => {
            if (resumedStartup && scenario.resume === "missing-runtime")
              throw new Error("Synthetic original runtime unavailable");
            const runtime = preparedRuntime(codexHome);
            const manifest = JSON.parse(
              await readFile(
                join(PLUGIN_ROOT, ".codex-plugin/plugin.json"),
                "utf8",
              ),
            );
            return {
              ...runtime,
              environment,
              persistentCredentialHome: true,
              plugin: { ...runtime.plugin, version: manifest.version },
            };
          },
          resolvePluginPython: async () => "python3",
          prepareOutputDir: async () => scanDir,
          runWorkbench: workbenchWithFaults,
          createOperationTelemetry: (options) =>
            closed ? new OperationTelemetry(options) : null,
          createCodex: () => {
            const thread = {
              id: threadId,
              async runStreamed(input: string) {
                modelInputs.push(input);
                if (input === followUp) {
                  if (changedHistoricalFollowUp) {
                    const file = join(scanDir, "findings.json");
                    const document = JSON.parse(await readFile(file, "utf8"));
                    document.findings[0].root_cause.summary =
                      "New unaccepted model detail.";
                    await writeFile(file, JSON.stringify(document));
                  }
                  if (canceledFollowUp) {
                    const reportPath = join(scanDir, "report.md");
                    acceptedReport = await readFile(reportPath, "utf8");
                    expect(acceptedReport).toContain(
                      "Validate the resolved destination",
                    );
                    await writeFile(
                      reportPath,
                      "Incomplete follow-up report.\n",
                    );
                    cancellation.abort(
                      "Synthetic cancellation during follow-up",
                    );
                  }
                  return { events: completedEvents(threadId) };
                }
                expect(modelInputs.length).toBe(1);
                async function* events(): AsyncGenerator<ThreadEvent> {
                  yield { type: "thread.started", thread_id: threadId };
                  originalFinalizationInput = await seedAcceptedSelection({
                    workbenchOptions,
                    scanId,
                    scanDir,
                    environment,
                    historicalFindings,
                    terminalReason: loseCompletionResponse
                      ? "capped"
                      : "saturated",
                  });
                  selectedPath = join(
                    scanDir,
                    originalFinalizationInput.resultPath,
                  );
                  selectedBytes = await readFile(selectedPath);
                  const sessions = join(
                    codexHome,
                    "sessions",
                    "2026",
                    "01",
                    "01",
                  );
                  await mkdir(sessions, { recursive: true });
                  await writeFile(
                    join(sessions, `rollout-${threadId}.jsonl`),
                    JSON.stringify({
                      timestamp: new Date().toISOString(),
                      type: "session_meta",
                      payload: { id: threadId, cwd: scanDir },
                    }) + "\n",
                  );
                  if (ownerSuffix) {
                    await recordBudgetUsage();
                    await resumeSelectedDeepScan({
                      scanId,
                      threadId,
                      pluginRoot: PLUGIN_ROOT,
                      runWorkbench: (args, input) =>
                        runWorkbench(workbenchOptions, args, input),
                      signal: cancellation.signal,
                    });
                    await rejoinSelectedScanThroughMcp(
                      environment,
                      scanId,
                      outcome === "completed-owner-explicit",
                    );
                    const saved = await readScan();
                    const scan = saved["scan"] as {
                      progress: { status: string };
                      executionAttribution: { completedAt: string | null };
                    };
                    nativeOwnerStatus = scan.progress.status;
                    const completedAt = scan.executionAttribution.completedAt;
                    await recordBudgetUsage(
                      2_500,
                      60,
                      new Date(
                        Math.max(
                          Date.now(),
                          completedAt ? Date.parse(completedAt) + 1 : 0,
                        ),
                      ).toISOString(),
                    );
                  }
                  if (outcome === "canceled-before-publication")
                    cancellation.abort("Synthetic user cancellation");
                  if (outcome === "completed" || ownerSuffix) {
                    yield {
                      type: "turn.completed",
                      usage: {
                        input_tokens: ownerSuffix ? 2_500 : 0,
                        cached_input_tokens: ownerSuffix ? 200 : 0,
                        cache_write_input_tokens: 0,
                        reasoning_output_tokens: 0,
                        output_tokens: ownerSuffix ? 60 : 0,
                      },
                    };
                  } else {
                    throw parentError;
                  }
                }
                return { events: events() };
              },
            };
            return {
              startThread: () => thread,
              resumeThread: (id: string) => {
                expect(id).toBe(threadId);
                return thread;
              },
            };
          },
        },
      );
    let client = makeClient();

    // Native usage polling is unref'ed; the transport double has no child process.
    const keepAlive = setTimeout(() => {}, 30_000);
    try {
      if (restart) await restartAfterPublicationFailure();
      if (resumeStatusFault) {
        await checkResumeStatusFault();
        if (resumeStatusFault === "stopped") return;
      }

      if (resumeValidation) await rejectResumeValidation();
      else if (budgeted) await finishAtBudget();
      else if (closed) await closeDuringPublication();
      else if (scenario.stop === "cancel") await cancelPublication();
      else if (canceledFollowUp) await cancelFollowUp();
      else if (outcome === "completion-before-commit-fails")
        await failCompletion();
      else if (outcome === "restart-canceled-runtime")
        await cancelWithoutRuntime();
      else if (
        outcome === "restart-corrupt-selection" ||
        outcome === "restart-replaced-staged-draft"
      )
        await rejectChangedInput();
      else await completePublication();
    } finally {
      clearTimeout(keepAlive);
      await client.close();
    }

    async function restartAfterPublicationFailure() {
      await expect(
        client.run(repository, {
          mode: "deep",
          cyberAccessProgram: recoverOwners ? "daybreak_blue" : undefined,
          excludePaths,
          postScanPrompt: resumedStop ? undefined : followUp,
          ...(budgeted || recoveryBudget ? { maxCostUsd: 0.004 } : {}),
        }),
      ).rejects.toThrow(
        statusReadFault
          ? parentError.message
          : "Synthetic publication write failure",
      );
      const pending = await readDeepScan();
      expect(pending["deepScan"]).toMatchObject({
        status: "running",
        terminalReason: "saturated",
      });
      expect(commands).not.toContain("fail-scan");
      await client.close();
      if (outcome === "restart-deleted-target")
        await rm(repository, { recursive: true });
      if (
        outcome === "restart-missing-logs" ||
        outcome === "restart-corrupt-selection"
      )
        await rm(usagePath);
      if (outcome === "restart-changed-target")
        await writeFile(
          join(repository, "extract.py"),
          "# Changed after selection\n",
        );
      if (outcome === "restart-corrupt-selection")
        await appendFile(selectedPath, "\n");
      resumedStartup = true;
      client = makeClient();
      if (initialResumeUsage) await recordBudgetUsage();
      if (outcome === "restart-missing-knowledge") {
        // A comparison worker can leave a usage receipt without a discovery row or log.
        const directory = join(codexHome, "worker-usage", scanId);
        await mkdir(directory, { recursive: true });
        await writeFile(
          join(directory, "compare.json"),
          JSON.stringify({
            schemaVersion: 1,
            source: "codex_sdk",
            usageScope: "thread_cumulative",
            scanId,
            kind: "compare",
            attemptId: "compare",
            threadId: "comparison-worker",
            usage: {
              input_tokens: 100,
              cached_input_tokens: 0,
              output_tokens: 20,
            },
          }),
        );
      }
    }

    async function rejectResumeValidation() {
      const validationPrompt = "Remove findings without concrete evidence.";
      const validationPromptFile = join(root, "validation.md");
      await writeFile(validationPromptFile, validationPrompt);
      const previousModelCalls = modelInputs.length;
      const previousCommands = commands.length;
      await expect(
        client.run(repository, {
          mode: "deep",
          resumeScanId: scanId,
          outputDir: scanDir,
          ...(resumeValidation === "inline"
            ? { validationPrompt }
            : { validationPromptFile }),
        }),
      ).rejects.toThrow("Custom validation is not supported for Deep scans.");
      expect(modelInputs).toHaveLength(previousModelCalls);
      expect(commands).toHaveLength(previousCommands);
      const pending = await readScan();
      expect(pending["scan"]).toMatchObject({
        progress: { status: "running" },
      });
      expect(await readFile(selectedPath)).toEqual(selectedBytes!);
    }

    async function checkResumeStatusFault() {
      const previousModelCalls = modelInputs.length;
      const failure = await client
        .run(repository, {
          mode: "deep",
          resumeScanId: scanId,
          outputDir: scanDir,
          postScanPrompt: followUp,
        })
        .catch((error: unknown) => error);
      expect(resumeStatusInjected).toBe(true);
      // Failure keeps the explicitly requested follow-up, but cannot restart scanning.
      expect(modelInputs.slice(previousModelCalls)).toEqual([followUp]);
      expect(modelInputs.filter((input) => input !== followUp)).toHaveLength(1);
      if (resumeStatusFault === "transport")
        expect(failure).toBe(resumeStatusError);
      else expect(failure).toBeInstanceOf(Error);
      expect(commands).not.toContain("fail-scan");
      const persisted = await readScan();
      expect(persisted["scan"]).toMatchObject({
        progress: {
          status: resumeStatusFault === "stopped" ? "canceled" : "running",
        },
      });
      const deep = await readDeepScan();
      expect(
        (deep["deepScan"] as Record<string, unknown>)["finalizationInput"],
      ).toEqual(originalFinalizationInput);
      expect(await readFile(selectedPath)).toEqual(selectedBytes!);
    }

    async function finishAtBudget() {
      const running = client.run(repository, {
        mode: "deep",
        signal: cancellation.signal,
        maxCostUsd: 0.004,
        ...(resumedStop ? { resumeScanId: scanId, outputDir: scanDir } : {}),
        ...(unpricedUsage
          ? { onCost: (cost) => reportedCosts.push(cost.estimatedUsd) }
          : {}),
        postScanPrompt: followUp,
      });
      if (
        budgetCompletionFault === "before-commit" ||
        budgetCompletionFault === "lost-and-canceled"
      ) {
        await expect(running).rejects.toBeInstanceOf(
          ScanCostLimitExceededError,
        );
        expect(callCount("complete-budget-exhausted-scan")).toBe(1);
        expect(commands).not.toContain("complete-scan");
        expect(modelInputs).toHaveLength(1);
        const saved = await readScan(withoutSignal());
        expect(saved["scan"]).toMatchObject({
          progress: {
            status:
              budgetCompletionFault === "before-commit" ? "failed" : "complete",
          },
          findingCount: 1,
          reportAvailable: true,
        });
        if (budgetCompletionFault === "lost-and-canceled") {
          expect(commands).not.toContain("cancel-scan");
          expect(commands).not.toContain("fail-scan");
          expect(await readReportAndManifest()).toEqual(completedArtifacts);
        }
        return;
      }
      const result = await running;
      const coverage = await readReviewState(scanDir);
      expect(coverage).not.toHaveProperty("completeness");
      expect(result.manifest.scan.warnings?.join(" ")).toMatch(
        /cost limit|budget baseline .* exceeded .* limit/,
      );
      if (unpricedUsage) {
        expect(result.cost).toBeNull();
        expect(reportedCosts).toEqual([]);
        const saved = await readScan();
        expect((saved["scan"] as { cost?: unknown }).cost ?? null).toBeNull();
      } else expect(result.cost?.estimatedUsd).toBeGreaterThan(0.004);
      expect(result.threadId).toBe(threadId);
      expect(modelInputs).toHaveLength(1);
      expect(commands).toContain("complete-budget-exhausted-scan");
      expect(commands).not.toContain("fail-scan");
      expect(callCount("complete-budget-exhausted-scan")).toBe(1);
      if (budgetCompletionFault === "lost") {
        expect(callCount("complete-scan")).toBe(1);
        expect(result.findings.findings[0]?.remediation).toBe(
          "Validate the resolved destination before writing.",
        );
        const saved = await readScan();
        expect(saved["scan"]).toMatchObject({
          progress: { status: "complete" },
          findingCount: 1,
          reportAvailable: true,
        });
      }
      const completed = await readDeepScan();
      expect(completed["deepScan"]).toMatchObject({
        status: "succeeded",
        finalizationInput: { terminalReason: "saturated" },
      });
    }

    async function closeDuringPublication() {
      let outcome: string | undefined;
      const running = client.run(repository, {
        onTelemetry: (event) => {
          outcome = event.outcome;
        },
        mode: "deep",
        signal: cancellation.signal,
        ...(resumedStop ? { resumeScanId: scanId, outputDir: scanDir } : {}),
        postScanPrompt: followUp,
      });
      await expect(running).rejects.toThrow(/closed/);
      await closePromise;
      expect(outcome).toBe("failed");
      const stopped = await readScan(withoutSignal());
      const deep = await readDeepScan(withoutSignal());
      expect(stopped["scan"]).toMatchObject({
        progress: { status: "failed" },
        findingCount: 1,
        reportAvailable: true,
      });
      expect(deep["deepScan"]).toMatchObject({
        status: "failed",
        finalizationInput: { terminalReason: "saturated" },
      });
      expect(await readFile(join(scanDir, "report.md"), "utf8")).toContain(
        "Validate the resolved destination",
      );
      expect(await readReviewState(scanDir)).not.toHaveProperty("completeness");
      expect(commands).toContain("fail-scan");
      expect(modelInputs).toHaveLength(1);
      await client.close();
      client = makeClient();
      await expect(
        client.run(repository, {
          mode: "deep",
          resumeScanId: scanId,
          outputDir: scanDir,
        }),
      ).rejects.toThrow();
      expect(modelInputs).toHaveLength(1);
    }

    async function cancelPublication() {
      const error = await client
        .run(repository, {
          mode: "deep",
          signal: cancellation.signal,
          ...(resumedStop ? { resumeScanId: scanId, outputDir: scanDir } : {}),
          postScanPrompt: followUp,
          ...(initialResumeUsage ? { maxCostUsd: 0.004 } : {}),
        })
        .catch((error: unknown) => error);
      if (initialResumeUsage) {
        expect(error).toBeInstanceOf(ScanCostLimitExceededError);
        const interrupted = originalResumeSignal?.reason;
        expect(interrupted).toBeInstanceOf(ScanCostLimitExceededError);
        expect(interrupted.cost.coverage).toBe("partial");
        const { coverage: _, ...confirmed } = interrupted.cost;
        expect((error as ScanCostLimitExceededError).cost).toEqual(confirmed);
      } else {
        expect(error).toBeInstanceOf(ScanInterruptedError);
        expect((error as ScanInterruptedError).cause).toBe(
          outcome === "canceled-before-publication"
            ? parentError
            : cancellation.signal.reason,
        );
      }
      expect(await readFile(selectedPath)).toEqual(selectedBytes!);
      if (cancellationReadLost) {
        expect(lostCancellationDeepState).toMatchObject({
          status: "running",
          finalizationInput: { terminalReason: "saturated" },
        });
      }
      expect(originalFinalizationInput).toMatchObject({
        terminalReason: "saturated",
      });
      const stopped = await readScan(withoutSignal());
      const deep = await readDeepScan(withoutSignal());
      expect(stopped["scan"]).toMatchObject({
        progress: { status: "canceled" },
        findingCount: 1,
        reportAvailable: true,
      });
      const { scan: published } = JSON.parse(
        await readFile(join(scanDir, "scan-manifest.json"), "utf8"),
      );
      expect(published.review).toEqual({
        excludedPaths: [],
        deferredCount: 4,
      });
      expect(
        published.preservedSources[originalFinalizationInput.resultPath],
      ).toMatch(/^[a-f0-9]{64}$/);
      expect(await readFile(join(scanDir, "report.md"), "utf8")).toContain(
        "Validate the resolved destination",
      );
      expect(deep["deepScan"]).toMatchObject({
        status: "canceled",
      });
      expect(
        (deep["deepScan"] as Record<string, unknown>)["finalizationInput"],
      ).toEqual(originalFinalizationInput);
      expect(callCount("cancel-scan")).toBe(
        cancellationFault === "cancel-response" ||
          cancellationFault === "cancel-before-commit"
          ? 2
          : 1,
      );
      expect(commands).not.toContain("fail-scan");
      expect(modelInputs.length).toBe(1);
      if (cancellationFault === "cancel-response") {
        expect(await readReportAndManifest()).toEqual(completedArtifacts);
      }
      await expect(
        client.run(repository, {
          mode: "deep",
          resumeScanId: scanId,
          outputDir: scanDir,
        }),
      ).rejects.toThrow();
      expect(modelInputs.length).toBe(1);
    }

    async function cancelFollowUp() {
      await expect(
        client.run(repository, {
          mode: "deep",
          signal: cancellation.signal,
          postScanPrompt: followUp,
        }),
      ).rejects.toThrow(/interrupted/);
      const completed = await readScan(withoutSignal());
      expect(completed["scan"]).toMatchObject({
        progress: { status: "complete" },
        findingCount: 1,
        reportAvailable: true,
      });
      expect(modelInputs.length).toBe(2);
      expect(modelInputs[1]).toBe(followUp);
      expect(callCount("complete-scan")).toBe(loseCompletionResponse ? 2 : 1);
      expect(commands).not.toContain("cancel-scan");
      expect(commands).not.toContain("fail-scan");
      expect(await readFile(join(scanDir, "report.md"), "utf8")).toBe(
        acceptedReport,
      );
    }

    async function failCompletion() {
      await expect(client.run(repository, { mode: "deep" })).rejects.toThrow(
        "Synthetic completion failure before commit",
      );
      expect(callCount("complete-scan")).toBe(1);
      expect(commands).not.toContain("fail-scan");
      expect(modelInputs).toHaveLength(1);
      const saved = await readScan();
      expect(saved["scan"]).toMatchObject({
        progress: { status: "running" },
      });
    }

    async function cancelWithoutRuntime() {
      await expect(
        client.run(repository, {
          mode: "deep",
          resumeScanId: scanId,
          outputDir: scanDir,
          signal: cancellation.signal,
        }),
      ).rejects.toBeInstanceOf(ScanInterruptedError);
      const stopped = await readScan(withoutSignal());
      expect(stopped["scan"]).toMatchObject({
        progress: { status: "canceled" },
      });
      expect(callCount("cancel-scan")).toBe(1);
      expect(commands).not.toContain("fail-scan");
      expect(await readFile(selectedPath)).toEqual(selectedBytes!);
    }

    async function rejectChangedInput() {
      const beforeResume = modelInputs.length;
      const resumeOptions = {
        mode: "deep" as const,
        resumeScanId: scanId,
        outputDir: scanDir,
      };
      await expect(client.run(repository, resumeOptions)).rejects.toThrow(
        outcome === "restart-corrupt-selection"
          ? "changed after acceptance"
          : "staged Deep Scan publication changed",
      );
      const pending = await readScan();
      expect(pending["scan"]).toMatchObject({
        progress: { status: "running" },
      });
      expect(commands).not.toContain("complete-scan");
      expect(commands).not.toContain("fail-scan");
      expect(modelInputs.filter((input) => input !== followUp)).toHaveLength(1);
      if (outcome === "restart-corrupt-selection") return;
      expect(replacedStagedDraft).toBe(true);
      expect(await readFile(selectedPath)).toEqual(selectedBytes!);
      expect(modelInputs.slice(1, beforeResume)).toEqual([followUp]);
      expect(modelInputs).toHaveLength(beforeResume);
      const retry = await client.run(repository, {
        ...resumeOptions,
        postScanPrompt: followUp,
      });
      expect(modelInputs.slice(beforeResume)).toEqual([followUp]);
      expect(retry.findings.findings[0]?.remediation).toBe(
        "Validate the resolved destination before writing.",
      );
    }

    async function completePublication() {
      const lifecycles: string[] = [];
      const measuredTokens: number[] = [];
      if (excludePaths) {
        await expect(
          client.run(repository, {
            mode: "deep",
            resumeScanId: scanId,
            outputDir: scanDir,
            excludePaths: ["extract.py"],
          }),
        ).rejects.toThrow("mismatched scan resume context");
      }
      const result = await client.run(repository, {
        mode: "deep",
        excludePaths,
        ownerSuggestions: recoverOwners,
        onLifecycle: (scan) => lifecycles.push(scan.status),
        onMeasurement: ({ usage }) => {
          if (usage) measuredTokens.push(usage.input_tokens);
        },
        ...(outcome === "restart-missing-knowledge"
          ? { knowledgeBasePaths: [join(root, "missing-knowledge.md")] }
          : {}),
        ...(recoveryBudget ? { maxCostUsd: 0.004 } : {}),
        onWarning: (warning) => warnings.push(warning),
        signal: cancellation.signal,
        postScanPrompt:
          outcome === "published-before-cancellation" ? undefined : followUp,
        ...(restart ? { resumeScanId: scanId, outputDir: scanDir } : {}),
      });
      expect(result.threadId).toBe(threadId);
      if (recoveryBudget && !unpricedUsage)
        expect(measuredTokens).toContain(1_250);
      if (outcome === "restart-missing-knowledge")
        expect(measuredTokens).toContain(100);
      if (recoveryBudget && unpricedUsage) {
        expect(warnings.join(" ")).toContain("partial, total unknown");
        expect(warnings.join(" ")).not.toContain("limit could not be verified");
      }
      if (restart) expect(lifecycles).toEqual(["completed"]);
      if (recoverOwners)
        expect(result.requestedCyberAccessProgram).toBe("daybreak_blue");
      if (outcome === "restart-missing-logs") {
        const path = join(scanDir, "owner-suggestions.json");
        expect(result.ownerSuggestionsPath).toBe(path);
        expect(result.ownerSuggestionsError).toBeUndefined();
        expect(JSON.parse(await readFile(path, "utf8"))).toMatchObject({
          revision: git(repository, "rev-parse", "HEAD"),
          results: [
            expect.objectContaining({
              findingId: result.findings.findings[0]!.findingId,
            }),
          ],
        });
      } else if (outcome === "restart-deleted-target") {
        expect(result.ownerSuggestionsPath).toBeUndefined();
        expect(result.ownerSuggestionsError).toBeTruthy();
        expect(warnings).toContain(
          `Could not generate owner suggestions: ${result.ownerSuggestionsError}`,
        );
      }
      if (completeBeforePreparation) {
        expect(completedBeforePreparation).toBe(true);
        expect(await readSealedArtifacts(scanDir)).toEqual(
          concurrentlyCompletedArtifacts!,
        );
      }
      if (recoveryBudget)
        expect(commands).toContain("complete-budget-exhausted-scan");
      if (outcome === "restart-changed-target")
        expect(
          warnings.some((warning) => /changed|revision/.test(warning)),
        ).toBe(true);
      if (outcome === "lost-completion-response") {
        expect(callCount("complete-scan")).toBe(2);
      }
      if (ownerSuffix) {
        expect(nativeOwnerStatus).toBe("running");
        expect(result.cost?.inputTokens).toBe(2_500);
        expect(result.cost?.outputTokens).toBe(60);
      } else if (recoveryBudget && !unpricedUsage) {
        expect(result.cost?.inputTokens).toBe(1_250);
        expect(result.cost?.outputTokens).toBe(30);
        expect(result.cost?.estimatedUsd).toBeGreaterThan(0.004);
      } else {
        // The synthetic accepted workers have no native usage receipts.
        expect(result.cost).toBeNull();
      }
      expect(await readReviewState(scanDir)).not.toHaveProperty("completeness");
      expect(result.findings.findings[0]?.remediation).toBe(
        "Validate the resolved destination before writing.",
      );
      if (historicalFindings) {
        const published = JSON.parse(
          await readFile(join(scanDir, "findings.json"), "utf8"),
        );
        expect(published.findings[0]).toMatchObject({
          root_cause: {
            summary: "The original destination is unchecked.",
            evidence_refs: ["legacy-proof"],
          },
          code_evidence: [{ id: "legacy-proof", code: "write(destination)" }],
        });
        expect(await readFile(selectedPath)).toEqual(selectedBytes!);
        expect(
          warnings.some((warning) =>
            warning.startsWith("Could not run post-scan instructions:"),
          ),
        ).toBe(changedHistoricalFollowUp === true);
      }
      // postScanPrompt retains its existing behavior on each caller invocation.
      expect(modelInputs.filter((input) => input !== followUp).length).toBe(1);
      expect(modelInputs.filter((input) => input === followUp).length).toBe(
        outcome === "published-before-cancellation"
          ? 0
          : unavailableStartup
            ? 1
            : restart
              ? resumeStatusFault
                ? 3
                : 2
              : 1,
      );
      if (unavailableStartup) {
        expect(
          warnings.some((warning) =>
            warning.includes("Could not run post-scan instructions"),
          ),
        ).toBe(true);
        expect(await readFile(selectedPath)).toEqual(selectedBytes!);
        expect(result.turnResult.finalResponse).toContain(
          "Validate the resolved destination",
        );
      }
      const completed = await readScan(withoutSignal());
      expect(completed["scan"]).toMatchObject({
        progress: { status: "complete" },
      });
      expect(await readFile(join(scanDir, "report.md"), "utf8")).toContain(
        "Validate the resolved destination",
      );
      expect(commands).not.toContain("fail-scan");
    }
  };
  test(name, runCase, 120_000);
}

async function rejoinSelectedScanThroughMcp(
  environment: NodeJS.ProcessEnv,
  scanId: string,
  explicitCompletion = false,
): Promise<void> {
  const child = spawn(
    process.execPath,
    [join(PLUGIN_ROOT, "mcp/server.mjs"), "--stdio"],
    {
      env: environment,
      stdio: ["pipe", "pipe", "pipe"],
    },
  );
  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk: string) => {
    stderr += chunk;
  });
  const exited = new Promise<void>((resolve) =>
    child.once("exit", () => resolve()),
  );
  const result = new Promise<void>((resolve, reject) => {
    let buffer = "";
    child.once("error", reject);
    child.once("exit", () =>
      reject(new Error(`MCP closed before selected rejoin: ${stderr}`)),
    );
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      buffer += chunk;
      for (;;) {
        const newline = buffer.indexOf("\n");
        if (newline < 0) break;
        const line = buffer.slice(0, newline);
        buffer = buffer.slice(newline + 1);
        try {
          const response = JSON.parse(line) as {
            id?: number;
            error?: unknown;
            result?: {
              isError?: boolean;
              structuredContent?: { manifestPath?: string };
            };
          };
          if (response.id === 1) {
            child.stdin.write(
              JSON.stringify({
                jsonrpc: "2.0",
                id: 2,
                method: "tools/call",
                params: {
                  name: explicitCompletion
                    ? "complete_codex_security_scan"
                    : "start_codex_security_deep_scan",
                  arguments: { scanId },
                  _meta: {
                    "openai/threadId": threadId,
                    "codex/sandbox-state-meta": {
                      permissionProfile: {
                        type: "managed",
                        file_system: {
                          type: "restricted",
                          entries: [
                            {
                              path: {
                                type: "special",
                                value: { kind: "root" },
                              },
                              access: "read",
                            },
                          ],
                        },
                        network: "restricted",
                      },
                      sandboxCwd: pathToFileURL(PLUGIN_ROOT).href,
                    },
                  },
                },
              }) + "\n",
            );
          }
          if (response.id === 2) {
            expect(response.error).toBeUndefined();
            expect(response.result?.isError).toBeUndefined();
            if (!explicitCompletion)
              expect(
                response.result?.structuredContent?.manifestPath,
              ).toBeDefined();
            resolve();
          }
        } catch (error) {
          reject(error);
        }
      }
    });
  });
  child.stdin.write(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "sdk-owner-completion", version: "0.1.0" },
      },
    }) + "\n",
  );
  try {
    await result;
  } finally {
    child.stdin.end();
    child.kill();
    await exited;
  }
}
