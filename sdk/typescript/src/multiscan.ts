import { isUtf8 } from "node:buffer";
import { isSafeNonNegativeInteger, notify } from "./value.js";
import { execFile as execFileCallback } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { type BigIntStats, constants, realpathSync } from "node:fs";
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  readlink,
  realpath,
  rename,
  rm,
  rmdir,
  type FileHandle,
  utimes,
  writeFile,
} from "node:fs/promises";
import { hostname } from "node:os";
import {
  basename,
  dirname,
  extname,
  isAbsolute,
  join,
  posix,
  relative,
  resolve,
  sep,
} from "node:path";
import { isDeepStrictEqual, promisify } from "node:util";
import Papa from "papaparse";
import type { CodexSecurity, ScanOptions } from "./api.js";
import type { CodexSecurityConfig, JsonObject } from "./config.js";
import {
  ContractSchemaError,
  expectedCoverageMode,
  hasSealedReport,
  loadContractWithScanDirectory,
  readScanFile,
  validatedFileDigests,
} from "./contract.js";
import type { ScanCost, ScanUsageMeasurement } from "./cost.js";
import {
  BATCH_COST_EXHAUSTED,
  BatchCostPool,
  batchScanBudget,
} from "./batch-cost.js";
import { deepScanOptions } from "./deep-config.js";
import { readThreatModelPath } from "./artifact-export.js";
import {
  ContractValidationError,
  OutputDirectoryNotEmptyError,
  InvalidTargetError,
  errorMessage,
  ScanCostLimitExceededError,
} from "./errors.js";
import { isExplicitPathWithTrailingWhitespace } from "./executable-path.js";
import { isRecord } from "./record.js";
import {
  readKnowledgeBaseSnapshot,
  type KnowledgeBaseSnapshot,
} from "./knowledge-base.js";
import { type DocumentRoots, resolveScanPrompts } from "./prompt-files.js";
import {
  bundledPluginRoot,
  canonicalConfigPath,
  environmentValue,
  expandHomeForLookup,
  isPythonPathCandidate,
  executablePathForSpawn,
  pluginHelperEnvironment,
  pluginPythonLookupRoots,
  requireSecureOutputAncestry,
  resolvePluginPath,
  resolvePluginPythonCommand,
  resolveScanOutputPath,
  sameInode,
  validateOutputDir,
} from "./runtime.js";
import {
  DiffTarget,
  normalizeTarget,
  normalizeExcludedPaths,
  gitOutput,
  gitProtectionRoots,
  nullIfMissingPath,
  UNSUPPORTED_GIT_ENVIRONMENT,
  relativePathIsOutside,
  resolveRepositoryPath,
  resolveTargetPath,
  type ScanMode,
} from "./targets.js";
import {
  meetsSeverity,
  type ScanPromptSettings,
  type ScanSettings,
} from "./scan-settings.js";
import { workflowDigest, scanRequestDigest } from "./finding-workflow.js";
import type { ScanResult } from "./result.js";
import { explicitlyCanceled } from "./scan-executor.js";
import {
  readRegisteredScanAuthority,
  type RegisteredScanAuthority,
} from "./saved-scan-bootstrap.js";
import {
  resolveTrustedExecutable,
  withProtectedExecutableRoots,
} from "./trusted-executable.js";

const execFile = promisify(execFileCallback);
const CHECKOUT_MARKER = ".git/codex-security-campaign-attempt";
const LOCK_LEASE_MS = 30_000;
const LOCK_HEARTBEAT_MS = 5_000;
const WINDOWS_DEVICE_PATH_NAME =
  /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iu;

class AttemptNumberExhaustedError extends Error {}
class LinkedOutputDirectoryError extends Error {
  constructor(
    readonly path: string,
    options?: ErrorOptions,
  ) {
    super("Multiscan output directories must not be symbolic links.", options);
  }
}

type MultiscanTask = ReturnType<typeof parseInventory>[number];

interface MultiscanReceipt extends MultiscanTask {
  status: "completed" | "failed";
  attempt: number;
  operationId?: string;
  outputDir: string;
  targetId?: string;
  scanId?: string;
  resolvedScope?: string;
  resolvedPaths?: readonly string[];
  snapshotDigest?: string;
  threatModelPath?: string;
  cost?: ScanCost;
  measurement?: Readonly<ScanUsageMeasurement>;
  usage?: JsonObject;
  deferredCount?: number;
  outcome?: "completed" | "failed" | "canceled";
  error?: string;
  warnings?: string[];
  policyFailed?: boolean;
  knowledgeBaseFailure?: true;
  checkoutOccupied?: true;
  cleanupPending?: "checkout" | "recovery-checkout";
}

interface MultiscanHistory {
  onlyBudgetDenials?: boolean;
  maxAttempt: number;
  scan?: MultiscanReceipt;
}

interface CampaignAttempt {
  options: MultiscanOptions;
  task: MultiscanTask;
  scanDir: string;
  checkout: string;
  recoveryCheckout: string;
  receipt?: MultiscanReceipt;
  knowledgeBaseSnapshot?: KnowledgeBaseSnapshot;
}

type MultiscanKnowledge = Partial<
  Record<
    ScanMode,
    | { snapshot: KnowledgeBaseSnapshot; failure?: never }
    | { snapshot?: never; failure: { error: unknown } }
  >
>;

type BulkAttemptResult = Pick<ScanResult, "manifest" | "cost" | "findings"> &
  Partial<Pick<ScanResult, "review" | "threatModelPath">> & {
    usage?: JsonObject;
    alreadyCompleted?: boolean;
  };

export interface MultiscanOptions extends ScanPromptSettings {
  inputPath: string;
  outputDir: string;
  githubHost?: string;
  knowledgeBasePaths?: string[];
  workers: number;
  mode: ScanMode;
  maxAttempts: number;
  recoverScan?(
    scanDir: string,
    prompts: ScanPromptSettings &
      Pick<ScanOptions, "onMeasurement" | "onTelemetry" | "onWarning"> & {
        scanId: string;
        maxTotalCostShareUsd?: number;
        onResume(maxCostUsd: number | undefined): void;
        pluginRoot?: string;
        knowledgeBaseSnapshot?: KnowledgeBaseSnapshot;
        /** @internal Preserve correlation when the resumed SDK has no saved binding. */
        telemetryContext?: { operationId: string; parentAttemptId?: string };
      },
  ): Promise<BulkAttemptResult | undefined>;
  maxCostUsd?: number;
  maxTotalCostUsd?: number;
  // Prompts are shared across modes and prepared from the top-level options.
  scanOptionsByMode?: Partial<
    Record<ScanMode, Omit<ScanSettings, keyof ScanPromptSettings>>
  >;
  config: CodexSecurityConfig;
  /** @internal Environment of the invoking CLI dependency. */
  environment?: NodeJS.ProcessEnv;
  createSecurity(
    config: CodexSecurityConfig,
  ): Pick<CodexSecurity, "run" | "close">;
  signal?: AbortSignal;
  onBudget?(plan: {
    repositories: number;
    attempts: number;
    shareUsd: number;
  }): void;
  onProgress?(event: {
    repository: string;
    status: "started" | "completed" | "failed";
    attempt: number;
    maxCostUsd?: number;
    deferredCount?: number;
    error?: string;
    warning?: string;
  }): void;
}

export interface MultiscanResult {
  total: number;
  completed: number;
  failed: number;
  skipped: number;
  /** Pending rows that could not start in this invocation. */
  deferred?: number;
  /** Rows with no prior attempts, excluded by recovery. */
  unstarted?: number;
  resultsPath: string;
  warnings?: { repository: string; warnings: string[] }[];
  policyFailed?: boolean;
}

export async function runMultiscan(
  options: MultiscanOptions,
): Promise<MultiscanResult> {
  options.signal?.throwIfAborted();
  if (!Number.isSafeInteger(options.workers) || options.workers < 1) {
    throw new Error("Multiscan workers must be a positive integer.");
  }
  if (!Number.isSafeInteger(options.maxAttempts) || options.maxAttempts < 1) {
    throw new Error("Multiscan max attempts must be a positive integer.");
  }
  const tasks = parseInventory(
    await readFile(options.inputPath, "utf8"),
    dirname(resolveTargetPath(options.inputPath)),
    options.mode,
  );
  for (const mode of new Set(tasks.map((task) => task.mode))) {
    deepScanOptions({ ...options.scanOptionsByMode?.[mode], mode });
  }
  if (
    tasks.some(
      (task) =>
        task.scope === undefined &&
        options.scanOptionsByMode?.[task.mode]?.target instanceof DiffTarget,
    )
  ) {
    throw new Error(
      "Bulk scans do not support diff or working-tree scopes because their checkouts are clean, shallow snapshots. Use repository or path scopes instead.",
    );
  }
  // Direct input paths need no source discovery. Prompts and knowledge share the result.
  let pendingRoots: Promise<DocumentRoots> | undefined;
  const documentRoots = () =>
    (pendingRoots ??= bulkDocumentRoots(tasks, options.signal));
  const requestedOutput = await resolveScanOutputPath(options.outputDir);
  const localSources = [
    ...new Set(tasks.map((task) => task.repository).filter(isAbsolute)),
  ];
  const worktrees = await Promise.all(
    localSources.map((source) => gitProtectionRoots(source, options.signal)),
  );
  const executableRoots = (output: string) => [
    ...localSources,
    ...worktrees.flat(),
    join(output, "checkouts"),
    join(output, "recovery-checkouts"),
  ];
  const prompts = await resolveScanPrompts(options, () =>
    withProtectedExecutableRoots(
      executableRoots(requestedOutput),
      documentRoots,
    ),
  );
  const resolvedOptions: MultiscanOptions = {
    ...options,
    outputDir: requestedOutput,
    ...prompts,
    ...(options.scanOptionsByMode === undefined
      ? {}
      : {
          scanOptionsByMode: Object.fromEntries(
            Object.entries(options.scanOptionsByMode).map(
              ([mode, settings]) => [mode, { ...settings, ...prompts }],
            ),
          ),
        }),
  };
  // Reject incompatible shared settings before creating a resumable manifest.
  batchScanBudget(options.maxTotalCostUsd, resolvedOptions);
  if (
    resolvedOptions.validationPrompt !== undefined &&
    tasks.some((task) => task.mode === "deep")
  ) {
    throw new Error("Custom validation is not supported for Deep scans.");
  }
  if (options.recoverScan !== undefined) {
    const manifest = await lstat(join(requestedOutput, "manifest.json")).catch(
      undefinedIfMissingFile,
    );
    if (!manifest?.isFile())
      throw new Error("Bulk recovery requires an existing campaign manifest.");
  }
  const output = await ensureOutputDirectory(requestedOutput);
  if (process.platform !== "win32") await requireSecureOutputAncestry(output);
  const unlock = await acquireLock(output);
  let pluginWorkspace: string | undefined;
  let pluginRoot: Promise<string> | undefined;
  const resolveResumePluginRoot = (): Promise<string> =>
    (pluginRoot ??= (async () => {
      if (options.config.pluginPath !== undefined) {
        pluginWorkspace = await mkdtemp(join(output, ".resume-plugin-"));
      }
      return await resolvePluginPath(
        options.config.pluginPath,
        pluginWorkspace ?? output,
        options.signal,
      );
    })());
  try {
    const result = await withProtectedExecutableRoots(
      executableRoots(output),
      () =>
        runCampaign(
          resolvedOptions,
          tasks,
          output,
          resolveResumePluginRoot,
          documentRoots,
        ),
    );
    return (await realpath(requestedOutput).catch(() => undefined)) === output
      ? { ...result, resultsPath: join(requestedOutput, "results.jsonl") }
      : result;
  } finally {
    if (pluginWorkspace !== undefined) {
      await rm(pluginWorkspace, { recursive: true, force: true }).catch(
        () => undefined,
      );
    }
    await unlock();
  }
}

async function bulkDocumentRoots(
  tasks: readonly MultiscanTask[],
  signal?: AbortSignal,
): Promise<DocumentRoots> {
  const roots: string[] = [];
  for (const repository of new Set(tasks.map((task) => task.repository))) {
    if (!isAbsolute(repository)) continue;
    const source = await realpath(repository).catch(nullIfMissingPath);
    if (source === null) {
      // Git also accepts an omitted .git suffix; wholly missing rows fail at checkout.
      if (await lstat(repository + ".git").catch(nullIfMissingPath))
        return null;
      continue;
    }
    // Only an ordinary worktree and its own .git directory share one boundary.
    const marker = await lstat(join(source, ".git")).catch(nullIfMissingPath);
    if (!marker?.isDirectory()) return null;
    const layout = await gitOutput(
      source,
      [
        "rev-parse",
        "--path-format=relative",
        "--show-toplevel",
        "--git-common-dir",
      ],
      signal,
      undefined,
      source,
      "utf8",
      process.cwd(),
    ).catch(() => null);
    signal?.throwIfAborted();
    if (layout !== "./\n.git" && layout !== "./\r\n.git") return null;
    roots.push(source);
  }
  return roots;
}

async function runCampaign(
  options: MultiscanOptions,
  tasks: MultiscanTask[],
  output: string,
  resolveResumePluginRoot: () => Promise<string>,
  documentRoots: () => Promise<DocumentRoots>,
): Promise<MultiscanResult> {
  const environment = options.environment ?? process.env;
  const ledger = join(output, "results.jsonl");
  const manifest = join(output, "manifest.json");
  const existing = await lstat(ledger, { bigint: true }).catch(
    undefinedIfMissingFile,
  );
  const saved = await lstat(manifest).catch(undefinedIfMissingFile);
  if (saved && !saved.isFile())
    throw new Error(`${manifest} must be a regular file.`);
  if (existing && !saved) {
    throw new Error(
      "Existing results.jsonl requires its campaign manifest. Restore the original manifest.json or start a new campaign in a separate --output-dir.",
    );
  }
  const checkoutRoot = await ensureOutputDirectory(join(output, "checkouts"));
  await ensureOutputDirectory(join(output, "artifacts"));
  const knowledgeByMode: MultiscanKnowledge = {};
  const sharedKnowledge = options.knowledgeBasePaths?.length
    ? readKnowledgeBaseSnapshot(
        options.knowledgeBasePaths,
        options.signal,
        documentRoots,
      )
    : undefined;
  for (const mode of new Set(tasks.map((task) => task.mode))) {
    try {
      const paths = options.scanOptionsByMode?.[mode]?.knowledgeBasePaths;
      const snapshot = await (sharedKnowledge ??
        (paths?.length
          ? readKnowledgeBaseSnapshot(paths, options.signal, documentRoots)
          : undefined));
      if (snapshot !== undefined) knowledgeByMode[mode] = { snapshot };
    } catch (error) {
      options.signal?.throwIfAborted();
      knowledgeByMode[mode] = { failure: { error } };
    }
  }
  const receipts = await openCampaignLedger(
    ledger,
    existing,
    tasks,
    options,
    knowledgeByMode,
  );
  const pending: {
    task: MultiscanTask;
    receipt: MultiscanReceipt | undefined;
    maxAttempt: number;
    rejectedAttempt: number | undefined;
  }[] = [];
  const restoreReport = async (
    scanDir: string,
    schemaPluginRoot: string,
    protectedRoot: string,
  ): Promise<void> => {
    try {
      // Configured historical archives may contain schemas without helper scripts.
      const [python, helperRoot] = await Promise.all([
        resolvePluginPythonCommand({
          configuredPath: options.config.pythonPath,
          environment: pluginHelperEnvironment(environment),
          protectedRoot,
          signal: options.signal,
        }),
        bundledPluginRoot(),
      ]);
      await execFile(
        executablePathForSpawn(python.executable),
        [
          "-I",
          "-X",
          "utf8",
          "-B",
          join(helperRoot, "scripts", "finalize_scan_contract.py"),
          "--scan-dir",
          scanDir,
          "--schema-dir",
          join(schemaPluginRoot, "schemas"),
          "--report-only",
        ],
        {
          env: python.environment,
          maxBuffer: Infinity,
          windowsHide: true,
          signal: options.signal,
        },
      );
      options.signal?.throwIfAborted();
    } catch (error) {
      if (options.signal?.aborted) options.signal.throwIfAborted();
      throw new Error(
        `Multiscan report recovery is required: ${errorMessage(error)}`,
      );
    }
  };
  const selectAttempt = (
    task: MultiscanTask,
    scanDir: string,
    receipt?: MultiscanReceipt,
  ): CampaignAttempt => ({
    options,
    task,
    scanDir,
    receipt,
    checkout: join(checkoutRoot, task.id),
    recoveryCheckout: join(
      output,
      "recovery-checkouts",
      task.id,
      basename(scanDir),
    ),
    knowledgeBaseSnapshot: knowledgeByMode[task.mode]?.snapshot,
  });
  let completed = 0;
  let policyFailed = false;
  const warnings: NonNullable<MultiscanResult["warnings"]> = [];
  const hasPolicy = Object.values(options.scanOptionsByMode ?? {}).some(
    (settings) => settings.failureSeverity !== undefined,
  );
  let untouched = 0;
  for (const task of tasks) {
    const history = receipts.get(task.id.toLowerCase());
    const saved = history?.scan;
    const receipt = saved && matchesTask(saved, task) ? saved : undefined;
    const work = {
      task,
      receipt,
      maxAttempt: history?.maxAttempt ?? 0,
      rejectedAttempt: receipt === undefined ? saved?.attempt : undefined,
    };
    if (
      receipt === undefined ||
      knowledgeByMode[task.mode]?.failure !== undefined
    ) {
      if (
        (!history || history.onlyBudgetDenials) &&
        options.recoverScan !== undefined
      ) {
        const root = join(output, "artifacts", task.id);
        const existing = await lstat(root).catch(undefinedIfMissingFile);
        const attempts = existing
          ? await readdir(await ensureOutputDirectory(root))
          : [];
        if (!attempts.some((name) => /^attempt-[1-9][0-9]*$/u.test(name))) {
          untouched += 1;
          continue;
        }
      }
      pending.push(work);
      continue;
    }
    const artifactRoot = await ensureOutputDirectory(
      join(output, "artifacts", task.id),
    );
    const attemptName = `attempt-${receipt.attempt}`;
    const artifactOutput = join(artifactRoot, attemptName);
    const selectedArtifactOutput = join(
      options.outputDir,
      "artifacts",
      task.id,
      attemptName,
    );
    const selectedOutputMatches =
      receipt.outputDir === artifactOutput ||
      receipt.outputDir === selectedArtifactOutput;
    if (selectedOutputMatches) {
      const schemaPluginRoot = await resolveResumePluginRoot();
      const loaded = await readCampaignContract(
        artifactOutput,
        schemaPluginRoot,
        options.signal,
      );
      if (
        isCompletedReceipt(receipt) &&
        loaded?.contract.manifest.scan.status !== "completed"
      ) {
        work.rejectedAttempt = receipt.attempt;
        pending.push(work);
        continue;
      }
      const canonicalArtifactOutput = await realpath(artifactOutput).catch(
        (error: NodeJS.ErrnoException) => {
          if (error.code === "ENOENT" || error.code === "ENOTDIR") {
            return undefined;
          }
          throw error;
        },
      );
      if (canonicalArtifactOutput === undefined) {
        pending.push(work);
        continue;
      }

      if (
        relative(
          join(output, "artifacts", task.id, attemptName),
          canonicalArtifactOutput,
        ) !== ""
      ) {
        throw new Error(
          "Multiscan recovery is required: saved artifacts are outside their expected campaign directory.",
        );
      }
      const emitWarnings = (messages: string[]) => {
        warnings.push({ repository: task.id, warnings: messages });
        for (const warning of messages) {
          notifyProgress(options, {
            repository: task.id,
            status: receipt.status,
            attempt: receipt.attempt,
            warning,
          });
        }
      };
      const resumed = await loadResumableScan(
        loaded,
        selectAttempt(task, artifactOutput, receipt),
        schemaPluginRoot,
        restoreReport,
        (warning) => emitWarnings([warning]),
      );
      if (resumed instanceof Error) {
        // A different scan occupies this attempt. It cannot be resumed as the original.
        work.rejectedAttempt = receipt.attempt;
      } else if (resumed !== undefined) {
        if (receipt.status !== "failed" && receipt.warnings?.length)
          emitWarnings(receipt.warnings);
        policyFailed ||=
          failsSeverityPolicy(
            resumed.findings,
            options.scanOptionsByMode?.[task.mode]?.failureSeverity,
          ) === true;
        const deferredCount =
          resumed.review["deferredCount"] ?? receipt.deferredCount;
        if (isSafeNonNegativeInteger(deferredCount) && deferredCount > 0) {
          notifyProgress(options, {
            repository: task.id,
            status: "completed",
            attempt: receipt.attempt,
            deferredCount,
          });
        }
        completed += 1;
        continue;
      }
    }
    pending.push(work);
  }
  const skipped = completed + untouched;
  let failed = 0;
  let deferred = 0;
  const summarize = (): MultiscanResult => ({
    total: tasks.length,
    completed,
    failed,
    skipped,
    ...(deferred ? { deferred } : {}),
    ...(untouched ? { unstarted: untouched } : {}),
    resultsPath: ledger,
    ...(warnings.length === 0 ? {} : { warnings }),
    ...(hasPolicy ? { policyFailed } : {}),
  });
  if (pending.length === 0) return summarize();

  const pool =
    options.maxTotalCostUsd === undefined
      ? undefined
      : new BatchCostPool(
          options.maxTotalCostUsd,
          pending.length * options.maxAttempts,
        );
  if (pool) {
    notify(() =>
      options.onBudget?.({
        repositories: pending.length,
        attempts: pending.length * options.maxAttempts,
        shareUsd: pool.share,
      }),
    );
  }
  let next = 0;
  let receiptTail = Promise.resolve();
  const worker = async (
    security: Pick<CodexSecurity, "run" | "close">,
  ): Promise<void> => {
    for (;;) {
      options.signal?.throwIfAborted();
      const work = pending[next++];
      if (work === undefined) return;
      const { task, receipt: previous } = work;
      const knowledge = knowledgeByMode[task.mode];
      const scanSettings = options.scanOptionsByMode?.[task.mode];
      const budget = batchScanBudget(pool?.share, {
        ...options,
        maxCostUsd: options.maxCostUsd ?? scanSettings?.maxCostUsd,
      });
      let operationId = previous?.operationId;
      let maxAttempt = work.maxAttempt;
      const nextAttempt = () => {
        if (maxAttempt === Number.MAX_SAFE_INTEGER)
          throw new AttemptNumberExhaustedError(
            `No more attempt numbers are available for ${task.id}. Start a separate campaign in a new --output-dir.`,
          );
        return ++maxAttempt;
      };
      let recoveryAttempt = previous?.attempt ?? 0;
      const artifactRoot = join(output, "artifacts", task.id);
      const recoveryRoot = join(output, "recovery-checkouts");
      const recoveryTaskRoot = join(recoveryRoot, task.id);
      if (options.recoverScan !== undefined) {
        await ensureOutputDirectory(artifactRoot);
        for (const name of await readdir(artifactRoot)) {
          const match = /^attempt-([1-9][0-9]*)$/u.exec(name);
          if (match && Number.isSafeInteger(Number(match[1]))) {
            maxAttempt = Math.max(maxAttempt, Number(match[1]));
            recoveryAttempt = Math.max(recoveryAttempt, Number(match[1]));
          }
        }
      }
      for (let retry = 0; retry < options.maxAttempts; retry += 1) {
        options.signal?.throwIfAborted();
        const reservation = pool?.tryReserve(budget.maxCostUsd);
        if (pool && !reservation) {
          // A denied retry still leaves a real failure from the prior attempt.
          if (retry > 0) failed += 1;
          else deferred += 1;
          break;
        }
        const recoverScan =
          retry === 0 && recoveryAttempt > 0 ? options.recoverScan : undefined;
        let attempt = recoverScan ? recoveryAttempt : nextAttempt();
        let scanDir = join(artifactRoot, `attempt-${attempt}`);
        let checkout: string | undefined;
        let protectedRoot = join(checkoutRoot, task.id);
        let attemptedResume = false;
        let failure: string | undefined;
        let failureOutcome: "failed" | "canceled" | undefined;
        let cleanupFailure: string | undefined;
        const runWarnings: string[] = [];
        let attemptPolicyFailed: boolean | undefined;
        let targetId: string | undefined;
        let scanId: string | undefined;
        let resolvedScope: string | undefined;
        let resolvedPaths: readonly string[] | undefined;
        let snapshotDigest: string | undefined;
        let cost: Readonly<ScanCost> | null = null;
        let measurement: Readonly<ScanUsageMeasurement> | null = null;
        let savedUsage: JsonObject | undefined;
        let deferredCount: number | undefined;
        const observers: Pick<ScanOptions, "onMeasurement" | "onTelemetry"> = {
          onMeasurement: (value) => {
            reservation?.record(value.cost);
            measurement = value;
            cost = value.cost;
          },
          onTelemetry: (event) => {
            operationId = event.operationId;
            if (event.outcome === "failed" || event.outcome === "canceled")
              failureOutcome = event.outcome;
          },
        };
        const onWarning = (warning: string) => {
          runWarnings.push(warning);
          notifyProgress(options, {
            repository: task.id,
            attempt,
            status: "started",
            warning,
          });
        };
        let threatModelPath: string | null | undefined;
        let exhaustedBudget = false;
        let requiresRecovery = false;
        let knowledgeBaseFailure = false;
        let checkoutOccupied = false;
        try {
          const maxCostUsd = reservation?.maxCostUsd ?? budget.maxCostUsd;
          await ensureOutputDirectory(artifactRoot);
          const notifyStarted = (limit: number | undefined) =>
            notifyProgress(options, {
              repository: task.id,
              attempt,
              status: "started",
              maxCostUsd: limit,
            });
          let result: BulkAttemptResult | undefined;
          if (recoverScan && work.rejectedAttempt !== attempt) {
            const existing = await lstat(scanDir).catch(undefinedIfMissingFile);
            if (existing !== undefined) {
              await ensureOutputDirectory(scanDir);
              const recorded =
                previous?.attempt === attempt ? previous : undefined;
              const selected = selectAttempt(task, scanDir, recorded);
              const normalCheckout = selected.checkout;
              const retainedCheckout = selected.recoveryCheckout;
              const retained = await lstat(retainedCheckout).catch(
                undefinedIfMissingFile,
              );
              if (retained !== undefined) protectedRoot = retainedCheckout;
              attemptedResume = true;
              if (knowledge?.failure !== undefined) {
                knowledgeBaseFailure = true;
                throw knowledge.failure.error;
              }
              const authority = await readRegisteredScanAuthority(
                scanDir,
                environment,
                options.signal,
              );
              const roots = await campaignCheckoutRoots(
                normalCheckout,
                retainedCheckout,
                authority !== undefined &&
                  resolve(authority.target_path) !== resolve(normalCheckout),
              );
              if (
                authority !== undefined &&
                registeredTaskMatches(authority, task.revision, roots) &&
                (recorded?.scanId === undefined ||
                  recorded.scanId === authority.id) &&
                matchesRegisteredRequest(authority, selected)
              ) {
                protectedRoot = authority.target_path;
                const loadRegistered = async () => {
                  const accepted = await loadRegisteredCampaignScan(
                    await readCampaignContract(
                      scanDir,
                      await resolveResumePluginRoot(),
                      options.signal,
                    ),
                    selected,
                  );
                  if (accepted instanceof Error) throw accepted;
                  if (accepted?.authority.id !== authority.id) return undefined;
                  const root = await verifiedCampaignCheckout(
                    accepted,
                    selected,
                  );
                  return root === undefined ? undefined : accepted;
                };
                if (
                  authority.status !== "complete" ||
                  (await loadRegistered()) !== undefined
                ) {
                  result = await recoverScan(scanDir, {
                    ...options,
                    scanId: authority.id,
                    onResume: notifyStarted,
                    pluginRoot:
                      options.config.pluginPath === undefined
                        ? undefined
                        : await resolveResumePluginRoot(),
                    ...(options.maxTotalCostUsd === undefined
                      ? {}
                      : { maxTotalCostShareUsd: maxCostUsd }),
                    knowledgeBaseSnapshot: knowledge?.snapshot,
                    ...observers,
                    onWarning,
                    ...(operationId === undefined
                      ? {}
                      : { telemetryContext: { operationId } }),
                  });
                  if (result !== undefined) {
                    if (!result.alreadyCompleted) {
                      cost = result.cost;
                      reservation?.record(cost);
                      savedUsage = result.usage;
                    }
                    const accepted = await loadRegistered();
                    if (
                      accepted !== undefined &&
                      (await campaignReport(scanDir))?.isFile()
                    ) {
                      result = { ...result, ...accepted.contract };
                    } else if (result.alreadyCompleted) {
                      result = undefined;
                    } else {
                      // Recovery consumed this attempt. Replacement
                      // work must obtain the next retry's budget reservation.
                      attemptedResume = false;
                      throw new Error(
                        "Recovered scan output could not be verified.",
                      );
                    }
                  }
                }
              }
              attemptedResume = result !== undefined;
            }
          }
          if (result === undefined) {
            if (recoverScan) {
              attempt = nextAttempt();
              scanDir = join(artifactRoot, `attempt-${attempt}`);
            }
            notifyStarted(maxCostUsd);
            if (options.recoverScan === undefined)
              await validateOutputDir(scanDir);
            if (knowledge?.failure !== undefined) {
              knowledgeBaseFailure = true;
              throw knowledge.failure.error;
            }
            const normalCheckout = join(checkoutRoot, task.id);
            if (options.recoverScan === undefined) {
              try {
                if (attempt === 1) {
                  await mkdir(normalCheckout, { mode: 0o700 });
                  checkout = normalCheckout;
                } else if (
                  await lstat(normalCheckout).catch(undefinedIfMissingFile)
                ) {
                  checkoutOccupied = true;
                }
              } catch (error) {
                if ((error as NodeJS.ErrnoException).code !== "EEXIST")
                  throw error;
                checkoutOccupied = true;
              }
              if (checkoutOccupied) {
                requiresRecovery = true;
                throw new Error(
                  `Bulk checkout is already occupied: ${normalCheckout}. Retry with --recover to use a fresh checkout, or inspect and move the retained checkout before an ordinary retry.`,
                );
              }
              // Recovery looks for attempt directories when no receipt survived.
              await ensureOutputDirectory(scanDir);
            }
            // Each new Git checkout has a distinct history identity. Recreating
            // it at a previously registered path would invalidate that binding.
            if (checkout === undefined) {
              const isolatedRoot = await ensureOutputDirectory(recoveryRoot);
              const taskRoot = await ensureOutputDirectory(
                join(isolatedRoot, task.id),
              );
              const attemptRoot = join(taskRoot, `attempt-${attempt}`);
              const isolatedCheckout = join(attemptRoot, task.id);
              await mkdir(scanDir, {
                mode: 0o700,
                recursive: options.recoverScan === undefined,
              });
              await mkdir(attemptRoot, { mode: 0o700 });
              await mkdir(isolatedCheckout, { mode: 0o700 });
              checkout = isolatedCheckout;
            }
            protectedRoot = checkout;
            // Claim the fresh checkout before Git or the scanner can fail.
            await claimCheckout(checkout, scanDir);
            await checkoutRevision(
              task,
              checkout,
              options.signal,
              options.githubHost,
            );
            const gitDir = join(checkout, ".git");
            if (
              relative(await realpath(gitDir), gitDir) !== "" ||
              !(await lstat(gitDir)).isDirectory()
            )
              throw new Error(
                "The campaign checkout must have a real Git directory.",
              );
            if (task.scope !== undefined) {
              const scoped = await realpath(join(checkout, task.scope));
              const outside = relative(await realpath(checkout), scoped);
              if (relativePathIsOutside(outside)) {
                throw new Error("Multiscan scope escapes its repository.");
              }
              resolvedScope = outside.split(sep).join("/") || ".";
            }
            operationId ??= randomUUID();
            result = await security.run(checkout, {
              ...campaignScanOptions(
                options,
                task,
                scanDir,
                checkout,
                knowledge?.snapshot,
              ),
              telemetryContext: { operationId },
              ...budget,
              maxCostUsd,
              ...observers,
              onWarning,
              ...(options.signal === undefined
                ? {}
                : { signal: options.signal }),
            });
          }
          threatModelPath = result.threatModelPath;
          const warnings = result.usage?.["warnings"];
          const partialPrice =
            result.usage?.["coverage"] === "partial" ||
            (Array.isArray(warnings) &&
              warnings.includes("cost_estimate_covers_earlier_usage"));
          cost = result.alreadyCompleted && partialPrice ? null : result.cost;
          if (!result.alreadyCompleted) reservation?.record(cost);
          savedUsage = result.usage;
          if (task.scope !== undefined)
            resolvedScope ??= result.manifest.scan.scope.includePaths[0];
          if (task.scope !== undefined || Array.isArray(scanSettings?.target))
            resolvedPaths = result.manifest.scan.scope.includePaths;
          targetId = result.manifest.scan.target.targetId;
          scanId = result.manifest.scan.id;
          snapshotDigest = result.manifest.scan.target.snapshotDigest;
          attemptPolicyFailed = failsSeverityPolicy(
            result.findings,
            scanSettings?.failureSeverity,
          );
          const count =
            result.review?.deferredCount ??
            result.manifest.scan.review?.deferredCount;
          if (isSafeNonNegativeInteger(count)) deferredCount = count;
          if (result.manifest.scan.status !== "completed")
            throw new Error(`Multiscan scan ${result.manifest.scan.status}.`);
        } catch (error) {
          // A redirected recovery directory invalidates the checkout binding for every retry.
          if (
            error instanceof AttemptNumberExhaustedError ||
            (options.recoverScan !== undefined &&
              error instanceof LinkedOutputDirectoryError &&
              (relative(error.path, recoveryRoot) === "" ||
                relative(error.path, recoveryTaskRoot) === ""))
          )
            throw error;
          // Recovery retains its resumable attempt and checkout; SDK telemetry records cancellation.
          if (options.signal?.aborted && options.recoverScan !== undefined)
            options.signal.throwIfAborted();
          failureOutcome ??= explicitlyCanceled(options.signal)
            ? "canceled"
            : "failed";
          if (error instanceof ScanCostLimitExceededError) {
            // The last measurement may cover every session but price less usage
            // than the estimate that stopped the scan.
            reservation?.record(error.cost);
            cost = error.costComplete ? error.cost : null;
            exhaustedBudget = true;
          }
          if (error instanceof OutputDirectoryNotEmptyError) {
            requiresRecovery = true;
            failure = `Bulk attempt directory is not empty: ${scanDir}. Inspect the preserved artifacts before running the same bulk-scan command with --recover.`;
          } else {
            failure = errorMessage(error);
          }
        } finally {
          if (options.recoverScan === undefined && checkout !== undefined) {
            cleanupFailure = await removeCheckout(checkout, scanDir);
          }
        }
        const reportedErrors = [failure, cleanupFailure].filter(
          (message): message is string => message !== undefined,
        );
        let reportedError =
          reportedErrors.length === 0 ? undefined : reportedErrors.join("; ");
        const status = failure !== undefined ? "failed" : "completed";
        if (
          threatModelPath === undefined &&
          !requiresRecovery &&
          (checkout !== undefined || attemptedResume)
        )
          threatModelPath = await readThreatModelPath(scanDir, {
            pythonPath: options.config.pythonPath,
            protectedRoot,
            signal: options.signal?.aborted ? undefined : options.signal,
          });
        const recoveryCheckout =
          options.recoverScan !== undefined && failure === undefined
            ? checkout
            : undefined;
        const receipt: MultiscanReceipt = {
          ...task,
          status,
          attempt,
          ...(operationId === undefined ? {} : { operationId }),
          outputDir: scanDir,
          ...(targetId === undefined ? {} : { targetId }),
          ...(scanId === undefined ? {} : { scanId }),
          ...(resolvedScope === undefined ? {} : { resolvedScope }),
          resolvedPaths,
          ...(snapshotDigest === undefined ? {} : { snapshotDigest }),
          ...(threatModelPath === null ? {} : { threatModelPath }),
          ...(measurement === null ? {} : { measurement }),
          ...(savedUsage === undefined ? {} : { usage: savedUsage }),
          deferredCount,
          outcome: failureOutcome ?? status,
          ...(reportedError === undefined ? {} : { error: reportedError }),
          ...(recoveryCheckout !== undefined
            ? { cleanupPending: "recovery-checkout" }
            : failure === undefined && cleanupFailure !== undefined
              ? {
                  cleanupPending:
                    checkout === join(checkoutRoot, task.id)
                      ? "checkout"
                      : "recovery-checkout",
                }
              : {}),
          ...(knowledgeBaseFailure ? { knowledgeBaseFailure: true } : {}),
          ...(checkoutOccupied ? { checkoutOccupied: true } : {}),
          ...(runWarnings.length === 0 ? {} : { warnings: runWarnings }),
          policyFailed: attemptPolicyFailed,
        };
        // Partial estimates count against the budget but only describe measured work.
        if (
          cost &&
          (receipt.measurement?.coverage ?? "complete") === "complete"
        )
          receipt.cost = cost;
        const receiptLine = `${JSON.stringify(receipt)}\n`;
        receiptTail = receiptTail.then(() =>
          withLedger(
            ledger,
            constants.O_WRONLY | constants.O_APPEND,
            async (file) => {
              await file.writeFile(receiptLine, "utf8");
              await file.sync();
            },
          ),
        );
        await receiptTail;
        options.signal?.throwIfAborted();
        if (recoveryCheckout !== undefined) {
          reportedError = await removeCheckout(recoveryCheckout, scanDir);
        }
        notifyProgress(options, {
          repository: task.id,
          attempt,
          status,
          ...(deferredCount ? { deferredCount } : {}),
          ...(reportedError === undefined ? {} : { error: reportedError }),
        });
        if (failure === undefined) {
          policyFailed ||= attemptPolicyFailed === true;
          if (runWarnings.length > 0) {
            warnings.push({ repository: task.id, warnings: runWarnings });
          }
          completed += 1;
          break;
        }
        if (exhaustedBudget || attemptedResume || requiresRecovery) {
          failed += 1;
          break;
        }
        if (retry === options.maxAttempts - 1) failed += 1;
      }
    }
  };
  const results = await Promise.allSettled(
    Array.from(
      { length: Math.min(options.workers, pending.length) },
      async () => {
        const security = options.createSecurity(options.config);
        try {
          await worker(security);
        } finally {
          await security.close();
        }
      },
    ),
  );
  const rejection = results.find((result) => result.status === "rejected");
  if (rejection?.status === "rejected") throw rejection.reason;
  return summarize();
}

function notifyProgress(
  options: MultiscanOptions,
  event: Parameters<NonNullable<MultiscanOptions["onProgress"]>>[0],
): void {
  notify(() => options.onProgress?.(event));
}

// A checkout path can be reused after cleanup. Its marker belongs to this
// directory identity and this scan attempt, including across process restarts.
async function checkoutMarker(
  checkout: string,
  scanDir: string,
): Promise<string> {
  const directory = await lstat(checkout, { bigint: true });
  if (!directory.isDirectory())
    throw new Error("The campaign checkout is no longer a directory.");
  return JSON.stringify([
    scanDir,
    String(directory.dev),
    String(directory.ino),
  ]);
}

async function claimCheckout(checkout: string, scanDir: string): Promise<void> {
  const marker = await checkoutMarker(checkout, scanDir);
  await mkdir(join(checkout, ".git"), { mode: 0o700 });
  await writeFile(join(checkout, CHECKOUT_MARKER), marker, {
    flag: "wx",
    mode: 0o600,
  });
}

async function ownsCheckout(
  checkout: string,
  scanDir: string,
  signal?: AbortSignal,
): Promise<boolean> {
  const marker = await lstat(join(checkout, CHECKOUT_MARKER)).catch(
    undefinedIfMissingFile,
  );
  if (!marker?.isFile()) return false;
  const expected = Buffer.from(await checkoutMarker(checkout, scanDir));
  return (
    marker.size === expected.length &&
    (
      await readScanFile(
        checkout,
        CHECKOUT_MARKER,
        "campaign checkout marker",
        signal,
      )
    ).equals(expected)
  );
}

async function removeCheckout(
  checkout: string,
  scanDir: string,
  signal?: AbortSignal,
): Promise<string | undefined> {
  try {
    if (await ownsCheckout(checkout, scanDir, signal)) {
      await rm(checkout, { recursive: true, force: true });
    }
  } catch (error) {
    return `Multiscan checkout cleanup failed: ${errorMessage(error)}`;
  }
}

async function ensureOutputDirectory(
  path: string,
  { privateGitMetadata = false }: { privateGitMetadata?: boolean } = {},
): Promise<string> {
  let metadata = await lstat(path, { bigint: true }).catch(
    undefinedIfMissingFile,
  );
  if (metadata === undefined) {
    await mkdir(path, { recursive: true, mode: 0o700 });
    metadata = await lstat(path, { bigint: true });
  }
  if (metadata.isSymbolicLink()) {
    throw new LinkedOutputDirectoryError(path);
  }
  if (!metadata.isDirectory()) {
    throw new Error("Multiscan output paths must be directories.");
  }
  const canonical = await realpath(path);
  const directory = await lstat(canonical, { bigint: true });
  if (!sameInode(directory, metadata)) {
    throw new Error("Multiscan output directories changed during preparation.");
  }
  if (process.platform === "win32") return canonical;
  const owner = process.geteuid?.();
  if (owner !== undefined && directory.uid !== BigInt(owner)) {
    throw new Error(
      "Multiscan output directories must be owned by the current user.",
    );
  }
  if ((directory.mode & 0o022n) !== 0n) {
    if (privateGitMetadata) await chmod(canonical, 0o700);
    else
      throw new Error(
        "Multiscan output directories must not be group- or world-writable.",
      );
  }
  return canonical;
}

async function canonicalCreationPath(path: string): Promise<string> {
  return join(await canonicalConfigPath(dirname(path)), basename(path));
}

async function canonicalPythonPath(path: string): Promise<string> {
  const requested = resolveTargetPath(path);
  for (let ancestor = requested; ; ancestor = dirname(ancestor)) {
    // Keep missing components (including "link/..") for pinned-tree lookup.
    const suffix = requested.slice(ancestor.length);
    const physical = await realpath(ancestor).catch(undefinedIfMissingFile);
    if (physical !== undefined) return physical + suffix;
    const metadata = await lstat(ancestor).catch(undefinedIfMissingFile);
    if (metadata?.isSymbolicLink())
      return canonicalPythonPath(
        resolveTargetPath(await readlink(ancestor), dirname(ancestor)) + suffix,
      );
    if (dirname(ancestor) === ancestor) return requested;
  }
}

async function withLedger<T>(
  path: string,
  flags: number,
  use: (file: FileHandle) => Promise<T>,
  selected?: BigIntStats,
): Promise<T> {
  selected ??= await lstat(path, { bigint: true }).catch(
    undefinedIfMissingFile,
  );
  const invalid = () =>
    new Error(`${path} must be a regular file with a single link.`);
  if (selected && (!selected.isFile() || selected.nlink !== 1n))
    throw invalid();
  const file = selected
    ? await open(path, flags | constants.O_NOFOLLOW | constants.O_NONBLOCK)
    : await open(path, "ax", 0o600);
  try {
    const opened = await file.stat({ bigint: true });
    if (
      !opened.isFile() ||
      opened.nlink !== 1n ||
      (selected && (opened.dev !== selected.dev || opened.ino !== selected.ino))
    )
      throw invalid();
    return await use(file);
  } finally {
    await file.close();
  }
}

async function acquireLock(output: string): Promise<() => Promise<void>> {
  const path = join(output, ".lock");
  const ownerPath = join(path, "owner.json");
  try {
    await mkdir(path, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    const existing = await inspectLock(path);
    if (!existing.stale) {
      throw new Error("A multiscan supervisor is already running.");
    }
    const stale = await recoverLock(output, path, existing.owner);
    try {
      return await acquireLock(output);
    } finally {
      await rm(stale, { recursive: true, force: true });
    }
  }
  // Windows file IDs can exceed JavaScript's safe integer range.
  const createdLock = await lstat(path, { bigint: true });
  const owner = `${JSON.stringify({
    pid: process.pid,
    ownerId: randomUUID(),
    hostname: hostname(),
    processStartedAt: performance.timeOrigin,
  })}\n`;
  try {
    await writeFile(ownerPath, owner, { flag: "wx", mode: 0o600 });
  } catch (error) {
    const currentLock = await lstat(path, { bigint: true }).catch(
      undefinedIfMissingFile,
    );
    if (
      currentLock?.dev === createdLock.dev &&
      currentLock.ino === createdLock.ino
    ) {
      await rmdir(path).catch((cleanup: NodeJS.ErrnoException) => {
        if (
          cleanup.code !== "ENOENT" &&
          cleanup.code !== "ENOTEMPTY" &&
          cleanup.code !== "EEXIST"
        ) {
          throw cleanup;
        }
      });
    }
    throw error;
  }

  let heartbeat = Promise.resolve();
  const timer = setInterval(() => {
    heartbeat = heartbeat
      .then(async () => {
        if ((await readFile(ownerPath, "utf8")) !== owner) return;
        const now = new Date();
        await utimes(ownerPath, now, now);
      })
      .catch(() => {});
  }, LOCK_HEARTBEAT_MS);
  timer.unref();

  return async () => {
    clearInterval(timer);
    await heartbeat;
    const current = await readFile(ownerPath, "utf8").catch(
      undefinedIfMissingFile,
    );
    if (current === owner) await rm(path, { recursive: true });
  };
}

async function inspectLock(
  path: string,
): Promise<{ owner: string | undefined; stale: boolean }> {
  const ownerPath = join(path, "owner.json");
  let owner: string;
  let modifiedAt: number;
  try {
    owner = await readFile(ownerPath, "utf8");
    modifiedAt = (await lstat(ownerPath)).mtimeMs;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    return {
      owner: undefined,
      stale: Date.now() - (await lstat(path)).mtimeMs > LOCK_LEASE_MS,
    };
  }

  let identity: {
    pid?: number;
    ownerId?: string;
    hostname?: string;
    processStartedAt?: number;
  };
  try {
    identity = (JSON.parse(owner) ?? {}) as typeof identity;
  } catch {
    return { owner, stale: Date.now() - modifiedAt > LOCK_LEASE_MS };
  }

  if (
    typeof identity.ownerId === "string" &&
    typeof identity.hostname === "string" &&
    typeof identity.processStartedAt === "number"
  ) {
    const sameProcess =
      identity.pid === process.pid &&
      identity.hostname === hostname() &&
      identity.processStartedAt === performance.timeOrigin;
    return {
      owner,
      stale: !sameProcess && Date.now() - modifiedAt > LOCK_LEASE_MS,
    };
  }

  if (
    identity.pid === undefined ||
    !Number.isSafeInteger(identity.pid) ||
    identity.pid < 1
  ) {
    return { owner, stale: Date.now() - modifiedAt > LOCK_LEASE_MS };
  }
  try {
    process.kill(identity.pid, 0);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ESRCH") {
      return { owner, stale: true };
    }
    if ((error as NodeJS.ErrnoException).code === "EPERM") {
      return { owner, stale: false };
    }
    throw error;
  }
  return {
    owner,
    stale:
      identity.pid === process.pid &&
      modifiedAt + 1_000 < performance.timeOrigin,
  };
}

async function recoverLock(
  output: string,
  path: string,
  expectedOwner: string | undefined,
): Promise<string> {
  const recoveryPath = join(path, ".recovering");
  let claim;
  try {
    claim = await open(recoveryPath, "wx", 0o600);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") {
      if (Date.now() - (await lstat(recoveryPath)).mtimeMs > LOCK_LEASE_MS) {
        await rm(recoveryPath, { force: true });
        return await recoverLock(output, path, expectedOwner);
      }
      throw new Error("A multiscan supervisor is already running.");
    }
    throw error;
  }
  await claim.close();

  let moved = false;
  try {
    const current = await inspectLock(path);
    if (
      current.owner !== expectedOwner ||
      (expectedOwner !== undefined && !current.stale)
    ) {
      throw new Error("A multiscan supervisor is already running.");
    }
    const stale = join(output, `.lock.stale-${randomUUID()}`);
    await rename(path, stale);
    moved = true;
    return stale;
  } finally {
    if (!moved) await rm(recoveryPath, { force: true });
  }
}

async function prepareManifest(
  path: string,
  tasks: MultiscanTask[],
  options: MultiscanOptions,
  knowledgeByMode: MultiscanKnowledge,
): Promise<(() => Promise<void>) | undefined> {
  const knowledgeDigests: Partial<Record<ScanMode, string | null>> =
    Object.fromEntries(
      Object.entries(knowledgeByMode).map(([mode, knowledge]) => [
        mode,
        knowledge.snapshot === undefined
          ? null
          : workflowDigest(knowledge.snapshot.documents),
      ]),
    );
  const manifest = {
    version: 2,
    tasks,
    scanPrompt: options.scanPrompt,
    validationPrompt: options.validationPrompt,
    postScanPrompt: options.postScanPrompt,
    maxCostUsd: options.maxCostUsd,
    // Failed modes cannot start scans; bind their inputs only after repair.
    ...(Object.keys(knowledgeDigests).length > 0
      ? { knowledgeBaseDigests: knowledgeDigests }
      : {}),
    ...(options.scanOptionsByMode === undefined &&
    Object.keys(options.config.codexOverrides ?? {}).length === 0 &&
    options.config.pluginPath === undefined &&
    options.config.pythonPath === undefined
      ? {}
      : {
          configurationDigest: workflowDigest({
            scanOptions: options.scanOptionsByMode,
            codex: options.config.codexOverrides,
            pluginPath: options.config.pluginPath,
            pythonPath: options.config.pythonPath,
          }),
        }),
  };
  const expected = `${JSON.stringify(manifest, null, 2)}\n`;
  const existing = await readFile(path, "utf8").catch(undefinedIfMissingFile);
  if (existing === undefined)
    return () => writeFile(path, expected, { flag: "wx", mode: 0o600 });
  if (existing === expected) return;
  const { knowledgeBaseDigests: savedDigests = {}, ...savedInputs } =
    JSON.parse(existing) as Record<string, unknown> & {
      knowledgeBaseDigests?: Partial<Record<ScanMode, string | null>>;
    };
  const { knowledgeBaseDigests: _, ...expectedInputs } = manifest;
  const mismatch = (): never => {
    throw new Error(
      "Multiscan manifest does not match existing output directory.",
    );
  };
  if (JSON.stringify(savedInputs) !== JSON.stringify(expectedInputs))
    mismatch();
  const boundDigests = { ...savedDigests };
  for (const mode of Object.keys({
    ...savedDigests,
    ...knowledgeDigests,
  }) as ScanMode[]) {
    const saved = savedDigests[mode];
    const current = knowledgeDigests[mode];
    if (
      saved === undefined ||
      current === undefined ||
      (saved !== null && current !== null && saved !== current)
    ) {
      mismatch();
    }
    boundDigests[mode] = saved ?? current;
  }
  // Preserve bound modes when their inputs are temporarily unavailable.
  if (Object.keys(boundDigests).length > 0)
    manifest.knowledgeBaseDigests = boundDigests;
  const bound = `${JSON.stringify(manifest, null, 2)}\n`;
  if (bound !== existing)
    return async () => {
      const temporary = `${path}.${randomUUID()}.tmp`;
      try {
        await writeFile(temporary, bound, { flag: "wx", mode: 0o600 });
        await rename(temporary, path);
      } finally {
        await rm(temporary, { force: true });
      }
    };
}

function recordReceipt(
  line: string,
  campaignIds: ReadonlyMap<string, string>,
  receipts: Map<string, MultiscanHistory>,
): void {
  const saved = JSON.parse(line);
  if (!isValidTaskId(saved?.id))
    throw new Error("Expected a receipt with a valid task id");
  const id = saved.id.toLowerCase();
  const taskId = campaignIds.get(id);
  if (taskId === undefined)
    throw new Error("Receipt task id is absent from the campaign manifest");
  saved.id = taskId;
  const previous = receipts.get(id);
  // Older versions wrote failed receipts when the budget denied dispatch.
  const denied =
    saved.status === "failed" &&
    saved.error === BATCH_COST_EXHAUSTED &&
    saved.operationId === previous?.scan?.operationId &&
    !saved.cost &&
    !saved.measurement;
  const legacyPreflightFailure =
    saved.attempt === 0 &&
    previous !== undefined &&
    previous.scan === undefined &&
    denied &&
    saved.policyFailed === undefined;
  if (
    !legacyPreflightFailure &&
    (!Number.isSafeInteger(saved.attempt) || saved.attempt < 1)
  )
    throw new Error("Expected a positive integer receipt attempt");
  saved.warnings = Array.isArray(saved.warnings)
    ? saved.warnings.filter((warning: unknown) => typeof warning === "string")
    : undefined;
  if (saved.status === "completed_with_incomplete_coverage") {
    saved.status = "completed";
    // Older receipts stored the coverage warning separately from run warnings.
    if (saved.warning && !saved.warnings?.includes(saved.warning))
      (saved.warnings ??= []).push(saved.warning);
  }
  if (saved.status !== "completed" && saved.status !== "failed")
    throw new Error("Expected a completed or failed receipt status");
  // The campaign may have been opened through a different parent alias.
  const suffix = join("artifacts", taskId, `attempt-${saved.attempt}`);
  if (
    typeof saved.outputDir !== "string" ||
    !isAbsolute(saved.outputDir) ||
    saved.outputDir.includes("\0") ||
    !saved.outputDir.endsWith(sep + suffix)
  )
    throw new Error("Expected outputDir to match the receipt task and attempt");
  if (
    saved.cleanupPending !== undefined &&
    saved.cleanupPending !== "checkout" &&
    saved.cleanupPending !== "recovery-checkout"
  )
    throw new Error(
      "Expected cleanupPending to be checkout or recovery-checkout",
    );
  for (const flag of [
    "knowledgeBaseFailure",
    "checkoutOccupied",
    "policyFailed",
  ]) {
    if (saved[flag] !== undefined && typeof saved[flag] !== "boolean")
      throw new Error(`Expected a boolean ${flag}`);
  }
  if (
    (saved.knowledgeBaseFailure || saved.checkoutOccupied) &&
    (saved.status !== "failed" || saved.policyFailed !== undefined)
  )
    throw new Error(
      "A pre-scan failure requires failed status and no policyFailed verdict",
    );
  for (const field of ["repository", "revision"]) {
    if (typeof saved[field] !== "string")
      throw new Error(`Expected a string receipt ${field}`);
  }
  if (saved.mode !== "standard" && saved.mode !== "deep")
    throw new Error("Expected a standard or deep receipt mode");
  for (const field of [
    "scope",
    "prompt",
    "targetId",
    "scanId",
    "operationId",
    "resolvedScope",
    "snapshotDigest",
    "error",
    "warning",
  ]) {
    if (saved[field] !== undefined && typeof saved[field] !== "string")
      throw new Error(`Expected a string receipt ${field}`);
  }
  if (
    saved.coverage !== undefined &&
    !["complete", "partial", "unknown"].includes(saved.coverage)
  )
    throw new Error("Expected complete, partial or unknown receipt coverage");
  if (legacyPreflightFailure) return;
  receipts.set(id, {
    onlyBudgetDenials: denied && (!previous || previous.onlyBudgetDenials),
    maxAttempt: Math.max(previous?.maxAttempt ?? 0, saved.attempt),
    // Pre-scan failures reserve an attempt but leave the last scan recoverable.
    scan:
      denied || saved.knowledgeBaseFailure || saved.checkoutOccupied
        ? previous?.scan
        : saved,
  });
}

async function openCampaignLedger(
  path: string,
  selected: BigIntStats | undefined,
  tasks: MultiscanTask[],
  options: MultiscanOptions,
  knowledgeByMode: MultiscanKnowledge,
): Promise<Map<string, MultiscanHistory>> {
  const saveManifest = await prepareManifest(
    join(dirname(path), "manifest.json"),
    tasks,
    options,
    knowledgeByMode,
  );
  const campaignIds = new Map(tasks.map(({ id }) => [id.toLowerCase(), id]));
  const contents = selected
    ? await withLedger(
        path,
        constants.O_RDONLY,
        (file) => file.readFile(),
        selected,
      )
    : Buffer.alloc(0);
  const end = contents.lastIndexOf(10) + 1;
  const lines = contents.subarray(0, end).toString("utf8").split("\n");
  const receipts = new Map<string, MultiscanHistory>();
  for (const [index, line] of lines.entries()) {
    if (!line) continue;
    try {
      recordReceipt(line, campaignIds, receipts);
    } catch (cause) {
      throw new Error(
        `${path}:${index + 1}: ${errorMessage(cause)}. Restore a complete ledger backup that includes every committed attempt, or start a separate campaign in a new --output-dir.`,
        { cause },
      );
    }
  }
  // Bind repaired inputs only once every committed receipt is valid. An
  // incompatible manifest must likewise leave the interrupted tail intact.
  await saveManifest?.();
  if (end < contents.length) {
    const partial = contents.subarray(end);
    if (options.recoverScan) {
      await writeFile(`${path}.interrupted-${randomUUID()}`, partial, {
        flag: "wx",
        mode: 0o600,
      });
    }
    await withLedger(
      path,
      constants.O_WRONLY,
      (file) => file.truncate(end),
      selected,
    );
  }
  return receipts;
}

function failsSeverityPolicy(
  findings: ScanResult["findings"],
  threshold: ScanSettings["failureSeverity"],
) {
  if (threshold === undefined) return;
  return findings.findings.some((finding) => meetsSeverity(finding, threshold));
}

function isCompletedReceipt(receipt: MultiscanReceipt): boolean {
  return (
    receipt.status === "completed" ||
    (receipt.status === "failed" &&
      receipt.error === "Multiscan repository coverage is incomplete.")
  );
}

function matchesTask(receipt: MultiscanReceipt, task: MultiscanTask): boolean {
  return (
    receipt.id === task.id &&
    receipt.repository === task.repository &&
    receipt.revision === task.revision &&
    receipt.mode === task.mode &&
    receipt.scope === task.scope &&
    receipt.prompt === task.prompt
  );
}

function campaignScanOptions(
  options: MultiscanOptions,
  task: MultiscanTask,
  scanDir: string,
  checkout: string,
  knowledgeBaseSnapshot?: KnowledgeBaseSnapshot,
): ScanOptions {
  const scanPrompt = [options.scanPrompt?.trim(), task.prompt]
    .filter(Boolean)
    .join("\n\n");
  const settings = options.scanOptionsByMode?.[task.mode];
  const excludePaths = normalizeExcludedPaths(settings?.excludePaths);
  return {
    ...settings,
    excludePaths: excludePaths.length ? excludePaths : undefined,
    knowledgeBaseSnapshot,
    ...(task.scope === undefined
      ? {}
      : { target: [resolve(checkout, task.scope)] }),
    ...(options.knowledgeBasePaths?.length
      ? { knowledgeBasePaths: options.knowledgeBasePaths }
      : {}),
    mode: task.mode,
    outputDir: scanDir,
    ...(scanPrompt ? { scanPrompt } : {}),
    ...(options.validationPrompt === undefined
      ? {}
      : { validationPrompt: options.validationPrompt }),
    ...(options.postScanPrompt === undefined
      ? {}
      : { postScanPrompt: options.postScanPrompt }),
    ...(options.maxCostUsd === undefined
      ? {}
      : { maxCostUsd: options.maxCostUsd }),
  };
}

function matchesRegisteredRequest(
  { recipe, target_path: checkout }: RegisteredScanAuthority,
  { options, task, scanDir, knowledgeBaseSnapshot, receipt }: CampaignAttempt,
): boolean {
  const operationId = receipt?.operationId;
  const saved = recipe["scanRequestDigest"];
  if (typeof saved !== "string") return false;
  const scan = campaignScanOptions(
    options,
    task,
    scanDir,
    checkout,
    knowledgeBaseSnapshot,
  );
  const matches = (settings: ScanOptions): boolean => {
    if (Array.isArray(settings.target)) {
      if (scanRequestDigest(options.config, settings, checkout) === saved)
        return true;
      // A legacy digest could collapse symlink/.. traversal. Confirm the
      // scope against the private registration before accepting that digest.
      const scope = recipe["target"];
      const paths =
        isRecord(scope) && scope["kind"] === "paths"
          ? scope["paths"]
          : undefined;
      const lexical = settings.target.map(
        (path) =>
          relative(checkout, resolve(checkout, path)).split(sep).join("/") ||
          ".",
      );
      if (
        !Array.isArray(paths) ||
        settings.target.some((path) => path.split(sep).includes("..")) ||
        lexical.length !== paths.length ||
        !lexical.every((path, index) => path === paths[index])
      )
        return false;
      if (scanRequestDigest(options.config, settings) === saved) return true;
      settings = { ...settings, target: lexical };
    }
    return (
      scanRequestDigest(options.config, settings) === saved ||
      (operationId !== undefined &&
        scanRequestDigest(options.config, settings, undefined, {
          operationId,
        }) === saved)
    );
  };
  if (matches(scan)) return true;
  // Match the original batch reservation after approved budget increases.
  const limit = recipe["scanRequestMaxCostUsd"] ?? recipe["maxCostUsd"];
  return (
    typeof limit === "number" &&
    recipe["ownerSuggestions"] === false &&
    (scan.maxCostUsd === undefined || limit <= scan.maxCostUsd) &&
    matches({
      ...scan,
      maxCostUsd: limit,
      skipFindingMatching: true,
      ownerSuggestions: false,
    })
  );
}

function registeredTaskMatches(
  authority: RegisteredScanAuthority,
  revision: string,
  targetRoots: readonly string[],
): boolean {
  return (
    authority.target_revision === revision &&
    targetRoots.some((root) => resolve(root) === resolve(authority.target_path))
  );
}

async function campaignCheckoutRoots(
  checkout: string,
  recoveryCheckout: string,
  validateRecoveryParents: boolean,
): Promise<string[]> {
  let useWindowsAliases = process.platform === "win32";
  if (useWindowsAliases) {
    // Validate lexical parents before canonicalization follows Windows aliases.
    for (const parent of [
      dirname(dirname(recoveryCheckout)),
      dirname(recoveryCheckout),
      recoveryCheckout,
    ]) {
      const metadata = await lstat(parent).catch(undefinedIfMissingFile);
      if (metadata === undefined) break;
      if (validateRecoveryParents) await ensureOutputDirectory(parent);
      else if (metadata.isSymbolicLink()) {
        // A sealed receipt belongs to its recorded checkout even if a parent
        // has since been redirected. Cleanup checks the parent separately.
        useWindowsAliases = false;
        break;
      }
    }
  }
  const retainedCheckout = useWindowsAliases
    ? await canonicalCreationPath(recoveryCheckout)
    : recoveryCheckout;
  // Existing registrations use the attempt root; new checkouts retain the task basename.
  return [
    checkout,
    retainedCheckout,
    join(retainedCheckout, basename(checkout)),
  ];
}

function readCampaignContract(
  path: string,
  pluginRoot: string,
  signal?: AbortSignal,
) {
  return loadContractWithScanDirectory(path, {
    validateRecoveryCoverage: true,
    pluginRoot,
    signal,
  }).catch((error: unknown) => {
    signal?.throwIfAborted();
    if (error instanceof ContractSchemaError) throw error;
    return undefined;
  });
}

type CampaignContract = Awaited<ReturnType<typeof readCampaignContract>>;

async function loadRegisteredCampaignScan(
  loaded: CampaignContract,
  attempt: CampaignAttempt,
) {
  if (loaded === undefined) return undefined;
  const { environment, signal } = attempt.options;
  const authority = await readRegisteredScanAuthority(
    loaded.scanDirectory,
    environment ?? process.env,
    signal,
  );
  if (authority === undefined) return undefined;
  if (authority.id !== loaded.contract.manifest.scan.id)
    return new ContractValidationError(
      `Scan artifacts do not match selected scan ${authority.id}.`,
    );
  if (
    authority.status !== "complete" ||
    !matchesRegisteredRequest(authority, attempt) ||
    authority.seal_manifest_digest !==
      `sha256:${validatedFileDigests.get(loaded.contract.manifest)!.get("scan-manifest.json")!}`
  )
    return undefined;
  return { contract: loaded.contract, authority };
}

function campaignReport(scanDir: string) {
  return lstat(join(scanDir, "report.md")).catch(undefinedIfMissingFile);
}

async function loadResumableScan(
  loaded: CampaignContract,
  attempt: CampaignAttempt,
  pluginRoot: string,
  restoreReport: (
    scanDir: string,
    schemaRoot: string,
    protectedRoot: string,
  ) => Promise<void>,
  onWarning: (warning: string) => void,
) {
  const { options, scanDir, receipt, checkout, recoveryCheckout } = attempt;
  const { signal, recoverScan } = options;
  const environment = options.environment ?? process.env;
  const accepted = await loadRegisteredCampaignScan(loaded, attempt);
  if (accepted instanceof Error) {
    // Registered report recovery must retain its selected-scan integrity error.
    // Otherwise invalid saved evidence starts a new scan at the original CSV target.
    if (
      recoverScan !== undefined &&
      (await campaignReport(scanDir)) === undefined
    )
      throw accepted;
    return accepted;
  }
  if (!accepted || !receipt || !isCompletedReceipt(receipt)) return undefined;
  const campaignRoot = dirname(dirname(dirname(scanDir)));
  let createdCheckout: string | undefined;
  const restorePaths = async (root: string, paths: readonly string[]) => {
    if (root !== checkout) {
      await ensureOutputDirectory(join(campaignRoot, "recovery-checkouts"));
      await ensureOutputDirectory(dirname(recoveryCheckout));
      await ensureOutputDirectory(dirname(root));
    }
    try {
      await mkdir(root, { mode: 0o700 });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      await ensureOutputDirectory(root);
      // Use private Git configuration and refs while repairing a retained checkout.
      const retained = await lstat(join(root, ".git")).catch(
        undefinedIfMissingFile,
      );
      const repairDirectory = retained
        ? await mkdtemp(join(dirname(root), ".repair-git-"))
        : undefined;
      try {
        await checkoutRevision(receipt, root, signal, options.githubHost, {
          paths,
          repairDirectory,
        });
      } finally {
        if (repairDirectory)
          await rm(repairDirectory, { recursive: true, force: true });
      }
      return;
    }
    createdCheckout = root;
    await claimCheckout(root, scanDir);
    await checkoutRevision(receipt, root, signal, options.githubHost);
  };
  try {
    const matchedRoot = await verifiedCampaignCheckout(
      accepted,
      attempt,
      restorePaths,
    );
    if (matchedRoot === undefined) return undefined;
    const reportSealed = await hasSealedReport(
      scanDir,
      accepted.contract.manifest,
      signal,
    );
    const reportMissing = (await campaignReport(scanDir)) === undefined;
    if (
      reportMissing &&
      receipt.scanId === undefined &&
      recoverScan === undefined
    )
      return undefined;
    if (!reportSealed) {
      const helperEnvironment = pluginHelperEnvironment(environment);
      const inherited = environmentValue(helperEnvironment, "PYTHON", true);
      const configuredPythonPath =
        options.config.pythonPath ?? inherited?.trim();
      // PATH discovery excludes campaign sources. Only an explicit executable
      // path can refer to an alias that needs restoring in the pinned checkout.
      if (configuredPythonPath && isPythonPathCandidate(configuredPythonPath)) {
        const paths = [configuredPythonPath];
        if (
          options.config.pythonPath === undefined &&
          inherited &&
          isExplicitPathWithTrailingWhitespace(inherited, process.platform)
        ) {
          paths.unshift(inherited);
        }
        for (const pythonPath of paths) {
          const candidate =
            expandHomeForLookup(pythonPath, helperEnvironment) +
            (process.platform === "win32" && extname(pythonPath) === ""
              ? ".exe"
              : "");
          if (!(await realpath(candidate).catch(undefinedIfMissingFile))) {
            const selected = await canonicalPythonPath(candidate);
            if (
              selected.startsWith(matchedRoot + sep) ||
              !relativePathIsOutside(relative(matchedRoot, selected))
            )
              await restorePaths(matchedRoot, [selected]);
          }
          if (pythonPath === configuredPythonPath) break;
          // Only a trusted, executable literal path takes precedence over
          // the trimmed interpreter alias when the report helper starts.
          const { protectedRoot } = await pluginPythonLookupRoots({
            protectedRoot: matchedRoot,
            signal,
          });
          if (
            await resolveTrustedExecutable(
              candidate,
              helperEnvironment,
              protectedRoot,
            )
          )
            break;
        }
      }
      await restoreReport(scanDir, pluginRoot, matchedRoot);
    }
    if (!(await campaignReport(scanDir))?.isFile()) return undefined;
    // The ledger can request cleanup only of the checkout bound to this scan.
    const cleanupKind =
      matchedRoot === checkout ? "checkout" : "recovery-checkout";
    if (
      createdCheckout === undefined &&
      receipt.status === "completed" &&
      receipt.cleanupPending === cleanupKind
    ) {
      const selected = matchedRoot;
      try {
        if (await lstat(selected).catch(undefinedIfMissingFile)) {
          if (cleanupKind === "recovery-checkout")
            await ensureOutputDirectory(dirname(dirname(selected)));
          const parent = await ensureOutputDirectory(dirname(selected));
          if (relative(parent, dirname(matchedRoot)) !== "")
            throw new Error("The registered checkout directory has moved.");
          const warning = await removeCheckout(selected, scanDir, signal);
          if (warning !== undefined) onWarning(warning);
        }
      } catch (error) {
        onWarning(`Multiscan checkout cleanup failed: ${errorMessage(error)}`);
      }
    }
    return accepted.contract;
  } finally {
    if (createdCheckout !== undefined) {
      const warning = await removeCheckout(createdCheckout, scanDir);
      if (warning !== undefined) onWarning(warning);
    }
  }
}

type RegisteredCampaignScan = Exclude<
  Awaited<ReturnType<typeof loadRegisteredCampaignScan>>,
  Error | undefined
>;

async function verifiedCampaignCheckout(
  { contract, authority }: RegisteredCampaignScan,
  {
    options,
    task,
    scanDir,
    checkout,
    recoveryCheckout,
    receipt,
  }: CampaignAttempt,
  restorePaths?: (root: string, paths: readonly string[]) => Promise<void>,
): Promise<string | undefined> {
  const { manifest, mode } = contract;
  const { target, scope, producer } = manifest.scan;
  const requestedTarget =
    task.scope === undefined
      ? options.scanOptionsByMode?.[task.mode]?.target
      : [task.scope];
  const requestedPaths: readonly string[] | undefined = Array.isArray(
    requestedTarget,
  )
    ? requestedTarget
    : undefined;
  const targetIdFor = (root: string) =>
    `target_sha256_${createHash("sha256").update(`local-workspace\0${root}`).digest("hex")}`;
  const targetRoots = await campaignCheckoutRoots(
    checkout,
    recoveryCheckout,
    requestedPaths !== undefined && target.targetId !== targetIdFor(checkout),
  );
  const matchedRoot = targetRoots.find(
    (root) => target.targetId === targetIdFor(root),
  );
  const expectedMode = expectedCoverageMode(
    requestedPaths === undefined
      ? { kind: "repository", paths: [] }
      : { kind: "paths", paths: [...requestedPaths] },
    task.mode,
  );
  if (
    manifest.scan.status !== "completed" ||
    (receipt?.scanId !== undefined && receipt.scanId !== manifest.scan.id) ||
    producer.name !== "codex-security-plugin" ||
    matchedRoot === undefined ||
    !registeredTaskMatches(authority, task.revision, [matchedRoot]) ||
    (receipt?.targetId !== undefined && receipt.targetId !== target.targetId) ||
    target.kind !== "git_revision" ||
    target.snapshotDigest !== undefined ||
    receipt?.snapshotDigest !== undefined ||
    target.displayName !== basename(matchedRoot) ||
    target.revision !== task.revision ||
    mode !== expectedMode ||
    !isDeepStrictEqual(
      scope.excludePaths,
      authority.recipe["excludePaths"] ?? [],
    )
  )
    return undefined;
  const sealedArtifacts = new Set(
    manifest.scan.artifacts.map(({ path }) => path),
  );
  if (
    !sealedArtifacts.has("findings.json") ||
    (manifest.scan.coverageRef !== undefined &&
      !sealedArtifacts.has(manifest.scan.coverageRef))
  )
    return undefined;
  let expectedPaths: readonly unknown[] = ["."];
  if (requestedPaths !== undefined) {
    const metadata = await lstat(matchedRoot).catch(undefinedIfMissingFile);
    if (
      metadata !== undefined &&
      (!metadata.isDirectory() ||
        relative(await realpath(matchedRoot), matchedRoot) !== "")
    )
      return undefined;
    const target = authority.recipe["target"];
    const cleanupKind =
      matchedRoot === checkout ? "checkout" : "recovery-checkout";
    if (
      target !== undefined &&
      (metadata === undefined ||
        restorePaths === undefined ||
        (receipt?.cleanupPending === cleanupKind &&
          (await ownsCheckout(matchedRoot, scanDir, options.signal).catch(
            () => false,
          ))))
    ) {
      // Cleanup may remove all or part of a completed checkout. Registration
      // preserves the canonical paths from the authenticated scan request.
      if (
        !isRecord(target) ||
        target["kind"] !== "paths" ||
        !Array.isArray(target["paths"])
      )
        return undefined;
      expectedPaths = target["paths"];
    } else {
      const paths =
        task.scope === undefined
          ? requestedPaths
          : [resolve(matchedRoot, task.scope)];
      if (metadata === undefined) {
        // Older registrations may need the pinned checkout to resolve a scope.
        if (restorePaths === undefined) return undefined;
        await restorePaths(matchedRoot, paths);
      }
      try {
        expectedPaths = (
          await normalizeTarget(matchedRoot, paths, options.signal)
        ).paths;
      } catch (error) {
        if (!(error instanceof InvalidTargetError)) throw error;
        if (restorePaths === undefined) return undefined;
        if (!error.message.startsWith("Path target does not exist:"))
          throw error;
        // An interrupted checkout can be missing individual tracked paths.
        await restorePaths(matchedRoot, paths);
        expectedPaths = (
          await normalizeTarget(matchedRoot, paths, options.signal)
        ).paths;
      }
    }
    if (
      (metadata !== undefined || target === undefined) &&
      receipt?.scope !== undefined &&
      receipt.resolvedScope === undefined &&
      receipt.resolvedPaths === undefined &&
      expectedPaths[0] !== posix.normalize(receipt.scope).replace(/\/+$/u, "")
    )
      return undefined;
  }
  const actualPaths = new Set(scope.includePaths);
  if (
    (receipt?.resolvedPaths !== undefined &&
      !isDeepStrictEqual(receipt.resolvedPaths, scope.includePaths)) ||
    actualPaths.size !== scope.includePaths.length ||
    actualPaths.size !== expectedPaths.length ||
    !expectedPaths.every(
      (path) => typeof path === "string" && actualPaths.has(path),
    ) ||
    (receipt?.resolvedScope !== undefined &&
      (expectedPaths.length !== 1 ||
        receipt.resolvedScope !== expectedPaths[0]))
  )
    return undefined;
  return matchedRoot;
}

function isValidTaskId(id: unknown): id is string {
  return (
    typeof id === "string" &&
    /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(id) &&
    !id.endsWith(".") &&
    !WINDOWS_DEVICE_PATH_NAME.test(id)
  );
}

function parseInventory(
  source: string,
  directory: string,
  defaultMode: ScanMode,
) {
  const { data: rows, errors } = Papa.parse<string[]>(source, {
    delimiter: ",",
    skipEmptyLines: "greedy",
  });
  if (errors.length > 0) {
    throw new Error(`Multiscan CSV could not be parsed: ${errors[0]!.message}`);
  }
  const headers = rows.shift()?.map((header) => header.trim());
  if (
    headers === undefined ||
    !["id", "repository", "revision"].every((name) => headers.includes(name)) ||
    new Set(headers).size !== headers.length
  ) {
    throw new Error(
      "Multiscan CSV requires id, repository, and revision columns.",
    );
  }
  if (rows.length === 0)
    throw new Error("Multiscan CSV must contain at least one repository.");
  const seen = new Set<string>();
  return rows.map((fields) => {
    if (fields.length !== headers.length) {
      throw new Error("Multiscan CSV rows must match their header columns.");
    }
    const get = (name: string): string =>
      fields[headers.indexOf(name)]?.trim() ?? "";
    const id = get("id");
    if (!isValidTaskId(id)) {
      throw new Error("Multiscan task IDs must be safe, unique path names.");
    }
    if (seen.has(id.toLowerCase()))
      throw new Error("Multiscan task IDs must be unique.");
    seen.add(id.toLowerCase());
    const revision = get("revision").toLowerCase();
    if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u.test(revision)) {
      throw new Error("Multiscan revisions must be full immutable Git SHAs.");
    }
    const mode = get("mode") || defaultMode;
    if (mode !== "standard" && mode !== "deep") {
      throw new Error("Multiscan mode must be standard or deep.");
    }
    const scope = get("scope");
    const prompt = get("prompt");
    if (
      scope &&
      (isAbsolute(scope) ||
        scope.includes("\\") ||
        scope.split("/").includes("..") ||
        (process.platform === "win32" && scope.includes(":")) ||
        scope.includes("\0"))
    ) {
      throw new Error("Multiscan scope must stay inside its repository.");
    }
    const repository = normalizeRepository(get("repository"), directory);
    return {
      id,
      repository,
      revision,
      mode: mode as ScanMode,
      ...(scope ? { scope } : {}),
      ...(prompt ? { prompt } : {}),
    };
  });
}

function normalizeRepository(repository: string, directory: string): string {
  if (!repository || repository.length > 4096 || repository.includes("\0")) {
    throw new Error(
      "Multiscan repositories must be safe local paths or Git URLs.",
    );
  }
  if (/^[^@\s/:]+@[^:\s/]+:.+$/u.test(repository)) return repository;
  if (!repository.includes("://")) {
    const path = resolveTargetPath(repository, directory);
    if (process.platform !== "win32") return path;
    try {
      return realpathSync.native(path);
    } catch {
      return path;
    }
  }
  let url: URL;
  try {
    url = new URL(repository);
  } catch {
    throw new Error("Multiscan repository URL is invalid.");
  }
  if (url.protocol !== "https:" && url.protocol !== "ssh:") {
    throw new Error("Multiscan repository URL protocol is unsupported.");
  }
  if (
    url.password ||
    (url.protocol === "https:" && url.username) ||
    url.search ||
    url.hash
  ) {
    throw new Error(
      "Repository URLs must not contain embedded credentials, query strings, or fragments.",
    );
  }
  return repository;
}

async function checkoutRevision(
  task: MultiscanTask,
  path: string,
  signal?: AbortSignal,
  githubHost?: string,
  restore?: { paths: readonly string[]; repairDirectory: string | undefined },
): Promise<void> {
  const environment = { ...process.env };
  for (const name of Object.keys(environment)) {
    if (UNSUPPORTED_GIT_ENVIRONMENT.has(name.toUpperCase()))
      delete environment[name];
  }
  environment["GIT_TERMINAL_PROMPT"] = "0";
  environment["GIT_LFS_SKIP_SMUDGE"] = "1";
  environment["GIT_DEFAULT_HASH"] =
    task.revision.length === 64 ? "sha256" : "sha1";
  const command = await resolveTrustedExecutable(
    "git",
    environment,
    restore ? [process.cwd(), path] : process.cwd(),
  );
  if (command === null) {
    throw new Error("Git is not available on a trusted PATH.");
  }
  const gitDirectory = join(path, ".git");
  const repairDirectory = restore?.repairDirectory;
  const gitOptions: string[] = [];
  const gitEnvironment = { ...command.environment };
  const gitOutput = async (
    args: string[],
    input?: string | Buffer,
  ): Promise<Buffer> => {
    // Use the resolved absolute path so Windows PATHEXT cannot prefer a
    // .bat/.cmd shim over the trusted executable selected above.
    const pending = execFile(
      command.executable,
      [
        "--no-replace-objects",
        "-c",
        "core.hooksPath=/dev/null",
        ...buildGitHubCredentialArgs(githubHost),
        "-C",
        path,
        ...gitOptions,
        ...args,
      ],
      {
        env: gitEnvironment,
        signal,
        maxBuffer: Infinity,
        encoding: "buffer",
      },
    );
    let inputError: Error | undefined;
    if (input !== undefined) {
      pending.child.stdin!.on("error", (error: Error) => {
        inputError = error;
      });
      pending.child.stdin!.end(input);
    }
    const output = await pending;
    if (inputError !== undefined) throw inputError;
    return output.stdout;
  };
  const git = async (...args: string[]): Promise<string> =>
    (await gitOutput(args)).toString("utf8").trim();
  const allowMissing = (error: unknown) => {
    if ((error as { code?: number }).code === 1) return undefined;
    throw error;
  };
  let retainedHead: string | undefined;
  if (repairDirectory) {
    const canonicalGit = await ensureOutputDirectory(gitDirectory, {
      privateGitMetadata: true,
    });
    const canonicalObjects = await ensureOutputDirectory(
      join(gitDirectory, "objects"),
      { privateGitMetadata: true },
    );
    for (const entry of await readdir(canonicalObjects)) {
      if (/^[0-9a-f]{2}$/.test(entry))
        await ensureOutputDirectory(join(canonicalObjects, entry), {
          privateGitMetadata: true,
        });
    }
    if (
      await lstat(join(canonicalObjects, "pack")).catch(undefinedIfMissingFile)
    )
      await ensureOutputDirectory(join(canonicalObjects, "pack"), {
        privateGitMetadata: true,
      });
    for (const entry of [
      "config",
      "config.worktree",
      "FETCH_HEAD",
      "shallow",
      "index",
      "logs",
      "logs/HEAD",
    ]) {
      const saved = await lstat(join(gitDirectory, entry)).catch(
        undefinedIfMissingFile,
      );
      if (
        saved?.isSymbolicLink() ||
        ((entry === "FETCH_HEAD" || entry === "logs/HEAD") &&
          saved !== undefined &&
          saved.nlink > 1)
      ) {
        throw new Error(
          "The retained campaign checkout has linked Git metadata write destinations.",
        );
      }
    }
    await ensureOutputDirectory(join(gitDirectory, "refs"), {
      privateGitMetadata: true,
    });
    const commonBinding = await readFile(
      join(gitDirectory, "commondir"),
      "utf8",
    ).catch(undefinedIfMissingFile);
    if (
      commonBinding !== undefined &&
      (await realpath(resolve(gitDirectory, commonBinding.trim()))) !==
        canonicalGit
    )
      throw new Error(
        "The retained campaign checkout has Git bindings outside its own directory.",
      );

    // Reading the ref needs neither a worktree checkout nor the retained filters.
    if (await lstat(join(canonicalGit, "HEAD")).catch(undefinedIfMissingFile)) {
      retainedHead = await git(
        "--git-dir",
        canonicalGit,
        "--work-tree",
        path,
        "rev-parse",
        "--verify",
        "--quiet",
        "HEAD",
      ).catch(allowMissing);
    }
    gitOptions.push("--git-dir", repairDirectory, "--work-tree", path);
    gitEnvironment["GIT_OBJECT_DIRECTORY"] = canonicalObjects;
    const configured = async (
      file: string,
      key: string,
      type: "bool" | "path",
    ): Promise<string | undefined> => {
      const value = await gitOutput([
        "config",
        "--null",
        "--no-includes",
        "--file",
        file,
        `--type=${type}`,
        "--get",
        key,
      ]).catch(allowMissing);
      return value?.subarray(0, -1).toString("utf8");
    };
    const local = join(canonicalGit, "config");
    const layers = [
      local,
      ...((await configured(local, "extensions.worktreeConfig", "bool")) ===
      "true"
        ? [join(canonicalGit, "config.worktree")]
        : []),
    ];
    await git("init", "--quiet", "--template=");
    for (const file of layers) {
      const worktree = await configured(file, "core.worktree", "path");
      if (
        worktree !== undefined &&
        (await realpath(
          isAbsolute(worktree) ? worktree : `${gitDirectory}${sep}${worktree}`,
        )) !== (await realpath(path))
      )
        throw new Error(
          "The retained campaign checkout has Git bindings outside its own directory.",
        );
      for (const key of ["core.ignorecase", "core.filemode", "core.symlinks"]) {
        const value = await configured(file, key, "bool");
        if (value !== undefined) await git("config", "--local", key, value);
      }
    }
    if (retainedHead)
      await writeFile(join(repairDirectory, "HEAD"), retainedHead + "\n");
    const shallow = await readFile(join(canonicalGit, "shallow")).catch(
      undefinedIfMissingFile,
    );
    if (shallow) await writeFile(join(repairDirectory, "shallow"), shallow);
  } else {
    await git("init", "--quiet");
  }
  let createdHead = false;
  try {
    if (repairDirectory) {
      // Git discovers the original directory before applying GIT_COMMON_DIR.
      // Reconstruct a missing pinned HEAD now and remove it if repair fails.
      const head = await open(join(gitDirectory, "HEAD"), "wx").catch(
        (error: unknown) => {
          if ((error as NodeJS.ErrnoException).code === "EEXIST")
            return undefined;
          throw error;
        },
      );
      if (head) {
        createdHead = true;
        try {
          await head.writeFile(task.revision + "\n");
        } finally {
          await head.close();
        }
      }
      // Keep conditional host configuration in the checkout's context while
      // private common metadata and an explicit index exclude retained config.
      gitOptions.push("--git-dir", gitDirectory);
      gitEnvironment["GIT_COMMON_DIR"] = repairDirectory;
      gitEnvironment["GIT_INDEX_FILE"] = join(repairDirectory, "index");
    }
    let locallyPinned = false;
    let incompleteObjects = false;
    if (restore) {
      try {
        await git(
          "rev-parse",
          "--verify",
          "--quiet",
          `${task.revision}^{commit}`,
        );
        const reachable = await git(
          "rev-list",
          "--objects",
          "--missing=print",
          "--no-walk",
          task.revision,
        );
        incompleteObjects = reachable
          .split("\n")
          .some((line) => line.startsWith("?"));
        locallyPinned = !incompleteObjects;
      } catch (error) {
        if ((error as { code?: number }).code !== 1) throw error;
      }
    }
    if (!locallyPinned) {
      await git(
        ...(incompleteObjects ? ["-c", "fetch.negotiationAlgorithm=noop"] : []),
        "fetch",
        "--quiet",
        "--no-tags",
        ...(!repairDirectory || incompleteObjects ? ["--depth=1"] : []),
        ...(repairDirectory ? ["--no-write-fetch-head"] : []),
        "--no-auto-gc",
        "--no-write-commit-graph",
        "--",
        task.repository,
        task.revision,
      );
      if (
        repairDirectory &&
        !incompleteObjects &&
        (await lstat(join(repairDirectory, "shallow")).catch(
          undefinedIfMissingFile,
        ))
      )
        await rename(
          join(repairDirectory, "shallow"),
          join(gitDirectory, "shallow"),
        );
    }
    if (
      repairDirectory &&
      !(await lstat(join(path, ".git", "index")).catch(undefinedIfMissingFile))
    ) {
      // Rebuild the lost index without restoring unrelated deleted worktree files.
      gitEnvironment["GIT_INDEX_FILE"] = join(gitDirectory, "index");
      await git("read-tree", retainedHead || task.revision);
      gitEnvironment["GIT_INDEX_FILE"] = join(repairDirectory, "index");
    }
    if (!restore) {
      await git("checkout", "--quiet", "--detach", task.revision);
    } else {
      if (!retainedHead)
        await git(
          ...(repairDirectory ? ["--git-dir", repairDirectory] : []),
          "update-ref",
          "--no-deref",
          "HEAD",
          task.revision,
        );
      // A full pinned index in the private (or freshly initialized) Git directory
      // inventories selected paths even when the retained index omits them.
      await git("read-tree", "--no-sparse-checkout", task.revision);
      const ignoreCase =
        (await git("config", "--bool", "core.ignorecase").catch(
          allowMissing,
        )) === "true";
      const symlinks =
        (await git("config", "--bool", "core.symlinks").catch(allowMissing)) !==
        "false";
      const pathAliases = new Map<string, Promise<boolean>>();
      const sameFilesystemPath = (tracked: string, requested: string) => {
        const key = JSON.stringify([tracked, requested]);
        let result = pathAliases.get(key);
        if (result === undefined) {
          result = retainedPathAliases(path, tracked, requested, ignoreCase);
          pathAliases.set(key, result);
        }
        return result;
      };
      const tree = await gitOutput(["ls-tree", "-r", "-z", task.revision]);
      const linkNames: string[] = [];
      for (const row of tree.toString("latin1").split("\0")) {
        if (!symlinks || !row.startsWith("120000 ")) continue;
        const bytes = Buffer.from(row.slice(row.indexOf("\t") + 1), "latin1");
        if (isUtf8(bytes)) linkNames.push(bytes.toString());
      }
      const findLink = retainedNameLookup(
        linkNames,
        ignoreCase,
        sameFilesystemPath,
      );
      const aliases = new Set<string>();
      const requiredDirectories = new Set<string>();
      const canonicalTrackedPath = async (
        requested: string,
        visited: Set<string>,
      ): Promise<string> => {
        // Resolve the directory before each POSIX "..", including a tracked link
        // that is currently missing. Only then is it safe to compare Git paths.
        const parts = requested.split(sep);
        const parent = parts.lastIndexOf("..");
        if (sep === "/" && parent !== -1) {
          const directory = await canonicalTrackedPath(
            parts.slice(0, parent).join(sep) || sep,
            visited,
          );
          // Looking up "." requires a directory even on systems where realpath
          // collapses "file/..". Reject an obstruction before Git restores paths.
          const entry = await lstat(`${directory}${sep}.`).catch(
            undefinedIfMissingFile,
          );
          if (
            entry === undefined &&
            !relativePathIsOutside(relative(path, directory))
          )
            requiredDirectories.add(directory);
          return canonicalTrackedPath(
            join(dirname(directory), ...parts.slice(parent + 1)),
            visited,
          );
        }
        for (let ancestor = requested; ; ancestor = dirname(ancestor)) {
          const canonical = await realpath(ancestor).catch(
            undefinedIfMissingFile,
          );
          if (canonical !== undefined) {
            if (ancestor === requested) return canonical;
            const candidate = resolve(canonical, relative(ancestor, requested));
            // A live directory link may lead to another missing tracked link.
            return canonical === ancestor
              ? candidate
              : canonicalTrackedPath(candidate, visited);
          }
          const requestedName = relative(path, ancestor).split(sep).join("/");
          const name = await findLink(requestedName);
          if (name !== undefined) {
            if (visited.has(name))
              throw new Error(
                "Symbolic link cycle in retained checkout target.",
              );
            aliases.add(name);
            const target = (
              await gitOutput(["show", `${task.revision}:${name}`])
            ).toString("utf8");
            const directory = await canonicalTrackedPath(
              resolveTargetPath(target, join(path, dirname(name))),
              new Set(visited).add(name),
            );
            // A later component can traverse the same link again.
            return ancestor === requested
              ? directory
              : canonicalTrackedPath(
                  directory + requested.slice(ancestor.length),
                  visited,
                );
          }
          if (dirname(ancestor) === ancestor)
            return canonicalCreationPath(requested);
        }
      };
      const selectedPaths = new Set<string>();
      for (const requested of restore.paths) {
        const selected = relative(
          path,
          await canonicalTrackedPath(
            resolveRepositoryPath(requested, path),
            new Set(),
          ),
        );
        if (!relativePathIsOutside(selected))
          selectedPaths.add(selected.split(sep).join("/") || ".");
      }
      const restoreAll = selectedPaths.has(".");
      const findScope = retainedNameLookup(
        [...selectedPaths, ...aliases],
        ignoreCase,
        (selected, tracked) => sameFilesystemPath(tracked, selected),
      );
      const selectedForRestore = async (name: Buffer) => {
        if (restoreAll) return true;
        for (
          let end = name.length;
          end !== -1;
          end = name.lastIndexOf(47, end - 1)
        ) {
          const prefix = name.subarray(0, end);
          // A raw Git name can fall within a selected directory. Compare only
          // prefixes representable by the UTF-8 scope in the campaign request.
          if (
            isUtf8(prefix) &&
            (await findScope(prefix.toString())) !== undefined
          )
            return true;
        }
        return false;
      };
      const deletedPaths = await gitOutput(["ls-files", "--deleted", "-z"]);
      const selectedDeleted: Buffer[] = [];
      let start = 0;
      for (
        let end = deletedPaths.indexOf(0);
        end !== -1;
        end = deletedPaths.indexOf(0, start)
      ) {
        const name = deletedPaths.subarray(start, end);
        if (
          (await selectedForRestore(name)) &&
          (await canRestoreDeletedPath(path, name))
        )
          selectedDeleted.push(deletedPaths.subarray(start, end + 1));
        start = end + 1;
      }
      const deleted = Buffer.concat(selectedDeleted);
      if (deleted.length !== 0) {
        await gitOutput(
          [
            "--literal-pathspecs",
            "restore",
            `--source=${task.revision}`,
            "--worktree",
            "--pathspec-from-file=-",
            "--pathspec-file-nul",
          ],
          deleted,
        );
      }
      for (const directory of requiredDirectories)
        await mkdir(directory, { recursive: true });
    }
    if (
      (
        await git(
          ...(repairDirectory ? ["--git-dir", repairDirectory] : []),
          "rev-parse",
          "HEAD",
        )
      ).toLowerCase() !== (retainedHead || task.revision)
    ) {
      throw new Error("Git checkout revision did not match the pinned SHA.");
    }
    if (repairDirectory && !retainedHead) {
      // Replace the reconstructed HEAD only after the worktree is ready.
      await rename(join(repairDirectory, "HEAD"), join(gitDirectory, "HEAD"));
    }
  } catch (error) {
    if (createdHead) await rm(join(gitDirectory, "HEAD"), { force: true });
    throw error;
  }
}

function retainedNameLookup(
  names: readonly string[],
  ignoreCase: boolean,
  samePath: (candidate: string, requested: string) => Promise<boolean>,
) {
  const spelling = (name: string) => (ignoreCase ? name.toLowerCase() : name);
  const index = Map.groupBy(names, (name) => spelling(name).normalize("NFC"));
  return async (requested: string) => {
    const key = spelling(requested);
    const candidates = index.get(key.normalize("NFC"));
    if (!candidates) return undefined;
    const exact = candidates.find((candidate) => spelling(candidate) === key);
    if (exact !== undefined) return exact;
    for (const candidate of candidates)
      if (await samePath(candidate, requested)) return candidate;
    return undefined;
  };
}

async function retainedPathAliases(
  root: string,
  tracked: string,
  requested: string,
  ignoreCase: boolean,
): Promise<boolean> {
  if (
    [tracked, requested].some((name) =>
      relativePathIsOutside(relative(root, resolve(root, name))),
    )
  )
    return false;
  const names = tracked.split("/");
  const aliases = requested.split("/");
  if (names.length !== aliases.length) return false;
  let parent = root;
  let missingParent = false;
  for (let index = 0; index < names.length; index++) {
    const name = names[index]!;
    const alias = aliases[index]!;
    const left = ignoreCase ? name.toLowerCase() : name;
    const right = ignoreCase ? alias.toLowerCase() : alias;
    if (left !== right) {
      // Normalization only finds a candidate. The actual filename pair must
      // refer to one inode on the filesystem where Git will restore it.
      if (left.normalize("NFC") !== right.normalize("NFC")) return false;
      const originalPath = join(root, ...names.slice(0, index + 1));
      const alternativePath = join(root, ...aliases.slice(0, index + 1));
      const original = await lstat(originalPath, { bigint: true }).catch(
        undefinedIfMissingFile,
      );
      const alternative = await lstat(alternativePath, { bigint: true }).catch(
        undefinedIfMissingFile,
      );
      if (original !== undefined || alternative !== undefined) {
        if (
          original === undefined ||
          alternative === undefined ||
          !sameInode(original, alternative)
        )
          return false;
      }
      if (original?.isDirectory() && alternative?.isDirectory()) {
        // Existing directories establish the spelling without requiring write
        // permission in their parent. Distinct mountpoints remain distinct.
        if (
          (await realpath(originalPath)) !== (await realpath(alternativePath))
        )
          return false;
      } else {
        const probe = await mkdtemp(join(parent, ".repair-name-"));
        try {
          await writeFile(join(probe, name), "", { flag: "wx" });
          const original = await lstat(join(probe, name), { bigint: true });
          const alternative = await lstat(join(probe, alias), {
            bigint: true,
          }).catch(undefinedIfMissingFile);
          if (alternative === undefined || !sameInode(original, alternative))
            return false;
        } finally {
          await rm(probe, { recursive: true, force: true });
        }
      }
    }
    if (!missingParent && index < names.length - 1) {
      const child = join(parent, name);
      const entry = await lstat(child).catch(undefinedIfMissingFile);
      if (entry === undefined) missingParent = true;
      else if (!entry.isDirectory()) return false;
      else parent = child;
    }
  }
  return true;
}

// Git names are raw bytes. Restore missing entries only through real directories.
async function canRestoreDeletedPath(
  root: string,
  name: Buffer,
): Promise<boolean> {
  const prefix = Buffer.from(root + sep);
  for (let end = name.length; end !== -1; end = name.lastIndexOf(47, end - 1)) {
    const candidate = Buffer.concat([prefix, name.subarray(0, end)]);
    try {
      const entry = await lstat(candidate);
      if (end === name.length || !entry.isDirectory()) return false;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOTDIR") return false;
      undefinedIfMissingFile(error as NodeJS.ErrnoException);
    }
  }
  return true;
}

export function buildGitHubCredentialArgs(host: string | undefined): string[] {
  if (host === undefined) return [];
  let url: URL;
  try {
    url = new URL(`https://${host}`);
  } catch {
    throw new Error("GitHub credential host is invalid.");
  }
  if (
    url.host !== host.toLowerCase() ||
    url.pathname !== "/" ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  ) {
    throw new Error("GitHub credential host is invalid.");
  }
  const key = `credential.${url.origin}.helper`;
  return ["-c", `${key}=`, "-c", `${key}=!gh auth git-credential`];
}

function undefinedIfMissingFile(error: NodeJS.ErrnoException): undefined {
  if (error.code !== "ENOENT") throw error;
  return undefined;
}
