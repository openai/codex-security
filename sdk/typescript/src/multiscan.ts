import {
  isNonEmptyString,
  isSafeNonNegativeInteger,
  notify,
  parseJson,
} from "./value.js";
import { isUtf8 } from "node:buffer";
import { execFile as execFileCallback } from "node:child_process";
import { randomUUID } from "node:crypto";
import { type BigIntStats, constants, realpathSync } from "node:fs";
import {
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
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
  posix,
  relative,
  dirname,
  isAbsolute,
  join,
  resolve,
  sep,
} from "node:path";
import { isDeepStrictEqual, promisify } from "node:util";
import Papa from "papaparse";
import { z } from "zod";
import type { CodexSecurity, ScanOptions } from "./api.js";
import { environmentEntry } from "./auth.js";
import type { CodexSecurityConfig, JsonObject } from "./config.js";
import {
  awsCredentialKeys,
  githubTokenKeys,
  localToolEnvironment,
} from "./multi-pass/environment.js";
import {
  ContractSchemaError,
  expectedCoverageMode,
  type LoadedContract,
  loadContractWithScanDirectory,
  validatedFileDigests,
  readScanFile,
  sha256Text,
} from "./contract.js";
import type { ScanCost, ScanUsageMeasurement } from "./cost.js";
import { asRecord, isArray, isRecord } from "./record.js";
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
  errorMessage,
  ScanCostLimitExceededError,
} from "./errors.js";
import {
  readKnowledgeBaseSnapshot,
  type KnowledgeBaseSnapshot,
} from "./knowledge-base.js";
import { localFetchProtectionRoots } from "./local-git-metadata.js";
import { type DocumentRoots, resolveScanPrompts } from "./prompt-files.js";
import { readUtf8File } from "./utf8.js";
import {
  canonicalConfigPath,
  acquireSqliteExecutionLock,
  requirePrivateOutputDirectory,
  requireOutputOutsideRepositories,
  requireSecureOutputAncestry,
  resolvePluginPath,
  resolveScanOutputPath,
  validateOutputDir,
} from "./runtime.js";
import {
  abortable,
  DiffTarget,
  gitOutput,
  normalizeExcludedPaths,
  nullIfMissingFile,
  nullIfMissingPath,
  unavailableGitMarkerPath,
  UNSUPPORTED_GIT_ENVIRONMENT,
  resolveTargetPath,
  type ScanMode,
  isPathTarget,
} from "./targets.js";
import {
  atOrAboveSeverity,
  type ScanPromptSettings,
  type ScanSettings,
  ScanSettingsSchema,
} from "./scan-settings.js";
import { workflowDigest, scanRequestDigest } from "./finding-workflow.js";
import type { ScanResult } from "./result.js";
import {
  readRegisteredScanAuthority,
  registeredScanLookup,
  type RegisteredScanAuthority,
} from "./saved-scan-bootstrap.js";
import { explicitlyCanceled } from "./scan-executor.js";
import {
  isWithin,
  resolveTrustedExecutable,
  withProtectedExecutableRoots,
} from "./trusted-executable.js";

const scanMode = ScanSettingsSchema.shape.mode.unwrap();
const knowledgeDigestsSchema = z.record(scanMode, z.string().nullish());
const execFile = promisify(execFileCallback);
const CHECKOUT_MARKER = ".git/codex-security-campaign-attempt";
const LOCK_LEASE_MS = 30_000;
const LOCK_HEARTBEAT_MS = 5_000;
const LOCK_BUSY_MESSAGE = "A multiscan supervisor is already running.";
const WINDOWS_DEVICE_PATH_NAME =
  /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iu;

class AttemptNumberExhaustedError extends Error {}
class AttemptDeferred extends Error {}

type MultiscanTask = ReturnType<typeof parseInventory>[number];

interface MultiscanReceipt extends MultiscanTask, AttemptDetails {
  status: "completed" | "failed";
  attempt: number;
  operationId?: string;
  outputDir: string;
  threatModelPath?: string;
  cost?: ScanCost;
  error?: string;
  cleanupPending?: "checkout" | "recovery-checkout";
}

interface AttemptDetails {
  targetId?: string;
  snapshotDigest?: string;
  resolvedScope?: string;
  scanId?: string;
  resolvedPaths?: readonly string[];
  measurement?: Readonly<ScanUsageMeasurement>;
  usage?: JsonObject;
  deferredCount?: number;
  outcome?: "completed" | "failed" | "canceled";
  warnings?: string[];
  policyFailed?: boolean;
  knowledgeBaseFailure?: true;
  checkoutOccupied?: true;
}

// Replay needs only the evidence used to check saved artifacts. Policy is
// recomputed from sealed findings, and prices belong to the original attempt.
type SavedAttempt = Extract<ReturnType<typeof historyEntry>, { kind: "scan" }>;

interface MultiscanHistory {
  onlyBudgetDenials: boolean;
  maxAttempt: number;
  scan?: SavedAttempt;
}

interface CampaignAttempt {
  options: MultiscanOptions;
  task: MultiscanTask;
  scanDir: string;
  checkout: string;
  recoveryCheckout: string;
  receipt?: SavedAttempt;
  knowledgeBaseSnapshot?: KnowledgeBaseSnapshot;
}

type MultiscanKnowledge = Partial<
  Record<
    ScanMode,
    | { snapshot: KnowledgeBaseSnapshot; failure?: never }
    | { snapshot?: never; failure: { error: unknown } }
  >
>;

interface RecoveryResult {
  cost: ScanResult["cost"];
  usage?: JsonObject;
  alreadyCompleted?: boolean;
  threatModelPath?: ScanResult["threatModelPath"];
}

type BulkAttemptResult = RecoveryResult &
  Pick<ScanResult, "manifest" | "findings"> &
  Partial<Pick<ScanResult, "review">>;

export interface MultiscanOptions extends ScanPromptSettings {
  inputPath: string;
  /** @internal Use the approved rows directly for the first interactive scan. */
  inventory?: string;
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
        startResume(settings: ScanSettings): ReturnType<typeof batchScanBudget>;
        pluginRoot?: string;
        knowledgeBaseSnapshot?: KnowledgeBaseSnapshot;
        /** @internal Preserve correlation when the resumed SDK has no saved binding. */
        telemetryContext?: { operationId: string; parentAttemptId?: string };
      },
  ): Promise<RecoveryResult | undefined>;
  maxCostUsd?: number;
  maxTotalCostUsd?: number;
  // Prompts are shared across modes and prepared from the top-level options.
  scanOptionsByMode?: Partial<
    Record<ScanMode, Omit<ScanSettings, keyof ScanPromptSettings>>
  >;
  config: CodexSecurityConfig;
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
    options.inventory ?? (await readUtf8File(options.inputPath)),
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
  const localSources = [
    ...new Set(tasks.map((task) => task.repository).filter(isAbsolute)),
  ];
  // Direct input paths need no source discovery. Prompts and knowledge share the result.
  let pendingRoots: Promise<DocumentRoots> | undefined;
  const documentRoots = () =>
    (pendingRoots ??= bulkDocumentRoots(localSources, options.signal));
  const sourceRoots = (
    await Promise.all(
      localSources.map((source) =>
        localFetchProtectionRoots(source, options.signal),
      ),
    )
  ).flat();
  const executableRoots = (output: string) => [
    ...sourceRoots,
    join(output, "checkouts"),
    join(output, "recovery-checkouts"),
  ];
  const protectedSources = await Promise.all(
    sourceRoots.map(async (root) => {
      const path = root.toString();
      // Git may traverse a symlink before ".." in a raw metadata pointer.
      if (!path.split(sep).includes("..")) return path;
      try {
        return await abortable(() => realpath(root), options.signal);
      } catch (error) {
        options.signal?.throwIfAborted();
        if (!unavailableGitMarkerPath(error, "outermost")) throw error;
        // Keep the requested path protected. Checkout reports failures per row.
        return path;
      }
    }),
  );
  const requestedOutput = await resolveScanOutputPath(
    options.outputDir,
    (link) => requireOutputOutsideRepositories(protectedSources, link),
  );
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
  };
  if (options.scanOptionsByMode)
    resolvedOptions.scanOptionsByMode = Object.fromEntries(
      Object.entries(options.scanOptionsByMode).map(([mode, settings]) => [
        mode,
        { ...settings, ...prompts },
      ]),
    );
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
      nullIfMissingFile,
    );
    if (!manifest?.isFile())
      throw new Error("Bulk recovery requires an existing campaign manifest.");
  }
  // A campaign can contain local sources alongside its managed files. Check
  // each path the supervisor creates or cleans up before taking either lock.
  const existing = await ensureOutputDirectory(requestedOutput, false).catch(
    nullIfMissingFile,
  );
  const destination =
    existing ?? (await validateOutputDir(requestedOutput, true))!;
  for (const root of new Set([requestedOutput, destination])) {
    for (const name of [
      ".supervisor",
      ".lock",
      "manifest.json",
      "results.jsonl",
      "artifacts",
      "checkouts",
      "recovery-checkouts",
    ]) {
      requireOutputOutsideRepositories(protectedSources, join(root, name));
    }
  }
  const output = existing ?? (await ensureOutputDirectory(destination));
  if (process.platform !== "win32") await requireSecureOutputAncestry(output);
  const unlock = await acquireLock(output);
  let pluginWorkspace: string | undefined;
  let pluginRoot: Promise<string> | undefined;
  const resumePluginRoot = (): Promise<string> =>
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
          resumePluginRoot,
          documentRoots,
        ),
    );
    return (await realpath(requestedOutput).catch(() => undefined)) === output
      ? { ...result, resultsPath: join(requestedOutput, "results.jsonl") }
      : result;
  } finally {
    await Promise.all([
      unlock(),
      pluginWorkspace === undefined
        ? undefined
        : rm(pluginWorkspace, { recursive: true, force: true }),
    ]);
  }
}

async function bulkDocumentRoots(
  localSources: readonly string[],
  signal?: AbortSignal,
): Promise<DocumentRoots> {
  const roots: string[] = [];
  for (const repository of localSources) {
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
      { protectedRoots: process.cwd() },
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
  resumePluginRoot: () => Promise<string>,
  documentRoots: () => Promise<DocumentRoots>,
): Promise<MultiscanResult> {
  const ledger = join(output, "results.jsonl");
  const manifest = join(output, "manifest.json");
  const existing = await lstat(ledger, { bigint: true }).catch(
    nullIfMissingFile,
  );
  const saved = await lstat(manifest).catch(nullIfMissingFile);
  if (saved && !saved.isFile())
    throw new Error(`${manifest} must be a regular file.`);
  if (existing && !saved) {
    throw new Error(
      "Existing results.jsonl requires its campaign manifest. Restore the original manifest.json or start a new campaign in a separate --output-dir.",
    );
  }
  const checkoutRoot = await ensureOutputDirectory(join(output, "checkouts"));
  await ensureOutputDirectory(join(output, "artifacts"));
  const modes = new Set(tasks.map((task) => task.mode));
  const standard: ScanOptions | undefined = options.scanOptionsByMode?.standard;
  if (
    modes.has("standard") &&
    standard?.leadSources?.some((source) => source !== "dependencies")
  ) {
    // These settings are private to the campaign. Bind each attempt to the same inputs.
    const { readScanLeadInputs } = await import("./scan-leads.js");
    const { digest } = await readScanLeadInputs(
      standard.leadSources,
      documentRoots,
    );
    standard.expectedLeadsSha256 = digest;
  }
  const knowledgeByMode: MultiscanKnowledge = {};
  const readKnowledge = (paths?: readonly string[]) =>
    paths?.length
      ? readKnowledgeBaseSnapshot(paths, options.signal, documentRoots)
      : undefined;
  const sharedKnowledge = readKnowledge(options.knowledgeBasePaths);
  for (const mode of modes) {
    try {
      const paths = options.scanOptionsByMode?.[mode]?.knowledgeBasePaths;
      const snapshot = await (sharedKnowledge ?? readKnowledge(paths));
      if (snapshot !== undefined) knowledgeByMode[mode] = { snapshot };
    } catch (error) {
      options.signal?.throwIfAborted();
      knowledgeByMode[mode] = { failure: { error } };
    }
  }
  const bindKnowledge = await ensureManifest(
    manifest,
    tasks,
    options,
    knowledgeByMode,
  );
  const receipts = await readReceipts(ledger, existing, tasks, options);
  // A corrupt receipt must not bind newly available knowledge to the campaign.
  await bindKnowledge?.();
  const selectAttempt = (
    task: MultiscanTask,
    scanDir: string,
    receipt?: SavedAttempt,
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
  const pending: MultiscanTask[] = [];
  const rejectedCompleted = new Set<string>();
  let completed = 0;
  let policyFailed = false;
  const warnings: NonNullable<MultiscanResult["warnings"]> = [];
  const hasPolicy = Object.values(options.scanOptionsByMode ?? {}).some(
    (settings) => settings.failureSeverity !== undefined,
  );
  let untouched = 0;
  type Progress = Parameters<NonNullable<MultiscanOptions["onProgress"]>>[0];
  function progress(
    repository: string,
    attempt: number,
    status: Progress["status"],
    details: Omit<Progress, "repository" | "attempt" | "status">,
  ) {
    notify(() =>
      options.onProgress?.({ repository, status, attempt, ...details }),
    );
  }
  for (const task of tasks) {
    const history = receipts.get(task.id);
    const root = join(output, "artifacts", task.id);
    if (options.recoverScan && (!history || history.onlyBudgetDenials)) {
      const exists = await lstat(root).catch(nullIfMissingFile);
      const attempts = exists
        ? await readdir(await ensureOutputDirectory(root))
        : [];
      if (!attempts.some(attemptNumber)) {
        untouched++;
        continue;
      }
    }
    const receipt = history?.scan;
    if (!receipt || knowledgeByMode[task.mode]?.failure) {
      pending.push(task);
      continue;
    }
    const { attempt } = receipt;
    const name = `attempt-${attempt}`;
    const artifactOutput = join(await ensureOutputDirectory(root), name);
    if (!receipt.matches) rejectedCompleted.add(artifactOutput);
    if (
      !receipt.matches ||
      !receipt.completed ||
      (receipt.outputDir !== artifactOutput &&
        receipt.outputDir !==
          join(options.outputDir, "artifacts", task.id, name))
    ) {
      pending.push(task);
      continue;
    }
    const emitWarnings = (messages: string[]) => {
      warnings.push({ repository: task.id, warnings: messages });
      for (const warning of messages)
        progress(task.id, attempt, "completed", { warning });
    };
    const saved = await loadResumableScan(
      selectAttempt(task, artifactOutput, receipt),
      resumePluginRoot,
      (warning) => emitWarnings([warning]),
    );
    if (!saved?.review) {
      rejectedCompleted.add(artifactOutput);
      pending.push(task);
      continue;
    }
    if (receipt.warnings.length) emitWarnings(receipt.warnings);
    const deferredCount =
      saved.review["deferredCount"] ?? receipt.deferredCount;
    policyFailed ||=
      failsSeverityPolicy(
        saved.findings,
        options.scanOptionsByMode?.[task.mode]?.failureSeverity,
      ) === true;
    if (isSafeNonNegativeInteger(deferredCount) && deferredCount > 0)
      progress(task.id, attempt, "completed", { deferredCount });
    completed += 1;
  }
  const skipped = completed + untouched;
  let deferred = 0;
  const summarize = (): MultiscanResult => ({
    total: tasks.length,
    completed,
    failed: tasks.length - completed - untouched - deferred,
    skipped,
    ...(deferred ? { deferred } : {}),
    ...(untouched ? { unstarted: untouched } : {}),
    resultsPath: ledger,
    ...(warnings.length === 0 ? {} : { warnings }),
    ...(hasPolicy ? { policyFailed } : {}),
  });
  if (pending.length === 0) return summarize();

  const attempts = pending.length * options.maxAttempts;
  const pool =
    options.maxTotalCostUsd === undefined
      ? undefined
      : new BatchCostPool(options.maxTotalCostUsd, attempts);
  if (pool)
    notify(() =>
      options.onBudget?.({
        repositories: pending.length,
        attempts,
        shareUsd: pool.share,
      }),
    );
  // Serialize concurrent appends. A recovery checkout needs a durable receipt before cleanup.
  let receiptTail = Promise.resolve();
  function appendReceipt(receipt: MultiscanReceipt) {
    const line = JSON.stringify(receipt) + "\n";
    receiptTail = receiptTail.then(() =>
      withLedger(
        ledger,
        constants.O_WRONLY | constants.O_APPEND,
        async (file) => {
          await file.writeFile(line, "utf8");
          await file.sync();
        },
      ),
    );
    return receiptTail;
  }

  const isRegistered = await registeredScanLookup(
    join(output, "artifacts"),
    options.environment ?? process.env,
  );
  let next = 0;
  const worker = async (
    security: Pick<CodexSecurity, "run" | "close">,
  ): Promise<void> => {
    for (;;) {
      options.signal?.throwIfAborted();
      const task = pending[next++];
      if (task === undefined) return;
      const knowledge = knowledgeByMode[task.mode];
      const scanSettings = options.scanOptionsByMode?.[task.mode];
      const scoped = isScoped(task, options);
      const budget = batchScanBudget(pool?.share, {
        ...options,
        maxCostUsd: options.maxCostUsd ?? scanSettings?.maxCostUsd,
      });
      const history = receipts.get(task.id);
      let operationId = history?.scan?.operationId;
      let maxAttempt = history?.maxAttempt ?? 0;
      const nextAttempt = () => {
        if (maxAttempt === Number.MAX_SAFE_INTEGER)
          throw new AttemptNumberExhaustedError(
            `No more attempt numbers are available for ${task.id}. Start a separate campaign in a new --output-dir.`,
          );
        return ++maxAttempt;
      };
      let recoveryAttempt = history?.scan?.attempt ?? 0;
      const artifactRoot = join(output, "artifacts", task.id);
      const attemptPath = (n: number) => join(artifactRoot, `attempt-${n}`);
      if (options.recoverScan !== undefined) {
        await ensureOutputDirectory(artifactRoot);
        for (const name of await readdir(artifactRoot)) {
          const attempt = attemptNumber(name);
          if (attempt !== undefined) {
            maxAttempt = Math.max(maxAttempt, attempt);
            recoveryAttempt = Math.max(recoveryAttempt, attempt);
          }
        }
      }
      for (let retry = 0; retry < options.maxAttempts; retry += 1) {
        options.signal?.throwIfAborted();
        let reservation: ReturnType<BatchCostPool["tryReserve"]>;
        let resumeDir: string | undefined;
        if (options.recoverScan !== undefined) {
          try {
            await ensureOutputDirectory(artifactRoot);
            if (retry === 0 && recoveryAttempt > 0) {
              resumeDir = attemptPath(recoveryAttempt);
              if (
                rejectedCompleted.has(resumeDir) ||
                !(await lstat(resumeDir).catch(nullIfMissingFile))
              )
                resumeDir = undefined;
              else await ensureOutputDirectory(resumeDir);
            }
          } catch (error) {
            options.signal?.throwIfAborted();
            if (!resumeDir) throw error;
            // The prior attempt still owns its receipt.
            progress(task.id, recoveryAttempt, "failed", {
              error: errorMessage(error),
            });
            continue;
          }
        }
        let attempt = resumeDir ? recoveryAttempt : maxAttempt;
        let scanDir = resumeDir ?? attemptPath(attempt);
        let checkout: string | undefined;
        let reserved = false;
        let failure: string | undefined;
        let cleanupFailure: string | undefined;
        let cost: Readonly<ScanCost> | null = null;
        const details: AttemptDetails = {};
        const observers: Pick<ScanOptions, "onMeasurement" | "onTelemetry"> = {
          onMeasurement: (value) => {
            reservation?.record(value.cost);
            details.measurement = value;
            cost = value.cost;
          },
          onTelemetry: (event) => {
            operationId = event.operationId;
            if (event.outcome === "failed" || event.outcome === "canceled")
              details.outcome = event.outcome;
          },
        };
        const onWarning = (warning: string) => {
          (details.warnings ??= []).push(warning);
          progress(task.id, attempt, "started", { warning });
        };
        let threatModelPath: string | null | undefined;
        let exhaustedBudget = false;
        let requiresRecovery = false;
        const recordUsage = (result: RecoveryResult) => {
          const warnings = result.usage?.["warnings"];
          const partialPrice =
            result.usage?.["coverage"] === "partial" ||
            (Array.isArray(warnings) &&
              warnings.includes("cost_estimate_covers_earlier_usage"));
          cost = result.alreadyCompleted && partialPrice ? null : result.cost;
          if (!result.alreadyCompleted) reservation?.record(cost);
          details.usage = result.usage;
        };
        const requireKnowledge = () => {
          if (knowledge?.failure !== undefined) {
            details.knowledgeBaseFailure = true;
            throw knowledge.failure.error;
          }
        };
        try {
          // Looking up a sealed attempt needs no model budget.
          const reserveBudget = (saved?: ScanSettings) => {
            const limits = saved
              ? batchScanBudget(pool && budget.maxCostUsd, saved)
              : budget;
            reservation = pool?.tryReserve(limits.maxCostUsd);
            if (pool && !reservation) throw new AttemptDeferred();
            const maxCostUsd = reservation?.maxCostUsd ?? limits.maxCostUsd;
            if (saved) progress(task.id, attempt, "started", { maxCostUsd });
            return { ...limits, maxCostUsd };
          };
          const recover = async (): Promise<BulkAttemptResult | undefined> => {
            if (!options.recoverScan) return;
            requireKnowledge();
            const recorded =
              history?.scan?.attempt === attempt ? history.scan : undefined;
            const selected = selectAttempt(task, scanDir, recorded);
            const registered = await readCampaignScan(
              selected,
              resumePluginRoot,
            );
            if (!registered) return;
            const recovered = await options.recoverScan(scanDir, {
              ...options,
              scanId: registered.scanId,
              startResume: reserveBudget,
              pluginRoot:
                options.config.pluginPath === undefined
                  ? undefined
                  : await resumePluginRoot(),
              knowledgeBaseSnapshot: knowledge?.snapshot,
              ...observers,
              onWarning,
              ...(operationId === undefined
                ? {}
                : { telemetryContext: { operationId } }),
            });
            if (!recovered) return;
            // A billed resume counts even when verification later fails.
            if (!recovered.alreadyCompleted) recordUsage(recovered);
            // Recovery can change both the registration and artifacts. Read
            // them together again, bound to the originally selected scan.
            const saved = await readCampaignScan(selected, resumePluginRoot);
            if (saved?.contract && saved.scanId === registered.scanId) {
              if (recovered.alreadyCompleted) recordUsage(recovered);
              if (await hasCampaignReport(scanDir)) {
                // A lost scoped receipt kept its checkout for alias resolution.
                if (!recorded && scoped) checkout = saved.root;
                return { ...recovered, ...saved.contract };
              }
              if (recovered.alreadyCompleted) {
                details.scanId = saved.scanId;
                throw new Error(
                  "A completed bulk scan requires a regular report.md file.",
                );
              }
            }
            if (recovered.alreadyCompleted) return;
            // Replacement work must obtain the next retry's budget reservation.
            resumeDir = undefined;
            throw new Error("Recovered scan output could not be verified.");
          };
          let result = resumeDir ? await recover() : undefined;
          if (!result) {
            resumeDir = undefined;
            options.signal?.throwIfAborted();
            const limits = reserveBudget();
            attempt = nextAttempt();
            scanDir = attemptPath(attempt);
            if (!options.recoverScan) await ensureOutputDirectory(artifactRoot);
            // A new checkout cannot reuse a deleted campaign's registered path.
            while (isRegistered(scanDir)) {
              options.signal?.throwIfAborted();
              // Registration can commit before the first artifact is written.
              if (await lstat(scanDir).catch(nullIfMissingFile)) {
                requiresRecovery = true;
                throw new Error(
                  `Bulk attempt directory is already registered: ${scanDir}.`,
                );
              }
              attempt = nextAttempt();
              scanDir = attemptPath(attempt);
            }
            progress(task.id, attempt, "started", {
              maxCostUsd: limits.maxCostUsd,
            });
            options.signal?.throwIfAborted();
            if (!options.recoverScan) await validateOutputDir(scanDir);
            requireKnowledge();
            if (!options.recoverScan) {
              const destination = join(checkoutRoot, task.id);
              try {
                if (attempt === 1) {
                  await mkdir(destination, { mode: 0o700 });
                  checkout = destination;
                } else if (await lstat(destination).catch(nullIfMissingFile))
                  details.checkoutOccupied = true;
              } catch (error) {
                if (asRecord(error)?.["code"] !== "EEXIST") throw error;
                details.checkoutOccupied = true;
              }
              if (details.checkoutOccupied)
                throw new Error(
                  `Bulk checkout is already occupied: ${destination}. Retry with --recover to use a fresh checkout, or inspect and move the retained checkout before an ordinary retry.`,
                );
            }
            if (checkout === undefined) {
              const root = await ensureOutputDirectory(
                join(output, "recovery-checkouts"),
              );
              const directory = await ensureOutputDirectory(
                join(root, task.id),
              );
              const destination = join(directory, basename(scanDir));
              // Reserve both paths before starting work. An interrupted attempt is never replaced.
              options.signal?.throwIfAborted();
              await mkdir(scanDir, {
                mode: 0o700,
                recursive: !options.recoverScan,
              });
              reserved = true;
              options.signal?.throwIfAborted();
              await mkdir(destination, { mode: 0o700 });
              const isolated = join(destination, task.id);
              await mkdir(isolated, { mode: 0o700 });
              checkout = isolated;
            } else {
              // Recovery looks for attempt directories when no receipt survived.
              await ensureOutputDirectory(scanDir);
            }
            // Claim the fresh checkout before Git or the scanner can fail.
            const marker = await checkoutMarker(checkout, scanDir);
            await mkdir(join(checkout, ".git"), { mode: 0o700 });
            await writeFile(join(checkout, CHECKOUT_MARKER), marker, {
              flag: "wx",
              mode: 0o600,
            });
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
              const scope = await realpath(join(checkout, task.scope));
              const root = await realpath(checkout);
              if (!isWithin(root, scope)) {
                throw new Error("Multiscan scope escapes its repository.");
              }
              details.resolvedScope =
                relative(root, scope).split(sep).join("/") || ".";
            }
            operationId ??= randomUUID();
            options.signal?.throwIfAborted();
            // Registration can commit before its reply arrives, even with no artifacts.
            const claimAttempt = () => {
              reserved = false;
            };
            const scan: ScanOptions = {
              ...campaignScanOptions(
                options,
                task,
                scanDir,
                checkout,
                knowledge?.snapshot,
              ),
              onScanRegistrationStart: (paths) => {
                claimAttempt();
                if (task.scope !== undefined && paths?.length === 1)
                  details.resolvedScope = paths[0];
              },
              onScanRegistered: claimAttempt,
              telemetryContext: { operationId },
              ...limits,
              ...observers,
              onWarning,
            };
            if (options.signal !== undefined) scan.signal = options.signal;
            result = await security.run(checkout, scan);
            recordUsage(result);
          }
          threatModelPath = result.threatModelPath;
          const count =
            result.review?.deferredCount ??
            result.manifest.scan.review?.deferredCount;
          if (isSafeNonNegativeInteger(count)) details.deferredCount = count;
          details.policyFailed = failsSeverityPolicy(
            result.findings,
            scanSettings?.failureSeverity,
          );
          if (result.manifest.scan.status !== "completed")
            throw new Error(`Multiscan scan ${result.manifest.scan.status}.`);
          details.scanId = result.manifest.scan.id;
          details.targetId = result.manifest.scan.target.targetId;
          details.snapshotDigest = result.manifest.scan.target.snapshotDigest;
          if (task.scope !== undefined)
            details.resolvedScope = result.manifest.scan.scope.includePaths[0];

          // The SDK validated these paths against the checkout, which is
          // removed after completion and cannot resolve aliases on replay.
          if (scoped)
            details.resolvedPaths = result.manifest.scan.scope.includePaths;
        } catch (error) {
          if (error instanceof AttemptNumberExhaustedError) throw error;
          if (error instanceof AttemptDeferred) {
            // A denied retry still leaves a real failure from the prior attempt.
            if (retry === 0) deferred += 1;
            break;
          }
          if (options.signal?.aborted && options.recoverScan !== undefined) {
            if (reserved)
              await releaseUnusedAttempt(scanDir, checkout, onWarning);
            options.signal.throwIfAborted();
          }
          details.outcome ??= explicitlyCanceled(options.signal)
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
            failure = `Bulk attempt directory is not empty: ${scanDir}. Existing artifacts were preserved.`;
          } else failure = errorMessage(error);
          if (requiresRecovery)
            failure +=
              " Run the same bulk-scan command with --recover to recover interrupted scans or retry failed scans in new attempt directories.";
        } finally {
          // A scoped receipt must durably record resolved aliases before
          // removing the checkout that resolved them.
          if (
            options.recoverScan === undefined &&
            checkout !== undefined &&
            (failure !== undefined || !details.resolvedPaths)
          ) {
            cleanupFailure = await removeCheckout(checkout, scanDir);
          }
        }
        let reportedError = failure ?? cleanupFailure;
        if (failure !== undefined && cleanupFailure !== undefined)
          reportedError = failure + "; " + cleanupFailure;
        const status = failure !== undefined ? "failed" : "completed";
        if (
          threatModelPath === undefined &&
          !requiresRecovery &&
          (checkout !== undefined || resumeDir !== undefined)
        )
          threatModelPath = await readThreatModelPath(scanDir, {
            signal: options.signal?.aborted ? undefined : options.signal,
          });
        const cleanupAfterReceipt =
          (options.recoverScan !== undefined || details.resolvedPaths) &&
          failure === undefined
            ? checkout
            : undefined;
        const receipt: MultiscanReceipt = {
          ...task,
          ...details,
          status,
          attempt,
          operationId,
          outputDir: scanDir,
          threatModelPath: threatModelPath ?? undefined,
          outcome: details.outcome ?? status,
          error: reportedError,
        };
        if (
          cleanupAfterReceipt !== undefined ||
          (failure === undefined && cleanupFailure !== undefined)
        )
          receipt.cleanupPending =
            checkout === join(checkoutRoot, task.id)
              ? "checkout"
              : "recovery-checkout";
        // Partial estimates count against the budget but only describe measured work.
        if (
          cost &&
          (receipt.measurement?.coverage ?? "complete") === "complete"
        )
          receipt.cost = cost;
        await appendReceipt(receipt);
        options.signal?.throwIfAborted();
        if (cleanupAfterReceipt !== undefined) {
          reportedError = await removeCheckout(cleanupAfterReceipt, scanDir);
        }
        const { deferredCount } = receipt;
        progress(task.id, attempt, status, {
          ...(deferredCount ? { deferredCount } : {}),
          ...(reportedError === undefined ? {} : { error: reportedError }),
        });
        if (failure === undefined) {
          policyFailed ||= receipt.policyFailed === true;
          if (receipt.warnings) {
            warnings.push({ repository: task.id, warnings: receipt.warnings });
          }
          completed += 1;
          break;
        }
        if (
          exhaustedBudget ||
          resumeDir ||
          requiresRecovery ||
          receipt.checkoutOccupied
        )
          break;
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

// A completed attempt can be revisited after its checkout path was reused.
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

// An empty reservation hides the previous checkpoint. Never remove a started attempt.
async function releaseUnusedAttempt(
  scanDir: string,
  checkout: string | undefined,
  warn: (message: string) => void,
) {
  try {
    await rmdir(scanDir);
    if (!checkout) return;
    const warning = await removeCheckout(checkout, scanDir);
    if (warning) return warn(warning);
    // Leave the attempt number available for retry, preserving any other contents.
    await rmdir(dirname(checkout));
  } catch (error) {
    warn(errorMessage(error));
  }
}

async function removeCheckout(
  checkout: string,
  scanDir: string,
  signal?: AbortSignal,
): Promise<string | undefined> {
  try {
    const marker = await lstat(join(checkout, CHECKOUT_MARKER)).catch(
      nullIfMissingFile,
    );
    if (!marker?.isFile()) return undefined;
    const expected = Buffer.from(await checkoutMarker(checkout, scanDir));
    if (
      marker.size === expected.length &&
      (
        await readScanFile(
          checkout,
          CHECKOUT_MARKER,
          "campaign checkout marker",
          signal,
        )
      ).equals(expected)
    ) {
      await rm(checkout, { recursive: true, force: true });
    }
  } catch (error) {
    return `Multiscan checkout cleanup failed: ${errorMessage(error)}`;
  }
}

async function ensureOutputDirectory(
  path: string,
  create = true,
): Promise<string> {
  const linkedOutput =
    "Multiscan output directories must not be symbolic links.";
  let metadata = await lstat(path, { bigint: true }).catch(
    create ? nullIfMissingFile : undefined,
  );
  if (metadata === null) {
    await mkdir(path, { recursive: true, mode: 0o700 });
    metadata = await lstat(path, { bigint: true });
  }
  if (metadata.isSymbolicLink()) {
    throw new Error(linkedOutput);
  }
  if (!metadata.isDirectory()) {
    throw new Error("Multiscan output paths must be directories.");
  }
  const canonical = await realpath(path);
  const directory = await lstat(canonical, { bigint: true });
  if (directory.dev !== metadata.dev || directory.ino !== metadata.ino) {
    throw new Error("Multiscan output directories changed during preparation.");
  }
  if (process.platform === "win32") return canonical;
  if ((directory.mode & 0o022n) !== 0n) {
    throw new Error(
      "Multiscan output directories must not be group- or world-writable.",
    );
  }
  const owner = process.geteuid?.();
  if (owner !== undefined && directory.uid !== BigInt(owner)) {
    throw new Error(
      "Multiscan output directories must be owned by the current user.",
    );
  }
  return canonical;
}

async function withLedger<T>(
  path: string,
  flags: number,
  use: (file: FileHandle) => Promise<T>,
  selected: BigIntStats | null = null,
): Promise<T> {
  selected ??= await lstat(path, { bigint: true }).catch(nullIfMissingFile);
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
  const directory = await ensureOutputDirectory(join(output, ".supervisor"));
  requirePrivateOutputDirectory(await lstat(directory), directory);
  const path = join(directory, "lock.sqlite3");
  // Opening a foreign SQLite database can rewrite its journal and shared memory.
  for (const suffix of ["", "-journal", "-wal", "-shm"]) {
    const file = await lstat(path + suffix).catch(nullIfMissingFile);
    if (file && (suffix || !file.isFile() || file.nlink !== 1 || file.size))
      throw new Error(`Invalid multiscan lock file: ${path + suffix}`);
  }
  const release = await acquireSqliteExecutionLock(path, LOCK_BUSY_MESSAGE);
  try {
    // Older clients look for the directory lease.
    const unlock = await acquireLease(join(output, ".lock"));
    return () => unlock().finally(release);
  } catch (error) {
    release();
    throw error;
  }
}

async function acquireLease(path: string): Promise<() => Promise<void>> {
  const ownerPath = join(path, "owner.json");
  try {
    await mkdir(path, { mode: 0o700 });
  } catch (error) {
    if (asRecord(error)?.["code"] !== "EEXIST") throw error;
    const existing = await inspectLease(path);
    if (!existing.stale) throw new Error(LOCK_BUSY_MESSAGE);
    await recoverLease(path, existing.owner);
    return acquireLease(path);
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
      nullIfMissingFile,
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
    const current = await readFile(ownerPath, "utf8").catch(nullIfMissingFile);
    if (current === owner) {
      await rm(ownerPath);
      await rmdir(path);
    }
  };
}

// JSON.parse collapses duplicate keys, including escaped spellings. In either
// flat lease format each unquoted colon must represent a distinct field.
function leaseFieldCount(owner: string): number {
  let fields = 0;
  let quoted = false;
  for (let i = 0; i < owner.length; i++) {
    if (owner[i] === "\\") i++;
    else if (owner[i] === '"') quoted = !quoted;
    else if (!quoted && owner[i] === ":") fields++;
  }
  return fields;
}

async function inspectLease(
  path: string,
): Promise<{ owner: string | undefined; stale: boolean }> {
  const invalid = () =>
    new Error(
      `Refusing to reclaim unrecognized multiscan lock: ${path}. Inspect it before retrying.`,
    );
  const lock = await lstat(path);
  if (!lock.isDirectory()) throw invalid();
  let modifiedAt: number | undefined;
  for (const name of await readdir(path)) {
    if (name !== "owner.json" && name !== ".recovering") throw invalid();
    const entry = await lstat(join(path, name));
    if (
      !entry.isFile() ||
      entry.nlink !== 1 ||
      (name === ".recovering" && entry.size !== 0)
    )
      throw invalid();
    if (name === "owner.json") modifiedAt = entry.mtimeMs;
  }
  if (modifiedAt === undefined)
    return {
      owner: undefined,
      stale: Date.now() - lock.mtimeMs > LOCK_LEASE_MS,
    };

  const owner = await readUtf8File(join(path, "owner.json"));
  const identity = parseJson(() => owner);
  if (!isRecord(identity)) throw invalid();
  const { pid, ownerId, hostname: host, processStartedAt } = identity;
  if (!isSafeNonNegativeInteger(pid) || pid === 0) throw invalid();
  const fields = Object.keys(identity).length;
  if (leaseFieldCount(owner) !== fields) throw invalid();
  if (
    fields === 4 &&
    typeof ownerId === "string" &&
    typeof host === "string" &&
    Number.isFinite(processStartedAt)
  ) {
    const sameProcess =
      pid === process.pid &&
      host === hostname() &&
      processStartedAt === performance.timeOrigin;
    return {
      owner,
      stale: !sameProcess && Date.now() - modifiedAt > LOCK_LEASE_MS,
    };
  }

  // Legacy locks recorded only the process ID.
  if (fields !== 1) throw invalid();
  try {
    process.kill(pid, 0);
  } catch (error) {
    const code = asRecord(error)?.["code"];
    if (code === "ESRCH") return { owner, stale: true };
    if (code === "EPERM") return { owner, stale: false };
    throw error;
  }
  return {
    owner,
    stale: pid === process.pid && modifiedAt + 1_000 < performance.timeOrigin,
  };
}

async function recoverLease(
  path: string,
  expectedOwner: string | undefined,
): Promise<void> {
  const recoveryPath = join(path, ".recovering");
  try {
    await writeFile(recoveryPath, "", { flag: "wx", mode: 0o600 });
  } catch (error) {
    if (asRecord(error)?.["code"] !== "EEXIST") throw error;
    if (Date.now() - (await lstat(recoveryPath)).mtimeMs <= LOCK_LEASE_MS)
      throw new Error(LOCK_BUSY_MESSAGE);
    await rm(recoveryPath, { force: true });
    return recoverLease(path, expectedOwner);
  }

  const stale = `${path}.stale-${randomUUID()}`;
  try {
    const current = await inspectLease(path);
    if (
      current.owner !== expectedOwner ||
      (expectedOwner !== undefined && !current.stale)
    ) {
      throw new Error(LOCK_BUSY_MESSAGE);
    }
    await rename(path, stale);
  } catch (error) {
    await rm(recoveryPath, { force: true });
    throw error;
  }
  // Do not recursively delete unrelated files that arrived during recovery.
  await rm(join(stale, ".recovering"));
  if (expectedOwner !== undefined) await rm(join(stale, "owner.json"));
  await rmdir(stale);
}

async function ensureManifest(
  path: string,
  tasks: MultiscanTask[],
  options: MultiscanOptions,
  knowledgeByMode: MultiscanKnowledge,
): Promise<(() => Promise<void>) | undefined> {
  const knowledgeDigests: Partial<z.infer<typeof knowledgeDigestsSchema>> =
    Object.fromEntries(
      Object.entries(knowledgeByMode).map(([mode, knowledge]) => [
        mode,
        knowledge.snapshot === undefined
          ? null
          : workflowDigest(knowledge.snapshot.documents),
      ]),
    );
  const { codexOverrides: codex, pluginPath, pythonPath } = options.config;
  const { scanOptionsByMode } = options;
  // Bind both modes to the confirmed campaign directory. The original option
  // may be an alias or a wizard default the user replaced.
  const configuration = {
    scanOptions:
      scanOptionsByMode &&
      Object.fromEntries(
        Object.entries(scanOptionsByMode).map(([mode, settings]) => [
          mode,
          { ...settings, outputDir: dirname(path) },
        ]),
      ),
    codex,
    pluginPath,
  };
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
    configurationDigest:
      configuration.scanOptions === undefined &&
      Object.keys(codex ?? {}).length === 0 &&
      pluginPath === undefined
        ? undefined
        : workflowDigest(configuration),
  };
  const expected = `${JSON.stringify(manifest, null, 2)}\n`;
  try {
    await writeFile(path, expected, { flag: "wx", mode: 0o600 });
  } catch (error) {
    if (asRecord(error)?.["code"] !== "EEXIST") throw error;
    const existing = await readFile(path, "utf8");
    if (existing === expected) return;
    const mismatch = new Error(
      "Multiscan manifest does not match existing output directory.",
    );
    const saved: unknown = JSON.parse(existing);
    if (!isRecord(saved)) throw mismatch;
    const { knowledgeBaseDigests = {}, ...savedInputs } = saved;
    const parsed = knowledgeDigestsSchema.safeParse(knowledgeBaseDigests);
    if (!parsed.success) throw mismatch;
    // Keep a legacy path binding when the full original configuration matches.
    // Only the retired interpreter binding needs migration.
    const original = { scanOptions: scanOptionsByMode, codex, pluginPath };
    const digest = savedInputs["configurationDigest"];
    if (scanOptionsByMode && digest === workflowDigest(original)) {
      manifest.configurationDigest = digest;
    } else if (
      pythonPath !== undefined &&
      digest === workflowDigest({ ...original, pythonPath })
    ) {
      savedInputs["configurationDigest"] = manifest.configurationDigest;
    }
    const { knowledgeBaseDigests: _, ...expectedInputs } = manifest;
    if (JSON.stringify(savedInputs) !== JSON.stringify(expectedInputs))
      throw mismatch;
    for (const mode of scanMode.options) {
      const prior = parsed.data[mode];
      const current = knowledgeDigests[mode];
      if (prior === current) continue;
      if (
        prior === undefined ||
        current === undefined ||
        (prior !== null && current !== null)
      )
        throw mismatch;
      // Preserve the binding in the manifest while its inputs are unavailable.
      knowledgeDigests[mode] = prior ?? current;
    }
    const bound = `${JSON.stringify(manifest, null, 2)}\n`;
    if (bound === existing) return;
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
}

function historyEntry(
  saved: Record<string, unknown>,
  task: MultiscanTask,
  options: MultiscanOptions,
  previous?: { scan?: Pick<MultiscanReceipt, "operationId"> },
) {
  const { attempt, status, outputDir, cleanupPending, operationId } = saved;
  const failed = status === "failed";
  // Older versions wrote failed receipts when the budget denied dispatch.
  const denied =
    failed &&
    saved["error"] === BATCH_COST_EXHAUSTED &&
    operationId === previous?.scan?.operationId &&
    !saved["cost"] &&
    !saved["measurement"];
  // After a pre-scan failure, these denials used zero because no scan ran.
  if (attempt === 0 && previous && !previous.scan && denied) return;
  if (!isSafeNonNegativeInteger(attempt) || attempt < 1)
    throw new Error("Expected a positive integer receipt attempt");
  const legacyCoverage = status === "completed_with_incomplete_coverage";
  if (!failed && status !== "completed" && !legacyCoverage)
    throw new Error("Expected a completed or failed receipt status");
  // Campaigns can move. Check the attempt suffix, never follow a saved path.
  if (!failed || outputDir !== undefined) {
    const suffix = join("artifacts", task.id, `attempt-${attempt}`);
    if (
      typeof outputDir !== "string" ||
      !isAbsolute(outputDir) ||
      outputDir.includes("\0") ||
      !outputDir.endsWith(sep + suffix)
    )
      throw new Error(
        "Expected outputDir to match the receipt task and attempt",
      );
  }
  if (
    cleanupPending !== undefined &&
    (failed ||
      (cleanupPending !== "checkout" && cleanupPending !== "recovery-checkout"))
  )
    throw new Error("Invalid checkout cleanup marker");
  for (const flag of ["knowledgeBaseFailure", "checkoutOccupied"]) {
    const value = saved[flag];
    if (
      value !== undefined &&
      (typeof value !== "boolean" || (value && !failed))
    )
      throw new Error(`Invalid ${flag} marker`);
  }
  if (
    saved["policyFailed"] !== undefined &&
    (typeof saved["policyFailed"] !== "boolean" ||
      saved["knowledgeBaseFailure"] ||
      saved["checkoutOccupied"])
  )
    throw new Error("Invalid policyFailed marker");
  if (denied) return { kind: "budget-denied", attempt } as const;
  if (saved["knowledgeBaseFailure"] || saved["checkoutOccupied"])
    return { kind: "pre-scan", attempt } as const;

  const { warnings, warning, deferredCount, scanId } = saved;
  const messages =
    !failed && Array.isArray(warnings) ? warnings.filter(isNonEmptyString) : [];
  if (
    legacyCoverage &&
    isNonEmptyString(warning) &&
    !messages.includes(warning)
  )
    messages.push(warning);
  const scoped = isScoped(task, options);
  const { targetId, resolvedScope, snapshotDigest } = saved;
  const resolvedPaths =
    scoped &&
    Array.isArray(saved["resolvedPaths"]) &&
    saved["resolvedPaths"].every(isNonEmptyString)
      ? saved["resolvedPaths"]
      : undefined;
  const matches =
    saved["repository"] === task.repository &&
    saved["revision"] === task.revision &&
    saved["mode"] === task.mode &&
    saved["scope"] === task.scope &&
    saved["prompt"] === task.prompt &&
    [scanId, targetId, snapshotDigest, resolvedScope].every(
      (value) => value === undefined || typeof value === "string",
    ) &&
    (!scoped ||
      saved["resolvedPaths"] === undefined ||
      resolvedPaths !== undefined);
  return {
    kind: "scan",
    completed:
      !failed ||
      saved["error"] === "Multiscan repository coverage is incomplete.",
    matches,
    attempt,
    operationId:
      typeof operationId === "string" &&
      (matches ||
        (!saved["repository"] && operationId === previous?.scan?.operationId))
        ? operationId
        : undefined,
    outputDir: typeof outputDir === "string" ? outputDir : undefined,
    cleanupPending,
    warnings: messages,
    deferredCount: isSafeNonNegativeInteger(deferredCount)
      ? deferredCount
      : undefined,
    scanId: typeof scanId === "string" ? scanId : undefined,
    targetId: typeof targetId === "string" ? targetId : undefined,
    snapshotDigest:
      typeof snapshotDigest === "string" ? snapshotDigest : undefined,
    resolvedScope:
      typeof resolvedScope === "string" ? resolvedScope : undefined,
    resolvedPaths,
  } as const;
}

function failsSeverityPolicy(
  findings: ScanResult["findings"],
  threshold: ScanSettings["failureSeverity"],
) {
  if (threshold === undefined) return undefined;
  return findings.findings.some(atOrAboveSeverity(threshold));
}

function attemptNumber(name: string) {
  const match = /^attempt-([1-9][0-9]*)$/u.exec(name);
  if (!match) return;
  const attempt = Number(match[1]);
  return Number.isSafeInteger(attempt) ? attempt : undefined;
}

async function readReceipts(
  path: string,
  selected: BigIntStats | null,
  tasks: MultiscanTask[],
  options: MultiscanOptions,
) {
  const receipts = new Map<string, MultiscanHistory>();
  if (!selected) return receipts;
  const campaign = new Map(tasks.map((task) => [task.id.toLowerCase(), task]));
  const contents = await withLedger(
    path,
    constants.O_RDONLY,
    (file) => file.readFile(),
    selected,
  );
  const end = contents.lastIndexOf(10) + 1;
  const lines = contents.subarray(0, end).toString("utf8").split("\n");
  for (const [index, line] of lines.entries()) {
    if (!line) continue;
    try {
      const saved: unknown = JSON.parse(line);
      if (!isRecord(saved) || typeof saved["id"] !== "string")
        throw new Error("Expected a receipt with a string id");
      const task = campaign.get(saved["id"].toLowerCase());
      if (!task)
        throw new Error("Receipt task id is absent from the campaign manifest");
      const previous = receipts.get(task.id);
      const entry = historyEntry(saved, task, options, previous);
      if (!entry) continue;
      receipts.set(task.id, {
        maxAttempt: Math.max(previous?.maxAttempt ?? 0, entry.attempt),
        onlyBudgetDenials:
          entry.kind === "budget-denied" &&
          (!previous || previous.onlyBudgetDenials),
        // Pre-scan failures reserve an attempt but leave the last scan recoverable.
        scan: entry.kind === "scan" ? entry : previous?.scan,
      });
    } catch (cause) {
      throw new Error(
        `${path}:${index + 1}: ${errorMessage(cause)}. Restore a complete ledger backup that includes every committed attempt, or start a separate campaign in a new --output-dir.`,
        { cause },
      );
    }
  }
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

function isScoped(task: MultiscanTask, options: MultiscanOptions): boolean {
  return (
    task.scope !== undefined ||
    Array.isArray(options.scanOptionsByMode?.[task.mode]?.target)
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
    target:
      task.scope === undefined
        ? settings?.target
        : [resolve(checkout, task.scope)],
    knowledgeBasePaths: options.knowledgeBasePaths?.length
      ? options.knowledgeBasePaths
      : settings?.knowledgeBasePaths,
    mode: task.mode,
    outputDir: scanDir,
    scanPrompt: scanPrompt || undefined,
    validationPrompt: options.validationPrompt,
    postScanPrompt: options.postScanPrompt,
    maxCostUsd: options.maxCostUsd ?? settings?.maxCostUsd,
  };
}

function registeredPaths(
  recipe: RegisteredScanAuthority["recipe"],
): readonly unknown[] | undefined {
  const target = recipe["target"];
  if (
    isRecord(target) &&
    target["kind"] === "paths" &&
    isArray(target["paths"])
  )
    return target["paths"];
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
    if (isPathTarget(settings.target)) {
      if (scanRequestDigest(options.config, settings, checkout) === saved)
        return true;
      // A legacy digest could collapse symlink/.. traversal. Confirm the
      // scope against the private registration before accepting that digest.
      const paths = registeredPaths(recipe);
      const lexical = settings.target.map(
        (path) =>
          relative(checkout, resolve(checkout, path)).split(sep).join("/") ||
          ".",
      );
      if (
        settings.target.some((path) => path.split(sep).includes("..")) ||
        !isDeepStrictEqual(lexical, paths)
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

async function matchesCheckout(
  target: string,
  { checkout, recoveryCheckout, task, receipt, options }: CampaignAttempt,
): Promise<boolean> {
  if (target === checkout) return true;
  let useWindowsAliases = process.platform === "win32";
  if (useWindowsAliases) {
    // Validate lexical parents before canonicalization follows Windows aliases.
    for (const parent of [
      dirname(dirname(recoveryCheckout)),
      dirname(recoveryCheckout),
      recoveryCheckout,
    ]) {
      const metadata = await lstat(parent).catch(nullIfMissingFile);
      if (metadata === null) break;
      if (!receipt?.completed || isScoped(task, options))
        await ensureOutputDirectory(parent, false);
      else if (metadata.isSymbolicLink()) {
        // A sealed receipt belongs to its recorded checkout even if a parent
        // has since been redirected. Cleanup checks the parent separately.
        useWindowsAliases = false;
        break;
      }
    }
  }
  const retainedCheckout = useWindowsAliases
    ? join(
        await canonicalConfigPath(dirname(recoveryCheckout)),
        basename(recoveryCheckout),
      )
    : recoveryCheckout;
  // Existing registrations use the attempt root; new checkouts retain the task basename.
  return (
    target === retainedCheckout ||
    target === join(retainedCheckout, basename(checkout))
  );
}

// A running registration can authorize recovery, but only a verified completion
// can supply findings, affect policy, or authorize checkout cleanup.
async function readCampaignScan(
  attempt: CampaignAttempt,
  pluginRoot: () => Promise<string>,
) {
  const { options, scanDir, receipt, task } = attempt;
  const { environment, signal, recoverScan } = options;
  const authority = await readRegisteredScanAuthority(
    scanDir,
    environment ?? process.env,
    signal,
  );
  if (!authority || !matchesRegisteredRequest(authority, attempt)) {
    // A missing or damaged artifact cannot authorize repeating paid work.
    if (receipt?.completed && !recoverScan)
      throw new Error(
        `Cannot verify the original request for completed bulk scan ${task.id}. Restore the registration and receipt or use --recover to authorize a new scan that may incur charges.`,
      );
    return;
  }
  const scanId = authority.id;
  if (
    authority.target_revision !== task.revision ||
    (receipt?.scanId !== undefined && receipt.scanId !== scanId)
  )
    return;
  const root = resolve(authority.target_path);
  if (!(await matchesCheckout(root, attempt))) return;
  if (authority.status !== "complete") return { scanId, root };

  const loaded = await loadContractWithScanDirectory(scanDir, {
    validateRecoveryCoverage: true,
    pluginRoot: await pluginRoot(),
    signal,
  }).catch((error: unknown) => {
    signal?.throwIfAborted();
    if (error instanceof ContractSchemaError) throw error;
    return undefined;
  });
  if (!loaded) return;
  if (relative(scanDir, loaded.scanDirectory) !== "")
    throw new Error(
      "Multiscan recovery is required: saved artifacts are outside their expected campaign directory.",
    );
  const { contract } = loaded;
  if (scanId !== contract.manifest.scan.id) {
    // Keep the selected scan's integrity error during report recovery.
    if (
      recoverScan &&
      (!receipt?.completed ||
        (await lstat(join(scanDir, "report.md")).catch(nullIfMissingFile)) ===
          null)
    )
      throw new ContractValidationError(
        `Scan artifacts do not match selected scan ${scanId}.`,
      );
    return;
  }
  if (
    authority.seal_manifest_digest !==
      `sha256:${validatedFileDigests.get(contract.manifest)!.get("scan-manifest.json")!}` ||
    !(await matchesCampaignTarget(contract, authority, root, attempt))
  )
    return;
  return { scanId, root, contract };
}

async function hasCampaignReport(scanDir: string): Promise<boolean> {
  const report = await lstat(join(scanDir, "report.md")).catch(
    nullIfMissingFile,
  );
  return report?.isFile() === true;
}

async function loadResumableScan(
  attempt: CampaignAttempt,
  pluginRoot: () => Promise<string>,
  onWarning: (warning: string) => void,
) {
  const {
    options: { signal },
    scanDir,
    receipt,
    checkout,
  } = attempt;
  const accepted = await readCampaignScan(attempt, pluginRoot);
  if (!accepted?.contract || !(await hasCampaignReport(scanDir))) return;
  const matchedRoot = accepted.root;

  // The ledger can request cleanup only of the checkout bound to this scan.
  const cleanupKind =
    matchedRoot === checkout ? "checkout" : "recovery-checkout";
  if (receipt?.cleanupPending === cleanupKind) {
    try {
      if (await lstat(matchedRoot).catch(nullIfMissingFile)) {
        if (cleanupKind === "recovery-checkout")
          await ensureOutputDirectory(dirname(dirname(matchedRoot)));
        const parent = await ensureOutputDirectory(dirname(matchedRoot));
        if (relative(parent, dirname(matchedRoot)) !== "")
          throw new Error("The registered checkout directory has moved.");
        const warning = await removeCheckout(matchedRoot, scanDir, signal);
        if (warning !== undefined) onWarning(warning);
      }
    } catch (error) {
      onWarning(`Multiscan checkout cleanup failed: ${errorMessage(error)}`);
    }
  }
  return accepted.contract;
}

async function matchesCampaignTarget(
  contract: LoadedContract,
  authority: RegisteredScanAuthority,
  matchedRoot: string,
  { options, task, receipt }: CampaignAttempt,
): Promise<boolean> {
  const { manifest, mode } = contract;
  const { target, scope, producer } = manifest.scan;
  const scoped = isScoped(task, options);
  const targetId = `target_sha256_${sha256Text(`local-workspace\0${matchedRoot}`)}`;
  const expectedMode = expectedCoverageMode(
    { kind: scoped ? "paths" : "repository", paths: scope.includePaths },
    task.mode,
  );
  if (
    manifest.scan.status !== "completed" ||
    producer.name !== "codex-security-plugin" ||
    target.targetId !== targetId ||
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
    return false;
  const expectedPaths = scoped ? registeredPaths(authority.recipe) : ["."];
  if (!expectedPaths) return false;
  if (scoped) {
    const metadata = await lstat(matchedRoot).catch(nullIfMissingFile);
    if (
      metadata !== null &&
      (!metadata.isDirectory() ||
        relative(await realpath(matchedRoot), matchedRoot) !== "")
    )
      return false;
    // Cleanup can remove all or part of a completed checkout. Registration
    // preserves the canonical paths from the authenticated scan request.
    if (
      metadata !== null &&
      receipt &&
      task.scope !== undefined &&
      receipt.resolvedScope === undefined &&
      receipt.resolvedPaths === undefined &&
      expectedPaths[0] !== posix.normalize(task.scope).replace(/\/+$/u, "")
    )
      return false;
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
    return false;
  const sealedArtifacts = new Set(
    manifest.scan.artifacts.map(({ path }) => path),
  );
  return (
    sealedArtifacts.has("findings.json") &&
    (manifest.scan.coverageRef === undefined ||
      sealedArtifacts.has(manifest.scan.coverageRef))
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
    if (
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(id) ||
      id.endsWith(".") ||
      WINDOWS_DEVICE_PATH_NAME.test(id)
    ) {
      throw new Error("Multiscan task IDs must be safe, unique path names.");
    }
    if (seen.has(id.toLowerCase()))
      throw new Error("Multiscan task IDs must be unique.");
    seen.add(id.toLowerCase());
    const revision = get("revision").toLowerCase();
    if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u.test(revision)) {
      throw new Error("Multiscan revisions must be full immutable Git SHAs.");
    }
    const mode = scanMode.safeParse(get("mode") || defaultMode);
    if (!mode.success) {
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
      mode: mode.data,
      ...(scope ? { scope } : {}),
      ...(prompt ? { prompt } : {}),
    };
  });
}

function scpRepository(source: string) {
  // Git recognizes explicit remote helpers and Windows drive prefixes before SCP.
  if (
    source.includes("://") ||
    /^(?:[\\/]|.:\\|[a-zA-Z0-9][a-zA-Z0-9+.-]*::|rsync:)/u.test(source) ||
    (process.platform === "win32" && /^.:/u.test(source))
  )
    return;
  // SSH usernames can include a domain separator or another '@'.
  return /^(?:([^/\s:]+)@)?(?:\[[^\]\s/\\]+\]|[^@:\s/\\]+):.+$/u.exec(source);
}

function normalizeRepository(repository: string, directory: string): string {
  if (!repository || repository.length > 4096 || repository.includes("\0")) {
    throw new Error(
      "Multiscan repositories must be safe local paths or Git URLs.",
    );
  }
  if (scpRepository(repository)?.[1]) return repository;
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

// The AWS CLI CodeCommit helper signs HTTPS requests with session credentials.
// Match regional endpoints, including FIPS and interface VPC endpoints.
const codeCommitHost =
  /^(?:vpce-[a-z0-9-]+\.)?git-codecommit(?:-fips)?\.[a-z]+(?:-[a-z]+)+-\d+\.(?:vpce\.)?amazonaws\.(?:com(?:\.cn)?|eu)$/u;

// Check the rewritten transport and return an authority only for HTTPS.
function fetchAuthority(
  repository: string,
  source: string,
): string | undefined {
  if (isAbsolute(repository)) {
    if (source !== repository)
      throw new Error(
        "Git redirected the selected local bulk-scan repository.",
      );
    return;
  }
  if (/^(?:ssh|git\+ssh|ssh\+git):\/\//u.test(source) || scpRepository(source))
    return;
  const host = /^https:\/\/([^/?#]+)/u.exec(source)?.[1];
  if (!host)
    throw new Error(
      "Bulk-scan remote repositories must resolve to HTTPS or SSH.",
    );
  return httpsAuthority(host) || undefined;
}

async function checkoutRevision(
  task: MultiscanTask,
  path: string,
  signal?: AbortSignal,
  githubHost?: string,
): Promise<void> {
  const environment = localToolEnvironment(process.env);
  const host =
    githubHost ||
    environmentEntry(environment, "CODEX_SECURITY_GIT_HOST") ||
    environmentEntry(environment, "GH_HOST")?.trim() ||
    "github.com";
  const githubTokens: NodeJS.ProcessEnv = {};
  const awsCredentials: NodeJS.ProcessEnv = {};
  for (const name of Object.keys(process.env)) {
    const key = name.toUpperCase();
    if (githubTokenKeys.has(key)) githubTokens[name] = process.env[name];
    else if (awsCredentialKeys.has(key))
      awsCredentials[name] = process.env[name];
    else if (!UNSUPPORTED_GIT_ENVIRONMENT.has(key)) continue;
    delete environment[name];
  }
  environment["GIT_TERMINAL_PROMPT"] = "0";
  environment["GIT_LFS_SKIP_SMUDGE"] = "1";
  environment["GIT_DEFAULT_HASH"] =
    task.revision.length === 64 ? "sha256" : "sha1";
  const command = await resolveTrustedExecutable(
    "git",
    environment,
    resolve(process.cwd()),
  );
  if (command === null) {
    throw new Error("Git is not available on a trusted PATH.");
  }
  const offline = { ...command.environment, GIT_ALLOW_PROTOCOL: "" };
  const git = async (
    args: string[],
    env: NodeJS.ProcessEnv = offline,
  ): Promise<Buffer> => {
    signal?.throwIfAborted();
    // Use the resolved absolute path so Windows PATHEXT cannot prefer a
    // .bat/.cmd shim over the trusted executable selected above.
    const result = await execFile(
      command.executable,
      [
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-C",
        path,
        ...args,
      ],
      { env, signal, encoding: "buffer" },
    );
    return result.stdout;
  };
  await git(["init", "--quiet"]);
  // Inspect Git's rewrite without contacting the source. Setting an allowlist
  // on fetch would override stricter protocol.*.allow settings from the host.
  const sourceBytes = await git([
    "ls-remote",
    "--get-url",
    "--",
    task.repository,
  ]);
  if (!isUtf8(sourceBytes))
    throw new Error(
      "Git's rewritten repository path or URL must be valid UTF-8.",
    );
  // Git emits LF even on Windows. A preceding CR belongs to the URL.
  const source = sourceBytes.toString("utf8").replace(/\n$/u, "");
  const authority = fetchAuthority(task.repository, source);
  const github = authority === httpsAuthority(host);
  const credentials = github
    ? githubTokens
    : authority && codeCommitHost.test(authority)
      ? awsCredentials
      : undefined;
  const authenticated = Object.keys(credentials ?? {}).length > 0;
  // Fetch the original name so Git applies the rewrite exactly once.
  await git(
    [
      ...(github ? buildGitHubCredentialArgs(githubHost) : []),
      // URL-specific settings outrank the generic setting. --config-env keeps
      // an '=' in the repository path from changing the configuration key.
      ...(authenticated
        ? [
            "-c",
            "http.followRedirects=false",
            `--config-env=http.${source}.followRedirects=CODEX_SECURITY_GIT_FOLLOW_REDIRECTS`,
          ]
        : []),
      "fetch",
      "--quiet",
      "--no-tags",
      "--no-recurse-submodules",
      "--depth=1",
      "--",
      task.repository,
      task.revision,
    ],
    {
      ...command.environment,
      ...credentials,
      ...(authenticated
        ? { CODEX_SECURITY_GIT_FOLLOW_REDIRECTS: "false" }
        : {}),
    },
  );
  await git(["checkout", "--quiet", "--detach", "FETCH_HEAD"]);
  const head = (await git(["rev-parse", "HEAD"]))
    .toString("utf8")
    .replace(process.platform === "win32" ? /\r?\n$/u : /\n$/u, "");
  if (head.toLowerCase() !== task.revision) {
    throw new Error("Git checkout revision did not match the pinned SHA.");
  }
}

function httpsAuthority(host: string): string {
  return host.toLowerCase().replace(/:443$/u, "");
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
    url.host !== httpsAuthority(host) ||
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
