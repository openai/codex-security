import { isUtf8 } from "node:buffer";
import {
  isNonEmptyString,
  isSafeNonNegativeInteger,
  notify,
  parseJson,
} from "./value.js";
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
import type { CodexSecurityConfig, JsonObject } from "./config.js";
import {
  ContractSchemaError,
  expectedCoverageMode,
  loadContractWithScanDirectory,
  validatedFileDigests,
  readScanFile,
} from "./contract.js";
import type { ScanCost, ScanUsageMeasurement } from "./cost.js";
import { asRecord, isRecord } from "./record.js";
import {
  BATCH_COST_EXHAUSTED,
  BatchCostPool,
  batchScanBudget,
} from "./batch-cost.js";
import { deepScanOptions } from "./deep-config.js";
import { readThreatModelPath } from "./artifact-export.js";
import {
  ContractValidationError,
  InvalidTargetError,
  OutputDirectoryNotEmptyError,
  errorMessage,
  ScanCostLimitExceededError,
} from "./errors.js";
import {
  readKnowledgeBaseSnapshot,
  type KnowledgeBaseSnapshot,
} from "./knowledge-base.js";
import { type DocumentRoots, resolveScanPrompts } from "./prompt-files.js";
import { readUtf8File } from "./utf8.js";
import {
  canonicalConfigPath,
  scanArtifactWriter,
  sameInode,
  acquireSqliteExecutionLock,
  requirePrivateOutputDirectory,
  requireSecureOutputAncestry,
  resolvePluginPath,
  resolveScanOutputPath,
  validateOutputDir,
} from "./runtime.js";
import {
  DiffTarget,
  gitOutput,
  gitProtectionRoots,
  normalizeExcludedPaths,
  normalizeTarget,
  resolveRepositoryPath,
  nullIfMissingFile,
  nullIfMissingPath,
  UNSUPPORTED_GIT_ENVIRONMENT,
  resolveTargetPath,
  type ScanMode,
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
  type RegisteredScanAuthority,
} from "./saved-scan-bootstrap.js";
import { explicitlyCanceled } from "./scan-executor.js";
import {
  isWithin,
  relativeWithin,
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
class LinkedOutputDirectoryError extends Error {
  constructor(readonly path: string) {
    super("Multiscan output directories must not be symbolic links.");
  }
}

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
type SavedAttempt = Pick<
  MultiscanReceipt,
  | "attempt"
  | "operationId"
  | "scanId"
  | "targetId"
  | "snapshotDigest"
  | "resolvedScope"
  | "resolvedPaths"
  | "cleanupPending"
  | "deferredCount"
> & {
  outputDir?: string;
  warnings: string[];
  completed: boolean;
  matches: boolean;
};

type HistoryEntry =
  | { kind: "budget-denied" | "pre-scan"; attempt: number }
  | ({ kind: "scan" } & SavedAttempt);

interface MultiscanHistory {
  onlyBudgetDenials: boolean;
  maxAttempt: number;
  scan?: Extract<HistoryEntry, { kind: "scan" }>;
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
        startResume(settings: ScanSettings): ReturnType<typeof batchScanBudget>;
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
    await readUtf8File(options.inputPath),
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
  const requestedOutput = await resolveScanOutputPath(options.outputDir);
  const localSources = [
    ...new Set(tasks.map((task) => task.repository).filter(isAbsolute)),
  ];
  // Direct input paths need no source discovery. Prompts and knowledge share the result.
  let pendingRoots: Promise<DocumentRoots> | undefined;
  const documentRoots = () =>
    (pendingRoots ??= bulkDocumentRoots(localSources, options.signal));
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
  const output = await ensureOutputDirectory(requestedOutput);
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
  const recoveryRoot = join(output, "recovery-checkouts");
  await ensureOutputDirectory(join(output, "artifacts"));
  const knowledgeByMode: MultiscanKnowledge = {};
  const readKnowledge = (paths?: readonly string[]) =>
    paths?.length
      ? readKnowledgeBaseSnapshot(paths, options.signal, documentRoots)
      : undefined;
  const sharedKnowledge = readKnowledge(options.knowledgeBasePaths);
  for (const mode of new Set(tasks.map((task) => task.mode))) {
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
    recoveryCheckout: join(recoveryRoot, task.id, basename(scanDir)),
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
  async function recoveryCheckoutPath(
    id: string,
    attempt: number,
    create: boolean,
  ) {
    const root = await ensureOutputDirectory(recoveryRoot, create);
    const directory = await ensureOutputDirectory(join(root, id), create);
    return join(directory, `attempt-${attempt}`);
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
    const pluginRoot = await resumePluginRoot();
    const loaded = await readCampaignContract(
      artifactOutput,
      pluginRoot,
      options.signal,
    );
    const emitWarnings = (messages: string[]) => {
      warnings.push({ repository: task.id, warnings: messages });
      for (const warning of messages)
        progress(task.id, attempt, "completed", { warning });
    };
    const saved = await loadResumableScan(
      loaded,
      selectAttempt(task, artifactOutput, receipt),
      pluginRoot,
      (warning) => emitWarnings([warning]),
    );
    if (!saved || saved instanceof Error || !saved.review) {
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
        const requireKnowledge = () => {
          if (knowledge?.failure !== undefined) {
            details.knowledgeBaseFailure = true;
            throw knowledge.failure.error;
          }
        };
        try {
          // Looking up a sealed attempt needs no model budget.
          const startAttempt = (saved?: ScanSettings) => {
            const limits = saved
              ? batchScanBudget(pool && budget.maxCostUsd, saved)
              : budget;
            reservation = pool?.tryReserve(limits.maxCostUsd);
            if (pool && !reservation) throw new AttemptDeferred();
            if (!saved) attempt = nextAttempt();
            const maxCostUsd = reservation?.maxCostUsd ?? limits.maxCostUsd;
            progress(task.id, attempt, "started", { maxCostUsd });
            return { ...limits, maxCostUsd };
          };
          let result: BulkAttemptResult | undefined;
          if (resumeDir && options.recoverScan) {
            requireKnowledge();
            const recorded =
              history?.scan?.attempt === attempt ? history.scan : undefined;
            const selected = selectAttempt(task, scanDir, recorded);
            const normalCheckout = selected.checkout;
            const retainedCheckout = selected.recoveryCheckout;
            const authority = await readRegisteredScanAuthority(
              scanDir,
              options.environment ?? process.env,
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
              const loadRegistered = async () => {
                const accepted = await loadRegisteredCampaignScan(
                  await readCampaignContract(
                    scanDir,
                    await resumePluginRoot(),
                    options.signal,
                  ),
                  selected,
                );
                if (accepted instanceof Error) throw accepted;
                if (accepted?.authority.id !== authority.id) return undefined;
                const root = await verifiedCampaignCheckout(accepted, selected);
                return root === undefined ? undefined : accepted;
              };
              if (
                authority.status !== "complete" ||
                (await loadRegistered()) !== undefined
              ) {
                result = await options.recoverScan(scanDir, {
                  ...options,
                  scanId: authority.id,
                  startResume: startAttempt,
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
                if (result !== undefined) {
                  if (!result.alreadyCompleted) {
                    cost = result.cost;
                    reservation?.record(cost);
                    details.usage = result.usage;
                  }
                  const accepted = await loadRegistered();
                  if (accepted) {
                    await restoreCampaignReport(
                      selected,
                      await resumePluginRoot(),
                      accepted.digest,
                    );
                    result = { ...result, ...accepted.contract };
                  } else if (result.alreadyCompleted) {
                    result = undefined;
                  } else {
                    // Recovery consumed this attempt. Replacement
                    // work must obtain the next retry's budget reservation.
                    resumeDir = undefined;
                    throw new Error(
                      "Recovered scan output could not be verified.",
                    );
                  }
                }
              }
            }
            if (result === undefined) resumeDir = undefined;
          }
          if (result === undefined) {
            options.signal?.throwIfAborted();
            const limits = startAttempt();
            scanDir = attemptPath(attempt);
            options.signal?.throwIfAborted();
            if (options.recoverScan === undefined) {
              await ensureOutputDirectory(artifactRoot);
              await validateOutputDir(scanDir);
            }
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
              const destination = await recoveryCheckoutPath(
                task.id,
                attempt,
                true,
              );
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
              const root = await realpath(checkout);
              const outside = relative(root, scoped);
              if (!isWithin(root, scoped)) {
                throw new Error("Multiscan scope escapes its repository.");
              }
              details.resolvedScope = outside.split(sep).join("/") || ".";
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
              onScanRegistrationStart: claimAttempt,
              onScanRegistered: claimAttempt,
              telemetryContext: { operationId },
              ...limits,
              ...observers,
              onWarning,
            };
            if (options.signal !== undefined) scan.signal = options.signal;
            result = await security.run(checkout, scan);
          }
          threatModelPath = result.threatModelPath;
          const warnings = result.usage?.["warnings"];
          const partialPrice =
            result.usage?.["coverage"] === "partial" ||
            (Array.isArray(warnings) &&
              warnings.includes("cost_estimate_covers_earlier_usage"));
          cost = result.alreadyCompleted && partialPrice ? null : result.cost;
          if (!result.alreadyCompleted) reservation?.record(cost);
          details.usage = result.usage;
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
            details.resolvedScope ??=
              result.manifest.scan.scope.includePaths[0];

          // The SDK validated these paths against the checkout, which is
          // removed after completion and cannot resolve aliases on replay.
          if (task.scope !== undefined || Array.isArray(scanSettings?.target))
            details.resolvedPaths = result.manifest.scan.scope.includePaths;
        } catch (error) {
          // A linked recovery parent invalidates every retry. Preserve the existing receipt.
          if (
            error instanceof AttemptNumberExhaustedError ||
            (options.recoverScan !== undefined &&
              error instanceof LinkedOutputDirectoryError &&
              (relative(error.path, recoveryRoot) === "" ||
                relative(error.path, join(recoveryRoot, task.id)) === ""))
          )
            throw error;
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
          requiresRecovery = error instanceof OutputDirectoryNotEmptyError;
          failure = requiresRecovery
            ? `Bulk attempt directory is not empty: ${scanDir}. Existing artifacts were preserved. Run the same bulk-scan command with --recover to recover interrupted scans or retry failed scans in new attempt directories.`
            : errorMessage(error);
        } finally {
          if (options.recoverScan === undefined && checkout !== undefined) {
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
        const recoveryCheckout =
          options.recoverScan !== undefined && failure === undefined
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
        if (recoveryCheckout !== undefined)
          receipt.cleanupPending = "recovery-checkout";
        else if (failure === undefined && cleanupFailure !== undefined)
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
        if (recoveryCheckout !== undefined) {
          reportedError = await removeCheckout(recoveryCheckout, scanDir);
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
    nullIfMissingFile,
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
  create: boolean | "git-metadata" = true,
): Promise<string> {
  let metadata = await lstat(path, { bigint: true }).catch(
    create ? nullIfMissingFile : undefined,
  );
  if (metadata === null) {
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
  if (directory.dev !== metadata.dev || directory.ino !== metadata.ino) {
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
    if (create === "git-metadata") await chmod(canonical, 0o700);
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
    if (current === owner) await rm(path, { recursive: true });
  };
}

async function inspectLease(
  path: string,
): Promise<{ owner: string | undefined; stale: boolean }> {
  const ownerPath = join(path, "owner.json");
  let owner: string;
  let modifiedAt: number;
  try {
    owner = await readFile(ownerPath, "utf8");
    modifiedAt = (await lstat(ownerPath)).mtimeMs;
  } catch (error) {
    if (asRecord(error)?.["code"] !== "ENOENT") throw error;
    return {
      owner: undefined,
      stale: Date.now() - (await lstat(path)).mtimeMs > LOCK_LEASE_MS,
    };
  }

  const {
    pid,
    ownerId,
    hostname: host,
    processStartedAt,
  } = asRecord(parseJson(() => owner)) ?? {};
  const expired = Date.now() - modifiedAt > LOCK_LEASE_MS;
  if (
    typeof ownerId === "string" &&
    typeof host === "string" &&
    typeof processStartedAt === "number"
  ) {
    const sameProcess =
      pid === process.pid &&
      host === hostname() &&
      processStartedAt === performance.timeOrigin;
    return { owner, stale: expired && !sameProcess };
  }

  // Legacy leases only recorded a process ID.
  if (!isSafeNonNegativeInteger(pid) || pid === 0)
    return { owner, stale: expired };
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
  await rm(stale, { recursive: true, force: true });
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
  const configuration = {
    scanOptions: options.scanOptionsByMode,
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
    // Legacy manifests included the interpreter. Verify the complete original
    // configuration before rewriting one without the now ignored option.
    if (
      pythonPath !== undefined &&
      savedInputs["configurationDigest"] ===
        workflowDigest({ ...configuration, pythonPath })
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
  previous?: MultiscanHistory,
): HistoryEntry | undefined {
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
  if (denied) return { kind: "budget-denied", attempt };
  if (saved["knowledgeBaseFailure"] || saved["checkoutOccupied"])
    return { kind: "pre-scan", attempt };

  const { warnings, warning, deferredCount, scanId } = saved;
  const messages =
    !failed && Array.isArray(warnings) ? warnings.filter(isNonEmptyString) : [];
  if (
    legacyCoverage &&
    isNonEmptyString(warning) &&
    !messages.includes(warning)
  )
    messages.push(warning);
  const scoped =
    task.scope !== undefined ||
    Array.isArray(options.scanOptionsByMode?.[task.mode]?.target);
  const { targetId, resolvedScope, resolvedPaths, snapshotDigest } = saved;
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
      resolvedPaths === undefined ||
      (Array.isArray(resolvedPaths) && resolvedPaths.every(isNonEmptyString)));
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
    resolvedPaths:
      scoped &&
      Array.isArray(resolvedPaths) &&
      resolvedPaths.every(isNonEmptyString)
        ? resolvedPaths
        : undefined,
  };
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
      const metadata = await lstat(parent).catch(nullIfMissingFile);
      if (metadata === null) break;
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
  if (relative(attempt.scanDir, loaded.scanDirectory) !== "") {
    throw new Error(
      "Multiscan recovery is required: saved artifacts are outside their expected campaign directory.",
    );
  }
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
  return {
    contract: loaded.contract,
    authority,
    digest: authority.seal_manifest_digest,
  };
}

async function hasCampaignReport(scanDir: string): Promise<boolean> {
  const report = await lstat(join(scanDir, "report.md")).catch(
    nullIfMissingFile,
  );
  return report?.isFile() === true;
}

async function restoreCampaignReport(
  attempt: CampaignAttempt,
  pluginRoot: string,
  digest: string,
) {
  const { scanDir, options } = attempt;
  const { signal } = options;
  const writer = await scanArtifactWriter(scanDir, {
    pluginRoot,
    environment: options.environment ?? process.env,
    signal,
    protectedRoot: [attempt.checkout, attempt.recoveryCheckout],
  });
  await writer.projectSavedReport(scanDir, pluginRoot, digest, signal);
}

async function loadResumableScan(
  loaded: CampaignContract,
  attempt: CampaignAttempt,
  pluginRoot: string,
  onWarning: (warning: string) => void,
) {
  const { options, scanDir, receipt, checkout, recoveryCheckout } = attempt;
  const { signal, recoverScan } = options;

  const accepted = await loadRegisteredCampaignScan(loaded, attempt);
  if (accepted instanceof Error) {
    // Registered report recovery must retain its selected-scan integrity error.
    // Otherwise invalid saved evidence starts a new scan at the original CSV target.
    if (recoverScan !== undefined && !(await hasCampaignReport(scanDir)))
      throw accepted;
    return accepted;
  }
  if (!accepted || !receipt || !receipt.completed) return undefined;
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
      const retained = await lstat(join(root, ".git")).catch(nullIfMissingFile);
      const repairDirectory = retained
        ? await mkdtemp(join(dirname(root), ".repair-git-"))
        : undefined;
      try {
        await checkoutRevision(attempt.task, root, signal, options.githubHost, {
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
    await checkoutRevision(attempt.task, root, signal, options.githubHost);
  };
  try {
    const matchedRoot = await verifiedCampaignCheckout(
      accepted,
      attempt,
      restorePaths,
    );
    if (matchedRoot === undefined) return undefined;
    if (!receipt.scanId && !recoverScan && !(await hasCampaignReport(scanDir)))
      return undefined;
    await restoreCampaignReport(attempt, pluginRoot, accepted.digest);
    if (!(await hasCampaignReport(scanDir))) return undefined;
    // The ledger can request cleanup only of the checkout bound to this scan.
    const cleanupKind =
      matchedRoot === checkout ? "checkout" : "recovery-checkout";
    if (
      createdCheckout === undefined &&
      receipt.completed &&
      receipt.cleanupPending === cleanupKind
    ) {
      const selected = matchedRoot;
      try {
        if (await lstat(selected).catch(nullIfMissingFile)) {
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
    const metadata = await lstat(matchedRoot).catch(nullIfMissingFile);
    if (
      metadata !== null &&
      (!metadata.isDirectory() ||
        relative(await realpath(matchedRoot), matchedRoot) !== "")
    )
      return undefined;
    const target = authority.recipe["target"];
    const cleanupKind =
      matchedRoot === checkout ? "checkout" : "recovery-checkout";
    if (
      target !== undefined &&
      (metadata === null ||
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
      if (metadata === null) {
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
      (metadata !== null || target === undefined) &&
      receipt &&
      task.scope !== undefined &&
      receipt.resolvedScope === undefined &&
      receipt.resolvedPaths === undefined &&
      expectedPaths[0] !== posix.normalize(task.scope).replace(/\/+$/u, "")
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
    signal?.throwIfAborted();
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
    const canonicalGit = await ensureOutputDirectory(
      gitDirectory,
      "git-metadata",
    );
    const canonicalObjects = await ensureOutputDirectory(
      join(gitDirectory, "objects"),
      "git-metadata",
    );
    for (const entry of await readdir(canonicalObjects)) {
      if (/^[0-9a-f]{2}$/.test(entry))
        await ensureOutputDirectory(
          join(canonicalObjects, entry),
          "git-metadata",
        );
    }
    if (await lstat(join(canonicalObjects, "pack")).catch(nullIfMissingFile))
      await ensureOutputDirectory(
        join(canonicalObjects, "pack"),
        "git-metadata",
      );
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
        nullIfMissingFile,
      );
      if (
        saved?.isSymbolicLink() ||
        ((entry === "FETCH_HEAD" || entry === "logs/HEAD") &&
          saved !== null &&
          saved.nlink > 1)
      ) {
        throw new Error(
          "The retained campaign checkout has linked Git metadata write destinations.",
        );
      }
    }
    await ensureOutputDirectory(join(gitDirectory, "refs"), "git-metadata");
    const commonBinding = await readFile(
      join(gitDirectory, "commondir"),
      "utf8",
    ).catch(nullIfMissingFile);
    if (
      commonBinding !== null &&
      (await realpath(resolve(gitDirectory, commonBinding.trim()))) !==
        canonicalGit
    )
      throw new Error(
        "The retained campaign checkout has Git bindings outside its own directory.",
      );

    // Reading the ref needs neither a worktree checkout nor the retained filters.
    if (await lstat(join(canonicalGit, "HEAD")).catch(nullIfMissingFile)) {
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
      nullIfMissingFile,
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
        (await lstat(join(repairDirectory, "shallow")).catch(nullIfMissingFile))
      )
        await rename(
          join(repairDirectory, "shallow"),
          join(gitDirectory, "shallow"),
        );
    }
    if (
      repairDirectory &&
      !(await lstat(join(path, ".git", "index")).catch(nullIfMissingFile))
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
            nullIfMissingFile,
          );
          if (entry === null && isWithin(path, directory))
            requiredDirectories.add(directory);
          return canonicalTrackedPath(
            join(dirname(directory), ...parts.slice(parent + 1)),
            visited,
          );
        }
        for (let ancestor = requested; ; ancestor = dirname(ancestor)) {
          const canonical = await realpath(ancestor).catch(nullIfMissingFile);
          if (canonical !== null) {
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
        const selected = relativeWithin(
          path,
          await canonicalTrackedPath(
            resolveRepositoryPath(requested, path),
            new Set(),
          ),
        );
        if (selected !== undefined)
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
  if ([tracked, requested].some((name) => !isWithin(root, resolve(root, name))))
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
        nullIfMissingFile,
      );
      const alternative = await lstat(alternativePath, { bigint: true }).catch(
        nullIfMissingFile,
      );
      if (original !== null || alternative !== null) {
        if (
          original === null ||
          alternative === null ||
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
          }).catch(nullIfMissingFile);
          if (alternative === null || !sameInode(original, alternative))
            return false;
        } finally {
          await rm(probe, { recursive: true, force: true });
        }
      }
    }
    if (!missingParent && index < names.length - 1) {
      const child = join(parent, name);
      const entry = await lstat(child).catch(nullIfMissingFile);
      if (entry === null) missingParent = true;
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
      nullIfMissingFile(error as NodeJS.ErrnoException);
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
