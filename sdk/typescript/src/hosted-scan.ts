import { isDeepStrictEqual } from "node:util";
import {
  digestScanFiles,
  safeScopePath,
  validatedFileDigests,
} from "./contract.js";
import { isRecord } from "./record.js";
import { DeepScanSettingsSchema } from "./scan-settings.js";
import { DEFAULT_DEEP_SCAN_SETTINGS } from "./deep-scan-defaults.js";
import { VERSION } from "./version.js";
import { notify } from "./value.js";
import {
  hostedExecutionSchema,
  type HostedExecutionOptions,
  hostedScanFailureStatus,
  ScanExecutionError,
  type HostedScanExecutor,
  type DeepScanExecutionRequest,
  type DeepScanExecutionResult,
  DeepScanExecutionResultSchema,
  HostedScanExecutionEventSchema,
  type ScanExecutionOptions,
  ScanExecutionResultSchema,
  type ScanExecutionRequest,
  type ScanExecutionResult,
  type ScanExecutionEvent,
  ScanExecutionEventSchema,
} from "./scan-executor.js";
export type { ScanExecutor, ScanExecutionRequest } from "./scan-executor.js";
import { lstat, realpath } from "node:fs/promises";
import { isAbsolute, join, posix, resolve } from "node:path";
import { z } from "zod";
import { CodexSecurity, type CodexSecuritySurface } from "./api.js";
import { severityRubricSchema } from "./severity-rubric.js";
import { errorMessage, ScanInterruptedError } from "./errors.js";
import {
  abortable,
  DiffTarget,
  gitOutput,
  validateCommittedDiffCheckout,
  normalizeExcludedPaths,
  normalizeRepository,
  nullIfMissingPath,
  repositoryRevision,
  resolveGitRef,
} from "./targets.js";
import { relativeWithin } from "./trusted-executable.js";

const StandardHostedScanInputSchema = hostedExecutionSchema.extend({
  version: z.literal(2),
  baseRevision: hostedExecutionSchema.shape.revision.optional(),
  scope: z
    .strictObject({
      paths: z.array(z.string().min(1)).min(1),
      excludePaths: z.array(z.string().min(1)).optional(),
    })
    .optional(),
  outputDirectory: z.string().min(1),
  stateDirectory: z.string().min(1),
  severityRubric: severityRubricSchema.optional(),
  ownerSuggestions: z.boolean().optional(),
});

export const HostedScanInputSchema = z.discriminatedUnion("version", [
  StandardHostedScanInputSchema,
  StandardHostedScanInputSchema.omit({ baseRevision: true }).extend({
    version: z.literal(3),
    mode: z.literal("deep"),
    deepScan: DeepScanSettingsSchema.default({}),
  }),
]);

export type HostedScanInput = z.input<typeof HostedScanInputSchema>;
export class HostedScanPreparationError extends Error {
  constructor(
    readonly reason:
      | "scope_syntax"
      | "scope_missing"
      | "scope_outside_repository"
      | "scope_alias"
      | "revision_mismatch",
    message: string,
  ) {
    super(message);
    this.name = "HostedScanPreparationError";
  }
}

export function normalizeHostedScope(path: string): string {
  const parts = path.split(process.platform === "win32" ? /[/\\]/ : "/");
  if (
    path.length === 0 ||
    path.includes("\0") ||
    isAbsolute(path) ||
    (process.platform === "win32" && /^[a-z]:/i.test(path)) ||
    parts.includes("..")
  ) {
    throw new HostedScanPreparationError(
      "scope_syntax",
      "Use non-empty repository-relative folders or files without parent traversal or NUL characters.",
    );
  }
  const normalized = parts
    .filter((part) => part !== "" && part !== ".")
    .join("/");
  try {
    return safeScopePath(normalized || ".");
  } catch {
    throw new HostedScanPreparationError(
      "scope_syntax",
      `${JSON.stringify(path)} cannot be used as scan scope: the output contract requires UTF-8 repository-relative paths without drive prefixes, backslashes, or control characters.`,
    );
  }
}

function comparePaths(left: string, right: string): number {
  return Buffer.compare(Buffer.from(left), Buffer.from(right));
}

export function normalizeHostedPaths(
  paths: readonly string[] = ["."],
): string[] {
  if (paths.length === 0)
    throw new HostedScanPreparationError(
      "scope_syntax",
      "An explicit path scope must not be empty. Omit scope to scan the repository.",
    );
  const normalized = [...new Set(paths.map(normalizeHostedScope))].sort(
    comparePaths,
  );
  if (normalized.length > 1 && normalized.includes("."))
    throw new HostedScanPreparationError(
      "scope_syntax",
      "Repository scope cannot be mixed with narrower paths.",
    );
  return normalized;
}

function normalizeHostedExclusions(
  paths: readonly string[] | undefined,
): string[] {
  try {
    const normalized = normalizeExcludedPaths(paths);
    for (const path of normalized) safeScopePath(path);
    return normalized.sort(comparePaths);
  } catch (error) {
    throw new HostedScanPreparationError("scope_syntax", errorMessage(error));
  }
}

function missingScope(path: string) {
  return new HostedScanPreparationError(
    "scope_missing",
    `${path} does not exist at the selected revision. Update the paths and start a new scan.`,
  );
}

function scopeAlias(path: string) {
  return new HostedScanPreparationError(
    "scope_alias",
    `${path} contains a symbolic link or another alias. Use the canonical repository path and start a new scan.`,
  );
}

// Leave room for Git, the checkout and quoting within Windows' 32K command line.
function* scopeBatches(paths: readonly string[]) {
  // A tracked child proves its parents exist. Asking ls-tree for both
  // would also return unrelated siblings.
  const leaves = new Set(paths);
  for (const path of paths) {
    for (let dir = posix.dirname(path); dir !== "."; dir = posix.dirname(dir))
      leaves.delete(dir);
  }
  let batch: string[] = [];
  let size = 0;
  for (const path of leaves) {
    const cost = path.length + 3;
    if (batch.length && size + cost > 16_000) {
      yield batch;
      batch = [];
      size = 0;
    }
    batch.push(path);
    size += cost;
  }
  if (batch.length) yield batch;
}

/** Validate every path at the frozen commit before registering a scan/executing. */
async function prepareHostedRepository(
  input: Pick<ScanExecutionRequest, "repository" | "revision" | "scope">,
  signal?: AbortSignal,
) {
  const repository = await normalizeRepository(input.repository, signal);
  if ((await repositoryRevision(repository, signal)) !== input.revision)
    throw new HostedScanPreparationError(
      "revision_mismatch",
      "Checkout does not match the frozen revision.",
    );
  for (const path of input.scope.paths) {
    const lookup = async <T>(read: () => Promise<T>) => {
      const value = await abortable(
        () => read().catch(nullIfMissingPath),
        signal,
      );
      if (value === null) throw missingScope(path);
      return value;
    };
    // Reject links before resolving them so the error is independent of the target.
    let selected = repository;
    for (const part of path.split("/")) {
      selected = join(selected, part);
      if ((await lookup(() => lstat(selected))).isSymbolicLink())
        throw scopeAlias(path);
    }
    const target = await lookup(() => realpath(selected));
    if (relativeWithin(repository, target) === undefined)
      throw new HostedScanPreparationError(
        "scope_outside_repository",
        `${path} resolves outside the repository.`,
      );
    if (target !== selected) throw scopeAlias(path);
  }
  if (input.scope.paths[0] === ".") return repository;
  for (const paths of scopeBatches(input.scope.paths)) {
    const listing = await gitOutput(
      repository,
      [
        "--literal-pathspecs",
        "ls-tree",
        "--name-only",
        "-z",
        input.revision,
        "--",
        ...paths,
      ],
      signal,
    );
    const tracked = new Set(listing.split("\0"));
    for (const path of paths) if (!tracked.has(path)) throw missingScope(path);
  }
  return repository;
}

function hostedScanEnvironment(stateDirectory: string): Record<string, string> {
  const environment: Record<string, string> = {
    PATH: process.env["PATH"] ?? "",
    CODEX_SECURITY_STATE_DIR: resolve(stateDirectory),
  };
  for (const key of [
    "SYSTEMROOT",
    "WINDIR",
    "PATHEXT",
    "TMPDIR",
    "TEMP",
    "TMP",
  ])
    if (process.env[key] !== undefined) environment[key] = process.env[key];
  return environment;
}

export interface HostedScanOptions extends Omit<
  ScanExecutionOptions,
  "executor"
> {
  executor: HostedScanExecutor;
  /** @deprecated Automatic owner reports validate scan hints without additional inference. */
  ownerCodex?: {
    startThread(options: { model?: string; modelReasoningEffort?: string }): {
      run(
        input: string,
        options: { outputSchema?: unknown; signal?: AbortSignal },
      ): Promise<{ finalResponse: string }>;
    };
  };
}

/** Run one hosted scan. The host manages retries and reconciles its execution records. */
export function runHostedScan<Input extends HostedScanInput>(
  value: Input,
  options: Input["version"] extends 2
    ? ScanExecutionOptions & Pick<HostedScanOptions, "ownerCodex">
    : HostedScanOptions,
) {
  const hosted: HostedScanOptions = options;
  return runHostedScanInternal("sdk", value, hosted);
}

/** @internal */
export async function runHostedScanInternal(
  surface: CodexSecuritySurface,
  value: unknown,
  options: Pick<HostedScanOptions, "signal" | "onEvent"> & {
    executor: HostedExecutionOptions<
      ScanExecutionRequest | DeepScanExecutionRequest,
      unknown,
      unknown
    >["executor"] &
      Pick<HostedScanExecutor, "release">;
    diff?: string;
  },
) {
  const input = HostedScanInputSchema.parse(value);
  if (input.version === 3 && options.diff !== undefined)
    throw new HostedScanPreparationError(
      "scope_syntax",
      "Hosted Deep scans do not support diff targets.",
    );
  if (input.version === 3 && options.executor.release === undefined)
    throw new Error(
      "Hosted Deep scans require an executor with session release support.",
    );
  const deepScan =
    input.version === 3
      ? { ...DEFAULT_DEEP_SCAN_SETTINGS, ...input.deepScan }
      : undefined;
  const baseRevision = input.version === 2 ? input.baseRevision : undefined;
  const baseRef = options.diff ?? baseRevision;
  const excludePaths = normalizeHostedExclusions(input.scope?.excludePaths);
  const context = {
    repository: input.repository,
    revision: input.revision,
    ...(baseRevision && { baseRevision }),
    scope: {
      paths: normalizeHostedPaths(input.scope?.paths),
      ...(excludePaths.length ? { excludePaths } : {}),
    },
    identity: input.identity,
    ...(input.severityRubric === undefined
      ? {}
      : { severityRubric: input.severityRubric }),
  };
  if (
    baseRef !== undefined &&
    (context.scope.paths[0] !== "." || excludePaths.length > 0)
  )
    throw new HostedScanPreparationError(
      "scope_syntax",
      "Hosted diff scans cannot be combined with a path scope.",
    );
  let execution: ScanExecutionResult | undefined;
  const executions: DeepScanExecutionResult[] = [];
  const sessions = new Map<string, DeepScanExecutionResult | null>();
  let coordinatorStatus: "succeeded" | "failed" | "canceled" | undefined;
  const executionFields = (): {
    execution?: ScanExecutionResult;
    executions?: DeepScanExecutionResult[];
    mode?: "deep";
    deepScan?: typeof deepScan;
    coordinatorStatus?: typeof coordinatorStatus;
  } =>
    input.version === 3
      ? {
          mode: "deep",
          deepScan,
          executions,
          ...(coordinatorStatus === undefined ? {} : { coordinatorStatus }),
        }
      : execution === undefined
        ? {}
        : { execution };
  let pluginVersion: string | undefined;
  let scanId: string | undefined;
  let stoppedStatus: "canceled" | "failed" | undefined;
  let outputDirectory = resolve(input.outputDirectory);
  const base = () => ({
    version: input.version,
    ...context,
    outputDirectory,
    ...(scanId === undefined ? {} : { scanId }),
    ...(pluginVersion === undefined ? {} : { pluginVersion }),
    provenance: {
      cliVersion: VERSION,
      buildId: input.identity.buildId,
      ...(pluginVersion === undefined ? {} : { pluginVersion }),
    },
    ...executionFields(),
  });
  try {
    context.repository = await prepareHostedRepository(context, options.signal);
    if (baseRef !== undefined) {
      const resolvedBase = await resolveGitRef(
        context.repository,
        baseRef,
        options.signal,
      );
      if (baseRevision && resolvedBase !== baseRevision)
        throw new HostedScanPreparationError(
          "revision_mismatch",
          "Diff base does not match the frozen baseRevision.",
        );
      context.baseRevision = resolvedBase;
    }
  } catch (error) {
    if (
      options.signal?.aborted &&
      (Object.is(error, options.signal.reason) ||
        (error instanceof DOMException && error.name === "AbortError"))
    ) {
      const status = hostedScanFailureStatus(undefined, options.signal);
      return {
        ...base(),
        status,
        error: `${status === "canceled" ? "Canceled" : "Failed"} before checkout verification finished: ${errorMessage(error)}`,
        artifacts: [],
      };
    }
    throw error;
  }
  const onEvent = (event: ScanExecutionEvent) =>
    queueMicrotask(() => notify(() => options.onEvent?.(event)));
  const client = new CodexSecurity(
    {
      codexOverrides: {
        model: input.model,
        model_reasoning_effort: input.reasoningEffort,
      },
    },
    {
      environment: hostedScanEnvironment(input.stateDirectory),
      hostedScan: {
        context,
        ...(input.version === 3
          ? {
              deep: {
                onCoordinatorStatus(
                  status: "succeeded" | "failed" | "canceled",
                ) {
                  coordinatorStatus = status;
                },
              },
            }
          : {}),
        executor: {
          ...(options.executor.release && {
            async release(id: string) {
              // The host must reconcile uncertain work before freeing its session.
              const owner = sessions.get(id);
              if (owner && owner.status !== "acceptance_unknown")
                await options.executor.release!(id);
            },
          }),
          async run(value, runOptions) {
            pluginVersion = value.runtime.pluginVersion;
            if (value.version === 2) {
              execution = ScanExecutionResultSchema.parse(
                await options.executor.run(value, {
                  ...runOptions,
                  onEvent(event) {
                    const parsed = ScanExecutionEventSchema.safeParse(event);
                    if (parsed.success) runOptions.onEvent?.(parsed.data);
                  },
                }),
              );
              return execution;
            }

            // Reserve the receipt in dispatch order, before handing control to the host.
            const receipt: DeepScanExecutionResult = {
              requestId: value.requestId,
              status: "acceptance_unknown",
            };
            executions.push(receipt);
            if (value.resumeSessionId) {
              receipt.sessionId = value.resumeSessionId;
              sessions.set(value.resumeSessionId, receipt);
            }
            let conflict = false;
            const bindSession = (id: string) => {
              if (id === receipt.sessionId) return;
              if (receipt.sessionId || sessions.has(id)) {
                // Neither worker can safely release a disputed session.
                sessions.set(id, null);
                conflict = true;
                return;
              }
              receipt.sessionId = id;
              sessions.set(id, receipt);
            };
            let observing = true;
            try {
              const raw = await options.executor.run(value, {
                ...runOptions,
                onEvent(event) {
                  if (!observing) return;
                  const parsed =
                    HostedScanExecutionEventSchema.safeParse(event);
                  if (!parsed.success) return;
                  if (parsed.data.type === "session.started")
                    bindSession(parsed.data.sessionId);
                  if (!conflict) runOptions.onEvent?.(parsed.data);
                },
              });
              const { sessionId, ...result } =
                DeepScanExecutionResultSchema.parse(raw);
              if (result.requestId !== receipt.requestId)
                throw new Error(
                  "Execution response does not match the active request.",
                );
              if (sessionId) bindSession(sessionId);
              if (conflict)
                throw new Error(
                  "Execution response does not match the active session.",
                );
              return Object.assign(receipt, result);
            } finally {
              observing = false;
            }
          },
        },
        onEvent,
      },
      createCodex() {
        throw new Error("Local inference is unavailable in hosted mode.");
      },
    },
    { surface },
  );
  try {
    const { baseRevision, revision } = context;
    const result = await client.run(context.repository, {
      target: baseRevision
        ? DiffTarget.refs({ base: baseRevision, head: revision })
        : context.scope.paths[0] === "."
          ? "repository"
          : context.scope.paths.map((path) => `./${path}`),
      mode: input.version === 3 ? "deep" : "standard",
      ...deepScan,
      excludePaths,
      outputDir: outputDirectory,
      signal: options.signal,
      ownerSuggestions: input.ownerSuggestions,
      onOutputDirReady(path) {
        outputDirectory = path;
      },
      onScanRegistered(scan) {
        scanId = scan.scanId;
        outputDirectory = scan.scanDir;
      },
      onLifecycle(scan) {
        if (scan.status === "canceled" || scan.status === "failed")
          stoppedStatus = scan.status;
      },
      onTelemetry({ outcome }) {
        if (outcome === "canceled" || outcome === "failed")
          stoppedStatus ??= outcome;
      },
      onProgress(progress) {
        onEvent({ type: "progress", progress });
      },
      onActivity(activity) {
        onEvent({ type: "activity", activity });
      },
    });
    const { target } = result.manifest.scan;
    if (baseRevision)
      await validateCommittedDiffCheckout(context.repository, {
        kind: "refs",
        head: revision,
      });
    if (
      (baseRevision ? target.headRevision : target.revision) !== revision ||
      // Owner cancellation cannot invalidate an already sealed base scan.
      (await repositoryRevision(context.repository)) !== revision
    )
      throw new Error(
        "Checkout changed from the frozen revision during execution.",
      );
    if (
      baseRevision &&
      (target.kind !== "git_diff" || target.baseRevision !== baseRevision)
    )
      throw new Error("Completed artifacts do not match the requested diff.");
    if (
      !isDeepStrictEqual(
        [...result.manifest.scan.scope.includePaths].sort(comparePaths),
        context.scope.paths,
      ) ||
      !isDeepStrictEqual(
        [...result.manifest.scan.scope.excludePaths].sort(comparePaths),
        excludePaths,
      )
    )
      throw new Error("Completed artifacts do not match the requested scope.");
    const sources = result.manifest.scan["preservedSources"];
    const names = new Set([
      "scan-manifest.json",
      "findings.json",
      "report.md",
      ...result.manifest.scan.artifacts.map(({ path }) => path),
      ...(isRecord(sources) ? Object.keys(sources) : []),
    ]);
    if (result.ownerSuggestionsPath !== undefined)
      names.add("owner-suggestions.json");
    const artifacts = await digestScanFiles(
      outputDirectory,
      [...names].sort(),
      validatedFileDigests.get(result.manifest)!,
    );
    return {
      ...base(),
      status: "completed" as const,
      ...(result.ownerSuggestionsError === undefined
        ? {}
        : { ownerSuggestionsError: result.ownerSuggestionsError }),
      artifacts,
    };
  } catch (error) {
    // A late abort cannot turn a preparation or integrity error into cancellation.
    let signal = options.signal;
    if (error instanceof ScanExecutionError) execution = error.result;
    else if (!(error instanceof ScanInterruptedError)) signal = undefined;
    const status = executions.some(
      (receipt) => receipt.status === "acceptance_unknown",
    )
      ? "acceptance_unknown"
      : hostedScanFailureStatus(error, signal, execution);
    return {
      ...base(),
      // A late abort during cleanup cannot change an already committed failure.
      status:
        status === "acceptance_unknown" ? status : (stoppedStatus ?? status),
      error: errorMessage(error),
      artifacts: [],
    };
  } finally {
    try {
      await client.close();
    } catch (error) {
      onEvent({
        type: "activity",
        activity: {
          id: "runtime.cleanup",
          kind: "message",
          status: "failed",
          description: `Hosted scan cleanup failed: ${errorMessage(error)}`,
          paths: [],
        },
      });
    }
  }
}

export type HostedScanResult = Awaited<ReturnType<typeof runHostedScan>>;
