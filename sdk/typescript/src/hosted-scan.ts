import { isDeepStrictEqual } from "node:util";
import {
  digestScanFiles,
  safeScopePath,
  validatedFileDigests,
} from "./contract.js";
import { isRecord } from "./record.js";
import { VERSION } from "./version.js";
import { notify } from "./value.js";
import {
  hostedExecutionSchema,
  type HostedExecutionOptions,
  hostedScanFailureStatus,
  ScanExecutionError,
  type ScanExecutor,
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
import { safeDirectory } from "./multi-pass/environment.js";
import { runWorkbench } from "./runtime.js";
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
  trustedGitCommand,
  type GitEnvironment,
} from "./targets.js";
import { relativeWithin } from "./trusted-executable.js";

export const HostedScanInputSchema = hostedExecutionSchema.extend({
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

export type HostedScanInput = z.infer<typeof HostedScanInputSchema>;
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
  if (paths[0] === ".") return;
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
  environment: NodeJS.ProcessEnv,
  signal?: AbortSignal,
) {
  const repository = await normalizeRepository(input.repository, signal);
  const { executable, environment: caller } = await trustedGitCommand(
    repository,
    true,
    process.env,
    [],
    signal,
  );
  // Check HEAD with the same isolated configuration the workbench will use.
  // A missing ownership exception must fail before executor dispatch.
  const directory = await safeDirectory(repository, executable, caller, signal);
  const overrides = {
    // Frozen paths and diffs refer to the original objects, even with refs/replace.
    GIT_NO_REPLACE_OBJECTS: "1",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "safe.directory",
    GIT_CONFIG_VALUE_0: directory,
  };
  const git = { sourceEnvironment: environment, overrides };
  const head = await repositoryRevision(repository, signal, git);
  if (head !== input.revision)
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
      git,
    );
    const tracked = new Set(listing.split("\0"));
    for (const path of paths) if (!tracked.has(path)) throw missingScope(path);
  }
  return { repository, git };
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

export interface HostedScanOptions extends ScanExecutionOptions {
  executor: ScanExecutor;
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

/** Run one hosted Standard scan. The host manages retries and reconciles its execution records. */
export function runHostedScan(
  value: HostedScanInput,
  options: HostedScanOptions,
) {
  return runHostedScanInternal("sdk", value, options);
}

/** @internal */
export async function runHostedScanInternal(
  surface: CodexSecuritySurface,
  value: unknown,
  options: Pick<HostedScanOptions, "signal" | "onEvent"> & {
    executor: HostedExecutionOptions<
      ScanExecutionRequest,
      unknown,
      unknown
    >["executor"];
    diff?: string;
  },
) {
  const input = HostedScanInputSchema.parse(value);
  const baseRef = options.diff ?? input.baseRevision;
  const excludePaths = normalizeHostedExclusions(input.scope?.excludePaths);
  const context = {
    repository: input.repository,
    revision: input.revision,
    ...(input.baseRevision && { baseRevision: input.baseRevision }),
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
  let pluginVersion: string | undefined;
  let scanId: string | undefined;
  let stoppedStatus: "canceled" | "failed" | undefined;
  let outputDirectory = resolve(input.outputDirectory);
  const base = () => ({
    version: 2 as const,
    ...context,
    outputDirectory,
    ...(scanId === undefined ? {} : { scanId }),
    ...(pluginVersion === undefined ? {} : { pluginVersion }),
    provenance: {
      cliVersion: VERSION,
      buildId: input.identity.buildId,
      ...(pluginVersion === undefined ? {} : { pluginVersion }),
    },
    ...(execution === undefined ? {} : { execution }),
  });
  const environment = hostedScanEnvironment(input.stateDirectory);
  let git: GitEnvironment;
  try {
    ({ repository: context.repository, git } = await prepareHostedRepository(
      context,
      environment,
      options.signal,
    ));
    if (baseRef !== undefined) {
      const resolvedBase = await resolveGitRef(
        context.repository,
        baseRef,
        options.signal,
        git,
      );
      if (input.baseRevision && resolvedBase !== input.baseRevision)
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
      environment,
      hostedScan: {
        git,
        context,
        executor: {
          async run(value, runOptions) {
            pluginVersion = value.runtime.pluginVersion;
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
          },
        },
        onEvent,
      },
      // Git in the workbench must accept the checkout that Git accepted above.
      // The executor has its own configuration, so its request omits this one.
      runWorkbench: (command, args, input) =>
        runWorkbench(
          {
            ...command,
            environment: { ...command.environment, ...git.overrides },
          },
          args,
          input,
        ),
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
      mode: "standard",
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
      await validateCommittedDiffCheckout(
        context.repository,
        {
          kind: "refs",
          head: revision,
        },
        undefined,
        git,
      );
    if (
      (baseRevision ? target.headRevision : target.revision) !== revision ||
      // Owner cancellation cannot invalidate an already sealed base scan.
      (await repositoryRevision(context.repository, undefined, git)) !==
        revision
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
    const status = hostedScanFailureStatus(error, signal, execution);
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
