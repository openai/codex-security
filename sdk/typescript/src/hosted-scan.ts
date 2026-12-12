import { hash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import {
  digestScanFiles,
  safeScopePath,
  validatedFileDigests,
} from "./contract.js";
import { isRecord } from "./record.js";
import { VERSION } from "./version.js";
import {
  hostedScanFailureStatus,
  ScanExecutionError,
  type ScanExecutor,
  type ScanExecutionResult,
  type ScanExecutionEvent,
  type ScanExecutionRequest,
} from "./scan-executor.js";
export type { ScanExecutor, ScanExecutionRequest } from "./scan-executor.js";
import { realpath } from "node:fs/promises";
import { isAbsolute, posix, relative, resolve, sep } from "node:path";
import { z } from "zod";
import { CodexSecurity, type CodexSecuritySurface } from "./api.js";
import { severityRubricSnapshotSchema } from "./classify-severity-records.js";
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
  resolveTargetPath,
} from "./targets.js";
import { isWithin } from "./trusted-executable.js";

const commitId = z.string().regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/);

export const HostedScanInputSchema = z.strictObject({
  version: z.literal(2),
  repository: z.string().min(1),
  revision: commitId,
  baseRevision: commitId.optional(),
  scope: z
    .strictObject({
      paths: z.array(z.string().min(1)).min(1),
      excludePaths: z.array(z.string().min(1)).optional(),
    })
    .optional(),
  outputDirectory: z.string().min(1),
  stateDirectory: z.string().min(1),
  model: z.string().min(1),
  reasoningEffort: z.string(),
  severityRubric: severityRubricSnapshotSchema
    .refine(
      ({ markdown, sha256 }) => hash("sha256", markdown) === sha256,
      "Rubric SHA-256 does not match its exact UTF-8 Markdown.",
    )
    .optional(),
  ownerSuggestions: z.boolean().optional(),
  identity: z.strictObject({
    runId: z.string().min(1),
    attemptId: z.string().min(1),
    buildId: z.string().min(1),
  }),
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
    const selected = resolve(repository, path);
    const target = await abortable(
      () => realpath(selected).catch(nullIfMissingPath),
      signal,
    );
    if (target === null) throw missingScope(path);
    if (!isWithin(repository, target))
      throw new HostedScanPreparationError(
        "scope_outside_repository",
        `${path} resolves outside the repository.`,
      );
    if (target !== selected) {
      const canonical =
        relative(repository, target).split(sep).join("/") || ".";
      throw new HostedScanPreparationError(
        "scope_alias",
        `${path} resolves to ${canonical}. Use the canonical repository path and start a new scan.`,
      );
    }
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
    if (process.env[key] !== undefined) environment[key] = process.env[key]!;
  return environment;
}

export interface HostedScanOptions {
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
  signal?: AbortSignal;
  onEvent?: (event: ScanExecutionEvent) => void;
}

/** One invocation, with only scan-domain state. The host decides retry/reconciliation. */
export function runHostedScan(
  value: HostedScanInput,
  options: HostedScanOptions,
) {
  return runHostedScanInternal("sdk", value, options);
}

/** @internal */
export async function runHostedScanInternal(
  surface: CodexSecuritySurface,
  value: HostedScanInput,
  options: HostedScanOptions & { diff?: string },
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
  let request: ScanExecutionRequest | undefined;
  let scanId: string | undefined;
  let stoppedStatus: "canceled" | "failed" | undefined;
  let outputDirectory = resolveTargetPath(input.outputDirectory);
  const base = () => ({
    version: 2 as const,
    ...context,
    outputDirectory,
    ...(scanId === undefined ? {} : { scanId }),
    ...(request === undefined
      ? {}
      : {
          pluginVersion: request.runtime.pluginVersion,
        }),
    provenance: {
      cliVersion: VERSION,
      buildId: input.identity.buildId,
      ...(request === undefined
        ? {}
        : { pluginVersion: request.runtime.pluginVersion }),
    },
    ...(execution === undefined ? {} : { execution }),
  });
  try {
    context.repository = await prepareHostedRepository(context, options.signal);
    if (baseRef !== undefined) {
      const resolvedBase = await resolveGitRef(
        context.repository,
        baseRef,
        options.signal,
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
  const onEvent = (event: ScanExecutionEvent): void => {
    void Promise.resolve()
      .then(() => options.onEvent?.(event))
      .catch(() => {});
  };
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
        executor: {
          async run(value, runOptions) {
            request = value;
            execution = await options.executor.run(value, runOptions);
            return execution;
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
    let targetWarning: string | undefined;
    const result = await client.run(context.repository, {
      onWarning(warning, details) {
        if (details?.kind === "target_changed") targetWarning ??= warning;
      },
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
    if (targetWarning !== undefined) throw new Error(targetWarning);
    const { target } = result.manifest.scan;
    if (target.kind === "git_worktree")
      throw new Error("Checkout contents differ from the frozen revision.");
    if (baseRevision)
      await validateCommittedDiffCheckout(context.repository, {
        kind: "refs",
        paths: [],
        base: baseRevision,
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
