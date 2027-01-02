import type { StoredFinding } from "./finding-schema.js";
import { loadContractWithScanDirectory } from "../contract.js";
import type { CodexSecuritySurface } from "../api.js";
import { environmentEntry } from "../auth.js";
import {
  bundledPluginRoot,
  type runWorkbench,
  type StartCodex,
  codexSecurityStateDirectory,
  canonicalizeModelSafePath,
} from "../runtime.js";
import {
  resolveCompletedScan,
  type SavedScanDependencies,
} from "../saved-scan.js";
import { savedScanWorkbench } from "../saved-scan-bootstrap.js";
import { CodexReviewRunner, reviewSqliteHome } from "./codex-review.js";
import { mkdir } from "node:fs/promises";
import { isWithin } from "../trusted-executable.js";
import {
  FindingDeduplicator,
  deduplicationConcurrency,
  type DeduplicationResult,
} from "./deduplication.js";
import {
  CodexGroupingReviewer,
  type DeduplicationReviewer,
} from "./deduplication-reviewer.js";
import { FindingsClient, type FindingsRequest } from "../findings-client.js";
import type { waitForRetry } from "./retry.js";
import type { FindingSearchScope } from "../finding-store.js";
import {
  FindingWorkflow,
  scanArtifactDigest,
  workflowDestination,
} from "../finding-workflow.js";
import { publishScanToCustomInternal } from "../custom-publish.js";
import type { WorkflowStages } from "../workflow-receipts.js";
import {
  CheckpointedReviewRunner,
  reviewSettingsDigest,
} from "./checkpointed-review.js";
import { normalizeRepository } from "../targets.js";
import { LocalDeduplication, type FindingEmbeddingBinding } from "./local.js";
import type { EmbeddingUsageObserver } from "../server/embeddings.js";
import { configuredCodexHome, readCodexHomeConfig } from "../auth.js";
import { CodexSecurityError } from "../errors.js";
import { comparisonEnvironment } from "../scan-comparison.js";
import { isDeepStrictEqual } from "node:util";
import { isRecord } from "../record.js";
import { resolveCodexProfile, type JsonObject } from "../config.js";
import {
  savedSourceContext,
  type FindingSourceContext,
} from "./deduplication-prompts.js";
import {
  emitDiagnostic,
  type DeduplicationDiagnosticObserver,
} from "./diagnostics.js";

function ownEntry<T>(values: Record<string, T> | undefined, id: string) {
  return values && Object.hasOwn(values, id) ? values[id] : undefined;
}

export interface DeduplicateScanOptions {
  /** Resume the named findings workflow; remote mode includes custom publication. */
  workflowId?: string;
  /** Optional Findings API. Omit to prepare and deduplicate findings in local SQLite. */
  findingsUrl?: string;
  /** Custom vector space for local deduplication; cannot be combined with findingsUrl. */
  embedding?: FindingEmbeddingBinding;
  /** Search all repositories instead of the scan's targetId. Defaults to false. */
  allRepositories?: boolean;
  /** Shared concurrency limit for deduplication jobs. Defaults to 8. */
  concurrency?: number;
  /** Best-effort progress and native review diagnostics; observer failures are ignored. */
  onDiagnostic?: DeduplicationDiagnosticObserver;
  /** Built-in local embedding batch usage; excluded from scan model-token totals. */
  onEmbeddingUsage?: EmbeddingUsageObserver;
  signal?: AbortSignal;
}

export interface DeduplicateScanDirectoryOptions extends DeduplicateScanOptions {
  /** Local repository checkout used to review duplicate candidates. */
  repository: string;
  /** Require the sealed artifacts to belong to this scan. */
  expectedScanId?: string;
}

export interface DeduplicateScanResult extends DeduplicationResult {
  scanId: string;
  /** One finding from this scan for each entry in uniqueFindingIds, in the same order. */
  scanRepresentativeFindingIds: string[];
}

/** Review a saved scan against embedding candidates and persist accepted duplicate groups. */
export async function deduplicateScan(
  scanId: string,
  options: DeduplicateScanOptions,
): Promise<DeduplicateScanResult> {
  return await deduplicateScanInternal(scanId, options);
}

/** Review a complete, sealed scan directory without resolving local scan history. */
export async function deduplicateScanDirectory(
  scanDirectory: string,
  options: DeduplicateScanDirectoryOptions,
): Promise<DeduplicateScanResult> {
  return await deduplicateScanDirectoryInternal(scanDirectory, options);
}

type DeduplicateScanDependencies = Partial<SavedScanDependencies> & {
  surface?: CodexSecuritySurface;
  environment?: NodeJS.ProcessEnv;
  reviewer?: DeduplicationReviewer<StoredFinding>;
  reviewRunner?: Pick<CodexReviewRunner, "run">;
  startReviewCodex?: StartCodex;
  resolveReviewEnvironment?: typeof comparisonEnvironment;
  fetch?: FindingsRequest;
  waitForRetry?: typeof waitForRetry;
};

function snapshotOptions(options: DeduplicateScanOptions) {
  return {
    findingsUrl: options.findingsUrl,
    workflowId: options.workflowId,
    embedding: options.embedding,
    allRepositories: options.allRepositories,
    concurrency: options.concurrency,
    onDiagnostic: options.onDiagnostic,
    onEmbeddingUsage: options.onEmbeddingUsage,
    signal: options.signal,
  };
}

/** @internal */
export async function deduplicateScanDirectoryInternal(
  scanDirectory: string,
  selection: DeduplicateScanDirectoryOptions,
  dependencies: DeduplicateScanDependencies = {},
): Promise<DeduplicateScanResult> {
  const { repository, expectedScanId } = selection;
  const options = snapshotOptions(selection);
  options.signal?.throwIfAborted();
  deduplicationConcurrency(options.concurrency);
  return await deduplicateResolvedScan(
    scanDirectory,
    await normalizeRepository(repository, options.signal),
    expectedScanId,
    options,
    dependencies,
    await bundledPluginRoot(),
    true,
  );
}

/** @internal */
export async function deduplicateScanInternal(
  scanId: string,
  options: DeduplicateScanOptions,
  dependencies: DeduplicateScanDependencies = {},
): Promise<DeduplicateScanResult> {
  options = snapshotOptions(options);
  options.signal?.throwIfAborted();
  deduplicationConcurrency(options.concurrency);
  const environment = dependencies.environment ?? process.env;
  const pluginRoot = await bundledPluginRoot();
  const bootstrap = dependencies.runWorkbench
    ? undefined
    : await savedScanWorkbench(scanId, {
        environment,
        pluginRoot,
        currentDirectory: dependencies.currentDirectory?.() ?? process.cwd(),
        signal: options.signal,
      });
  const scan = await resolveCompletedScan(scanId, {
    currentDirectory: dependencies.currentDirectory ?? (() => process.cwd()),
    runWorkbench:
      bootstrap ??
      ((args, input) =>
        dependencies.runWorkbench!(args, input, options.signal)),
  });
  return await deduplicateResolvedScan(
    scan.scanDir,
    scan["targetPath"] as string,
    scan.scanId,
    options,
    bootstrap
      ? {
          ...dependencies,
          environment: bootstrap.environment,
          runWorkbench: bootstrap,
        }
      : dependencies,
    pluginRoot,
    false,
  );
}

async function deduplicateResolvedScan(
  selectedDirectory: string,
  repositoryPath: string,
  expectedScanId: string | undefined,
  options: DeduplicateScanOptions,
  dependencies: DeduplicateScanDependencies,
  pluginRoot: string,
  bindRepository: boolean,
): Promise<DeduplicateScanResult> {
  const environment = dependencies.environment ?? process.env;
  if (options.embedding !== undefined && options.findingsUrl !== undefined)
    throw new CodexSecurityError(
      "Custom embeddings are only supported for local deduplication.",
    );
  const { contract, scanDirectory } = await loadContractWithScanDirectory(
    selectedDirectory,
    {
      pluginRoot,
      expectedScanId,
      signal: options.signal,
    },
  );
  const scanId = contract.manifest.scan.id;
  const repositoryId = contract.manifest.scan.target.targetId;
  const scope: FindingSearchScope =
    options.allRepositories === true
      ? { allRepositories: true }
      : { repositoryId };
  const injectedWorkbench = dependencies.runWorkbench;
  const workbench: typeof runWorkbench | undefined =
    injectedWorkbench &&
    (({ signal }, args, input) =>
      injectedWorkbench(args, input, signal ?? options.signal));
  const local =
    options.findingsUrl === undefined
      ? new LocalDeduplication(
          environment,
          scope,
          repositoryPath,
          options.signal,
          workbench,
          options.embedding,
          options.onEmbeddingUsage,
        )
      : undefined;
  const client =
    local ??
    new FindingsClient(
      options.findingsUrl!,
      options.signal,
      dependencies.fetch,
      { wait: dependencies.waitForRetry },
    );
  const workflow =
    options.workflowId === undefined
      ? undefined
      : new FindingWorkflow(options.workflowId, environment, workbench, {
          protectedRoot: [repositoryPath, scanDirectory],
        });
  if (workflow) {
    await workflow.protectArtifacts(scanDirectory);
    await workflow.bind({
      ...(bindRepository ? { repositoryPath } : {}),
      scanId,
      scanDir: scanDirectory,
      artifactDigest: scanArtifactDigest(contract),
      destination: local
        ? `sqlite:${codexSecurityStateDirectory(environment)}`
        : workflowDestination(options.findingsUrl!),
      scope,
    });
    await workflow.complete("scan", null);
    if (!local)
      await publishScanToCustomInternal(
        scanDirectory,
        {
          findingsUrl: options.findingsUrl!,
          workflowId: options.workflowId,
          expectedScanId: scanId,
          signal: options.signal,
        },
        {
          environment,
          fetch: dependencies.fetch,
          runWorkbench: workbench,
        },
      );
  }
  const selectedFindingIds = new Set(
    contract.findings.findings.map((finding) => finding.findingId),
  );
  function scanResult(
    result: DeduplicationResult & { scanRepresentativeFindingIds?: string[] },
  ): DeduplicateScanResult {
    const invalid = () =>
      new CodexSecurityError(
        "Saved deduplication does not match the sealed scan.",
      );
    // Each group replaces its scan-local members with one ranked representative.
    const representatives = new Map(
      Array.from(selectedFindingIds, (id) => [id, id]),
    );
    // One review partitions findings, even though separate reviews can overlap.
    const grouped = new Set<string>();
    for (const group of result.duplicateGroups) {
      const representative = group.find((id) => selectedFindingIds.has(id));
      const [canonical] = group;
      if (!canonical || !representative) throw invalid();
      for (const id of group) {
        if (!id || grouped.has(id)) throw invalid();
        grouped.add(id);
        representatives.delete(id);
      }
      representatives.set(canonical, representative);
    }
    const localIds = result.uniqueFindingIds.map((id) => {
      const local = representatives.get(id);
      if (!local) throw invalid();
      representatives.delete(id);
      return local;
    });
    const saved = result.scanRepresentativeFindingIds;
    if (representatives.size || (saved && !isDeepStrictEqual(saved, localIds)))
      throw invalid();
    return { ...result, scanId, scanRepresentativeFindingIds: localIds };
  }
  const dedupe = async (saved?: WorkflowStages["dedupe"]) => {
    if (local) {
      await (
        workflow ?? new FindingWorkflow(scanId, environment)
      ).protectArtifacts(scanDirectory);
      emitDiagnostic(options.onDiagnostic, { event: "preparation.started" });
      await local.prepare(contract.findings.findings, repositoryId);
      emitDiagnostic(options.onDiagnostic, { event: "preparation.completed" });
    }
    if (workflow && saved?.pendingWrite && saved.result) {
      const { groups, local: prepared } = saved.pendingWrite;
      if (
        local &&
        (prepared?.inputDigest !== local.inputDigest ||
          !isDeepStrictEqual(
            prepared.source,
            await workflow.sourceSnapshot(repositoryPath, {
              gitDisabled: prepared.gitDisabled,
              privateStatePaths: prepared.source.privateStatePaths,
            }),
          ))
      ) {
        throw new CodexSecurityError(
          "Local deduplication inputs changed. Use a new workflow ID to review them.",
        );
      }
      const result = scanResult(saved.result);
      await client.storeDedupeGroups(groups);
      return result;
    }
    const { reviewer } = dependencies;
    const originalCodexHome = configuredCodexHome(environment);
    const reviewEnvironment = reviewer
      ? environment
      : await (dependencies.resolveReviewEnvironment ?? comparisonEnvironment)(
          environment,
          undefined,
          options.signal,
        );
    const reviewConfiguration = reviewer
      ? {}
      : await modelConfigurationForReview(
          environment,
          reviewEnvironment,
          options.signal,
        );
    const runner =
      dependencies.reviewRunner ??
      new CodexReviewRunner(
        reviewEnvironment,
        dependencies.startReviewCodex,
        options.signal,
        repositoryPath,
        undefined,
        options.onDiagnostic,
        dependencies.surface ?? "sdk",
        originalCodexHome,
      );
    const privateStatePaths: string[] = [];
    if (workflow && !reviewer) {
      const root = await canonicalizeModelSafePath(repositoryPath);
      const sqliteHome = await canonicalizeModelSafePath(
        reviewSqliteHome(reviewEnvironment, reviewConfiguration),
      );
      if (isWithin(root, sqliteHome)) {
        if (isWithin(sqliteHome, root))
          throw new CodexSecurityError(
            "Native SQLite storage must not be the reviewed repository root when checkpointing deduplication.",
          );
        // Create missing private parents before capturing source; native startup owns the database files.
        await mkdir(sqliteHome, { recursive: true, mode: 0o700 });
        privateStatePaths.push(sqliteHome);
      }
    }
    const source = workflow
      ? await workflow.sourceSnapshot(repositoryPath, { privateStatePaths })
      : undefined;
    const checkpoints =
      workflow && source
        ? new CheckpointedReviewRunner(
            workflow,
            runner,
            source,
            scope,
            await reviewSettingsDigest(reviewEnvironment, reviewConfiguration),
            options.onDiagnostic,
          )
        : undefined;
    // Two queries can return different observations of the same finding ID.
    const sources = new WeakMap<StoredFinding, FindingSourceContext>();
    const deduplicator = new FindingDeduplicator(
      {
        potentialDuplicates: async (findingId) => {
          const neighborhood = await client.potentialDuplicates(
            findingId,
            scope,
          );

          if (reviewer) return neighborhood;
          const { finding, potentialDuplicates } = neighborhood;
          for (const item of [finding, ...potentialDuplicates]) {
            const id = item.findingId;
            const inScope =
              scope.repositoryId !== undefined || selectedFindingIds.has(id);
            sources.set(item, {
              repositoryIds:
                ownEntry(neighborhood.repositoryIds, id) ??
                (inScope ? [repositoryId] : []),
              sourceSnapshot: ownEntry(neighborhood.sourceSnapshots, id),
            });
          }
          return neighborhood;
        },
      },
      // Injected callbacks can edit their inputs. Built-in reviews need the
      // original objects to look up their saved source associations.
      reviewer
        ? {
            screen: (items) => reviewer.screen(structuredClone(items)),
            reviewPair: (items) => reviewer.reviewPair(structuredClone(items)),
          }
        : new CodexGroupingReviewer(
            checkpoints ?? runner,
            reviewConfiguration,
            (findings) => savedSourceContext(repositoryId, findings, sources),
          ),
      options.signal,
      options.concurrency,
    );
    const reviewed = await deduplicator.run([...selectedFindingIds]);
    await checkpoints?.assertSourceUnchanged();
    options.signal?.throwIfAborted();
    const result = scanResult(reviewed);
    if (workflow && source)
      await workflow.prepareDedupe(result, {
        groups: result.duplicateGroups,
        ...(local
          ? {
              local: {
                inputDigest: local.inputDigest,
                source,
                gitDisabled:
                  environmentEntry(environment, "CODEX_SECURITY_GIT") === "",
              },
            }
          : {}),
      });
    await client.storeDedupeGroups(result.duplicateGroups);
    return result;
  };
  const result = workflow
    ? scanResult(await workflow.run("dedupe", dedupe))
    : await dedupe();
  options.signal?.throwIfAborted();
  return result;
}

async function modelConfigurationForReview(
  source: NodeJS.ProcessEnv,
  effective: NodeJS.ProcessEnv,
  signal?: AbortSignal,
): Promise<JsonObject> {
  const selected = resolveCodexProfile(
    await readCodexHomeConfig(effective, signal),
  );
  if (configuredCodexHome(source) === configuredCodexHome(effective))
    return selected;
  const ambient = resolveCodexProfile(
    await readCodexHomeConfig(source, signal),
  );
  const providerIdentity = (config: JsonObject) => {
    const provider = config["model_provider"] ?? "openai";
    const definitions = config["model_providers"];
    const definition =
      typeof provider === "string" &&
      isRecord(definitions) &&
      isRecord(definitions[provider])
        ? definitions[provider]
        : undefined;
    return {
      provider,
      baseUrl: definition?.["base_url"],
      wireApi: definition?.["wire_api"] ?? "responses",
      openaiBaseUrl:
        provider === "openai" ? config["openai_base_url"] : undefined,
    };
  };
  // A managed sign-in home can contain only authentication/runtime settings.
  // Keep compatible caller model choices without crossing provider namespaces.
  if (
    isDeepStrictEqual(providerIdentity(ambient), providerIdentity(selected))
  ) {
    for (const key of ["model", "model_reasoning_effort"])
      if (selected[key] === undefined && ambient[key] !== undefined)
        selected[key] = ambient[key];
  }
  return selected;
}
