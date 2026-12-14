import { environmentEntry } from "../auth.js";
import { abortable, gitProtectionRoots } from "../targets.js";
import type { Finding } from "../models.js";
import type {
  FindingNeighborhood,
  FindingSearchScope,
} from "../finding-retrieval.js";
import { CodexSecurityError } from "../errors.js";
import type { SavedToolDiscovery } from "../saved-scan-bootstrap.js";
import { workflowDigest } from "../finding-workflow.js";
import {
  bundledPluginRoot,
  workbenchEnvironment,
  runWorkbench,
  type WorkbenchCommandOptions,
} from "../runtime.js";
import {
  OpenAiFindingEmbedder,
  DEFAULT_EMBEDDING,
  EMBEDDINGS_URL,
  usesOpenAiTokens,
  type EmbeddingEndpoint,
  type FindingEmbedder,
  type EmbeddingUsageObserver,
} from "../server/embeddings.js";
import { isRetryableHttpStatus, retryDelay, waitForRetry } from "./retry.js";

// Checkpoint bounded batches so a retry keeps completed work without one process per finding.
const EMBEDDING_BATCH_SIZE = 64;

/** One vector space and the adapter that produces its embeddings. */
export interface FindingEmbeddingBinding {
  readonly embedder: FindingEmbedder;
  readonly model: string;
  readonly dimensions: number;
  /** Identifies the provider/vector space and preprocessing version; exclude credentials. */
  readonly cacheNamespace: string;
}

function customEmbeddingEndpoint(env: NodeJS.ProcessEnv, url?: string) {
  const model = environmentEntry(
    env,
    "CODEX_SECURITY_EMBEDDINGS_MODEL",
  )?.trim();
  const size = environmentEntry(
    env,
    "CODEX_SECURITY_EMBEDDINGS_DIMENSIONS",
  )?.trim();
  if (model === undefined && size === undefined) return;
  const dimensions = Number(size);
  if (!model || !Number.isSafeInteger(dimensions) || dimensions <= 0)
    throw new CodexSecurityError(
      "Set CODEX_SECURITY_EMBEDDINGS_MODEL with CODEX_SECURITY_EMBEDDINGS_DIMENSIONS, a positive vector length.",
    );
  const endpoint = { model, dimensions, url: url ?? EMBEDDINGS_URL };
  if (
    !endpoint.url.trim() ||
    (url === undefined && !usesOpenAiTokens(endpoint))
  )
    throw new CodexSecurityError(
      "Set CODEX_SECURITY_EMBEDDINGS_URL to the full embeddings URL for this model.",
    );
  return endpoint;
}

function embeddingApiKey(env: NodeJS.ProcessEnv, custom?: EmbeddingEndpoint) {
  const key = environmentEntry(env, "CODEX_SECURITY_EMBEDDINGS_API_KEY");
  if (key !== undefined) return key.trim();
  // Preserve URL-only OpenAI proxies. Custom providers must opt in to bearer auth.
  if (custom && custom.url !== EMBEDDINGS_URL) return null;
  return [
    environmentEntry(env, "OPENAI_API_KEY"),
    environmentEntry(env, "CODEX_API_KEY"),
  ].find((value) => value?.trim());
}

/** Direct workbench adapter. Importing it starts no HTTP or MCP server. */
export class LocalDeduplication {
  private options?: Promise<Omit<WorkbenchCommandOptions, "python">>;
  private cacheKeys: Record<string, string> = {};
  private readonly space: string;
  private readonly embedding: FindingEmbeddingBinding;

  constructor(
    private readonly environment: NodeJS.ProcessEnv,
    private readonly scope: FindingSearchScope,
    private readonly repositoryPath: string,
    private readonly signal?: AbortSignal,
    private readonly workbench: typeof runWorkbench = runWorkbench,
    embedding?: FindingEmbeddingBinding,
    onEmbeddingUsage?: EmbeddingUsageObserver,
    private readonly nodeDiscovery?: SavedToolDiscovery,
  ) {
    const url = environmentEntry(environment, "CODEX_SECURITY_EMBEDDINGS_URL");
    const custom = embedding
      ? undefined
      : customEmbeddingEndpoint(environment, url);
    const endpoint = url || EMBEDDINGS_URL;
    this.embedding = embedding ?? {
      ...(custom ?? DEFAULT_EMBEDDING),
      cacheNamespace: endpoint,
      embedder: new OpenAiFindingEmbedder(
        embeddingApiKey(environment, custom),
        embeddingRequest,
        custom ?? endpoint,
        signal,
        onEmbeddingUsage,
      ),
    };
    // The digest keeps endpoint/namespace details out of persisted cache keys.
    this.space = workflowDigest({
      version: 1,
      model: this.embedding.model,
      dimensions: this.embedding.dimensions,
      namespace: this.embedding.cacheNamespace,
      ...(custom && !usesOpenAiTokens(custom) && { input: "text" }),
    });
  }

  get inputDigest(): string {
    return workflowDigest(this.cacheKeys);
  }

  async prepare(
    findings: readonly Finding[],
    repositoryId: string,
  ): Promise<void> {
    const result = await this.command({
      action: "prepare",
      findings,
      anchorRepositoryId: repositoryId,
      repositoryPath: this.repositoryPath,
    });
    this.cacheKeys = result["cacheKeys"] as Record<string, string>;
    const findingsToEmbed = result["findingsToEmbed"] as unknown as Finding[];
    for (
      let offset = 0;
      offset < findingsToEmbed.length;
      offset += EMBEDDING_BATCH_SIZE
    ) {
      this.signal?.throwIfAborted();
      const batch = findingsToEmbed.slice(
        offset,
        offset + EMBEDDING_BATCH_SIZE,
      );
      const embeddings = await abortable(() => {
        this.signal?.throwIfAborted();
        return this.embedding.embedder.embed(batch);
      }, this.signal);
      this.signal?.throwIfAborted();
      if (embeddings.length !== batch.length)
        throw new CodexSecurityError(
          "Embedding provider returned an invalid number of vectors.",
        );
      await this.command({
        action: "embed",
        entries: batch.map((finding, index) => ({
          findingId: finding.findingId,
          cacheKey: this.cacheKeys[finding.findingId],
          embedding: embeddings[index],
        })),
      });
    }
  }

  async potentialDuplicates(findingId: string): Promise<FindingNeighborhood> {
    return (await this.command({
      action: "neighbors",
      findingId,
      cacheKeys: this.cacheKeys,
    })) as unknown as FindingNeighborhood;
  }

  async storeDedupeGroups(groups: readonly string[][]): Promise<void> {
    await this.command({ action: "commit", groups, cacheKeys: this.cacheKeys });
  }

  private async command(payload: { action: string; [key: string]: unknown }) {
    this.signal?.throwIfAborted();
    this.options ??= (async () => {
      // Bun finds Node on PATH. Native Node helpers use the running process executable.
      if (
        process.versions["bun"] &&
        this.nodeDiscovery?.allowPathLookup === false
      )
        throw new CodexSecurityError(
          "Could not establish the saved checkout boundary for Node.js discovery. Run local deduplication with Node.js.",
        );
      const environment = workbenchEnvironment(this.environment);
      return {
        pluginRoot: await bundledPluginRoot(),
        stateDirectory: environment.CODEX_SECURITY_STATE_DIR,
        environment,
        signal: this.signal,
        protectedRoot: [
          ...(this.nodeDiscovery?.protectedRoots ?? []),
          this.repositoryPath,
          ...(await gitProtectionRoots(this.repositoryPath, this.signal)),
          ...(await gitProtectionRoots(process.cwd(), this.signal)),
        ],
        failureMessage: "Could not access local deduplication state",
      };
    })();
    const result = await this.workbench(
      await this.options,
      [
        payload.action === "neighbors"
          ? "find-potential-duplicates"
          : payload.action === "commit"
            ? "store-dedupe-groups"
            : "local-dedupe",
      ],
      JSON.stringify({
        ...payload,
        scope: this.scope,
        space: this.space,
        model: this.embedding.model,
        dimensions: this.embedding.dimensions,
        ...(this.scope.allRepositories
          ? {}
          : { repositoryId: this.scope.repositoryId }),
      }),
    );
    this.signal?.throwIfAborted();
    const code = result["error"];
    if (code !== undefined) {
      const message =
        code === "finding_changed"
          ? "Findings changed during local deduplication. Retry with a new workflow ID if resuming."
          : code === "target_mismatch"
            ? "The scan target does not match the approved local checkout. Use its original checkout or an explicitly configured findings service."
            : code === "finding_not_indexed"
              ? "A local finding has no complete document. Reimport its scan before deduplicating."
              : `Local deduplication failed: ${String(code)}.`;
      throw new CodexSecurityError(message);
    }
    return result;
  }
}

async function embeddingRequest(
  url: string,
  init: RequestInit,
): Promise<Response> {
  for (let attempt = 1; ; attempt++) {
    init.signal?.throwIfAborted();
    let headers: Headers | undefined;
    try {
      const response = await fetch(url, init);
      if (attempt === 3 || !isRetryableHttpStatus(response.status))
        return response;
      headers = response.headers;
      void response.body?.cancel().catch(() => undefined);
    } catch (error) {
      init.signal?.throwIfAborted();
      if (attempt === 3 || !(error instanceof TypeError)) throw error;
    }
    const delay = retryDelay(attempt, Math.random, {
      retryAfter: headers?.get("Retry-After"),
      serverDate: headers?.get("Date"),
    });
    await waitForRetry(delay, init.signal ?? undefined);
  }
}
