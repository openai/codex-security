import { environmentEntry } from "../auth.js";
import { abortable } from "../targets.js";
import type { Finding } from "../models.js";
import type {
  FindingEmbedding,
  FindingNeighborhood,
  FindingSearchScope,
  FindingStoreCommands,
  StoreCommand,
} from "../finding-store.js";
import { CodexSecurityError } from "../errors.js";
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

const workbenchCommands = {
  prepare: "local-dedupe",
  embed: "local-dedupe",
  neighbors: "find-potential-duplicates",
  commit: "store-dedupe-groups",
} as const;

type LocalCommands = {
  prepare: StoreCommand<
    {
      findings: readonly Finding[];
      anchorRepositoryId: string;
      repositoryPath: string;
    },
    { cacheKeys: Record<string, string>; findingsToEmbed: Finding[] }
  >;
  embed: StoreCommand<
    {
      entries: readonly {
        findingId: string;
        cacheKey: string;
        embedding: FindingEmbedding;
      }[];
    },
    Record<string, never>
  >;
  neighbors: FindingStoreCommands[typeof workbenchCommands.neighbors];
  commit: FindingStoreCommands[typeof workbenchCommands.commit];
};

// The adapter supplies scope. Local queries and commits also require cache keys.
type LocalPayload<Action extends keyof LocalCommands> = {
  [K in Action]: { action: K } & Omit<
    Required<LocalCommands[K]["input"]>,
    "scope"
  >;
}[Action];

/** Direct workbench adapter. Importing it starts no HTTP or MCP server. */
export class LocalDeduplication {
  private options?: Promise<WorkbenchCommandOptions>;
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
    const { cacheKeys, findingsToEmbed } = await this.command({
      action: "prepare",
      findings,
      anchorRepositoryId: repositoryId,
      repositoryPath: this.repositoryPath,
    });
    this.cacheKeys = cacheKeys;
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
        entries: batch.map(({ findingId }, index) => {
          const cacheKey = cacheKeys[findingId];
          if (typeof cacheKey !== "string")
            throw new CodexSecurityError(
              `Local deduplication returned no cache key for ${findingId}.`,
            );
          const embedding = embeddings[index];
          if (embedding === undefined)
            throw new CodexSecurityError(
              `Embedding provider returned no vector for ${findingId}.`,
            );
          return { findingId, cacheKey, embedding };
        }),
      });
    }
  }

  async potentialDuplicates(findingId: string): Promise<FindingNeighborhood> {
    return this.command({
      action: "neighbors",
      findingId,
      cacheKeys: this.cacheKeys,
    });
  }

  async storeDedupeGroups(groups: readonly string[][]): Promise<void> {
    await this.command({ action: "commit", groups, cacheKeys: this.cacheKeys });
  }

  private async command<Action extends keyof LocalCommands>(
    payload: LocalPayload<Action>,
  ): Promise<LocalCommands[Action]["output"]> {
    this.signal?.throwIfAborted();
    this.options ??= (async () => {
      const environment = workbenchEnvironment(this.environment);
      return {
        pluginRoot: await bundledPluginRoot(),
        stateDirectory: environment.CODEX_SECURITY_STATE_DIR,
        environment,
        signal: this.signal,
        protectedRoot: this.repositoryPath,
        failureMessage: "Could not access local deduplication state",
      };
    })();
    const result = await this.workbench(
      await this.options,
      [workbenchCommands[payload.action]],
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
    return result as LocalCommands[Action]["output"];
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
