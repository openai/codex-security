import { z } from "zod";
import {
  findingIdMap,
  matchesStoredGroups,
  requireNeighborhood,
  serviceFinding,
  localNeighborhood,
  storedBody,
  type StoredFinding,
} from "./finding-schema.js";
import { environmentEntry } from "../auth.js";
import { abortable } from "../targets.js";
import type { Finding } from "../models.js";
import type {
  FindingEmbedding,
  FindingNeighborhood,
  FindingSearchScope,
  FindingStoreCommands,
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

type LocalInputs = {
  prepare: {
    findings: readonly Finding[];
    anchorRepositoryId: string;
    repositoryPath: string;
  };
  embed: {
    entries: readonly {
      findingId: string;
      cacheKey: string;
      embedding: FindingEmbedding;
    }[];
  };
  neighbors: FindingStoreCommands[typeof workbenchCommands.neighbors]["input"];
  commit: FindingStoreCommands[typeof workbenchCommands.commit]["input"];
};

// The adapter supplies scope. Local queries and commits also require cache keys.
type LocalPayload = {
  [K in keyof LocalInputs]: { action: K } & Omit<
    Required<LocalInputs[K]>,
    "scope"
  >;
}[keyof LocalInputs];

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
    const { model, dimensions, cacheNamespace, embedder } = embedding ?? {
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
    // Keep later vector checks bound to the same settings as the cache digest,
    // even if the caller updates its binding during an asynchronous batch.
    this.embedding = { model, dimensions, cacheNamespace, embedder };
    this.space = workflowDigest({
      version: 1,
      model,
      dimensions,
      namespace: cacheNamespace,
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
    const response = await this.command({
      action: "prepare",
      findings,
      anchorRepositoryId: repositoryId,
      repositoryPath: this.repositoryPath,
    });
    const { embedder } = this.embedding;
    return embedder instanceof OpenAiFindingEmbedder
      ? this.embedPrepared(findings, response, storedBody, embedder)
      : this.embedPrepared(findings, response, serviceFinding, embedder);
  }

  private async embedPrepared<T extends Pick<Finding, "findingId">>(
    findings: readonly Finding[],
    response: unknown,
    schema: z.ZodType<T>,
    embedder: { embed: (items: readonly T[]) => Promise<FindingEmbedding[]> },
  ) {
    const preparation = z
      .object({
        cacheKeys: findingIdMap(z.string()),
        findingsToEmbed: z.array(schema),
      })
      .safeParse(response);
    if (!preparation.success)
      throw new CodexSecurityError(
        "Local deduplication returned an invalid preparation.",
        {
          cause: preparation.error,
        },
      );
    const { cacheKeys, findingsToEmbed } = preparation.data;
    // Cached anchors and uncached repository peers must all have keys before embedding.
    const keyFor = (findingId: string) => {
      const key = cacheKeys[findingId];
      if (!Object.hasOwn(cacheKeys, findingId) || key === undefined)
        throw new CodexSecurityError(
          `Local deduplication returned no cache key for ${findingId}.`,
        );
      return key;
    };
    for (const { findingId } of findings) keyFor(findingId);
    const pending = findingsToEmbed.map((finding) => ({
      finding,
      findingId: finding.findingId,
      cacheKey: keyFor(finding.findingId),
    }));
    this.cacheKeys = cacheKeys;
    for (
      let offset = 0;
      offset < pending.length;
      offset += EMBEDDING_BATCH_SIZE
    ) {
      this.signal?.throwIfAborted();
      const batch = pending.slice(offset, offset + EMBEDDING_BATCH_SIZE);
      const embeddings = await abortable(() => {
        this.signal?.throwIfAborted();
        return embedder.embed(batch.map((entry) => entry.finding));
      }, this.signal);
      this.signal?.throwIfAborted();
      if (embeddings.length !== batch.length)
        throw new CodexSecurityError(
          "Embedding provider returned an invalid number of vectors.",
        );
      await this.command({
        action: "embed",
        entries: batch.map(({ findingId, cacheKey }, index) => {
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

  async potentialDuplicates(
    findingId: string,
  ): Promise<FindingNeighborhood<StoredFinding>> {
    const neighborhood = await this.command({
      action: "neighbors",
      findingId,
      cacheKeys: this.cacheKeys,
    });
    requireNeighborhood(neighborhood, findingId, localNeighborhood);
    return neighborhood;
  }

  async storeDedupeGroups(groups: readonly string[][]): Promise<void> {
    const submitted = groups.map((ids) => [...ids]);
    const reply = await this.command({
      action: "commit",
      groups: submitted,
      cacheKeys: this.cacheKeys,
    });
    if (!matchesStoredGroups(reply, submitted))
      throw new CodexSecurityError(
        "Local deduplication returned an invalid group acknowledgment.",
      );
  }

  private async command(payload: LocalPayload) {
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
