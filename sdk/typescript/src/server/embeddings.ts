import { errorMessage } from "../errors.js";
import { embeddingNorm } from "../finding-store.js";
import type { Finding } from "../models.js";
import { VERSION } from "../version.js";
import { createEmbeddingEncoder } from "./embedding-tokenizer.js";
import { FindingsError } from "./errors.js";
import type { FindingEmbedding } from "./storage.js";

export const EMBEDDING_MODEL = "text-embedding-3-large";
export const EMBEDDING_DIMENSIONS = 1536;
export const EMBEDDINGS_URL = "https://api.openai.com/v1/embeddings";
export const DEFAULT_EMBEDDING = {
  model: EMBEDDING_MODEL,
  dimensions: EMBEDDING_DIMENSIONS,
} as const;
const MAX_INPUT_TOKENS = 8192;
const MAX_REQUEST_TOKENS = 300_000;
const MAX_REQUEST_INPUTS = 2048;

export interface FindingEmbedder {
  embed(findings: readonly Finding[]): Promise<FindingEmbedding[]>;
}

/** One embedding batch, separate from scan model-token accounting. */
export interface EmbeddingUsageObservation {
  model: string;
  /** Number of inputs in this batch, including chunks of long findings. */
  inputCount: number;
  /** Provider-reported input tokens; null means the response did not supply them. */
  inputTokens: number | null;
  /** Batch request and decoding outcome; final vector pooling belongs to embed(). */
  outcome: "completed" | "failed" | "canceled";
  durationMs: number;
}

export type EmbeddingUsageObserver = (
  observation: Readonly<EmbeddingUsageObservation>,
) => void;

interface Chunk {
  findingIndex: number;
  input: number[] | string;
}

function* tokenChunks(tokens: number[]) {
  for (let start = 0; start < tokens.length; start += MAX_INPUT_TOKENS)
    yield tokens.slice(start, start + MAX_INPUT_TOKENS);
}

/** Full OpenAI-compatible endpoint and expected embedding space. */
export interface EmbeddingEndpoint {
  url: string;
  model: string;
  dimensions: number;
}

// OpenAI v3 accepts cl100k_base token IDs and shortened vectors directly.
// A gateway serving the same model may require text.
export function usesOpenAiTokens(endpoint: EmbeddingEndpoint): boolean {
  return (
    endpoint.url === EMBEDDINGS_URL &&
    (endpoint.model === EMBEDDING_MODEL ||
      endpoint.model === "text-embedding-3-small")
  );
}

export class OpenAiFindingEmbedder implements FindingEmbedder {
  private readonly encode;
  private readonly url;
  private readonly model;
  private readonly dimensions;

  constructor(
    private readonly apiKey:
      string | (() => string | Promise<string>) | null | undefined,
    private readonly request: (
      url: string,
      init: RequestInit,
    ) => Promise<Response> = fetch,
    endpoint: string | EmbeddingEndpoint = EMBEDDINGS_URL,
    private readonly signal?: AbortSignal,
    private readonly onUsage?: EmbeddingUsageObserver,
  ) {
    const { url, model, dimensions } =
      typeof endpoint === "string"
        ? { url: endpoint, ...DEFAULT_EMBEDDING }
        : endpoint;
    this.url = url;
    this.model = model;
    this.dimensions = dimensions;
    this.encode =
      typeof endpoint === "string" || usesOpenAiTokens(endpoint)
        ? createEmbeddingEncoder()
        : undefined;
  }

  async embed<T extends Pick<Finding, "findingId">>(
    findings: readonly T[],
  ): Promise<FindingEmbedding[]> {
    if (findings.length === 0) return [];
    // null explicitly selects an endpoint without bearer authentication.
    if (this.apiKey !== null && !this.apiKey) {
      throw new FindingsError(
        "embedding_unavailable",
        this.apiKey === ""
          ? "CODEX_SECURITY_EMBEDDINGS_API_KEY is empty. Set it or unset it."
          : "Set CODEX_SECURITY_EMBEDDINGS_API_KEY, OPENAI_API_KEY or CODEX_API_KEY to generate embeddings.",
      );
    }

    const vectors: number[][] = findings.map(() => []);
    let chunks: Chunk[] = [];
    let requestTokens = 0;
    for (const [findingIndex, finding] of findings.entries()) {
      const json = JSON.stringify(finding);
      const inputs = this.encode ? tokenChunks(this.encode(json)) : [json];
      for (const input of inputs) {
        // UTF-8 bytes bound the token count for byte-level tokenizers.
        const size =
          typeof input === "string" ? Buffer.byteLength(input) : input.length;
        if (
          chunks.length === MAX_REQUEST_INPUTS ||
          (chunks.length > 0 && requestTokens + size > MAX_REQUEST_TOKENS)
        ) {
          await this.embedChunks(chunks, vectors);
          chunks = [];
          requestTokens = 0;
        }
        chunks.push({ findingIndex, input });
        requestTokens += size;
      }
    }
    if (chunks.length > 0) await this.embedChunks(chunks, vectors);

    return vectors.map((vector) => {
      const norm = vector.reduce((length, x) => Math.hypot(length, x), 0);
      // Preserve rounding for existing provider spaces. At the ends of the
      // floating-point range, use the same scaled norm as SQLite retrieval.
      const parts =
        norm >= 2 ** -1022 && norm < Number.MAX_VALUE / 2
          ? { scale: 1, norm }
          : embeddingNorm(vector);
      if (!parts) throw invalidEmbeddingResponse();
      return {
        model: this.model,
        vector: vector.map((value) => value / parts.scale / parts.norm),
      };
    });
  }

  private async embedChunks(
    chunks: Chunk[],
    vectors: number[][],
  ): Promise<void> {
    const started = performance.now();
    let inputTokens: number | null = null;
    let outcome: EmbeddingUsageObservation["outcome"] = "failed";
    try {
      await this.requestChunks(chunks, vectors, (tokens) => {
        inputTokens = tokens;
      });
      outcome = "completed";
    } finally {
      const observation = Object.freeze({
        model: this.model,
        inputCount: chunks.length,
        inputTokens,
        outcome: this.signal?.aborted ? ("canceled" as const) : outcome,
        durationMs: Math.max(0, performance.now() - started),
      });
      // Optional observers must neither reject nor delay embedding work.
      void Promise.resolve()
        .then(() => this.onUsage?.(observation))
        .catch(() => {});
    }
  }

  private async requestChunks(
    chunks: Chunk[],
    vectors: number[][],
    onUsage: (inputTokens: number) => void,
  ): Promise<void> {
    let response: Response;
    try {
      this.signal?.throwIfAborted();
      const apiKey =
        typeof this.apiKey === "function" ? await this.apiKey() : this.apiKey;
      this.signal?.throwIfAborted();
      if (this.apiKey !== null && !apiKey)
        throw new Error("Missing embedding credentials");
      response = await this.request(this.url, {
        method: "POST",
        // Surface the original HTTP status so a redirect is not retried as a transport error.
        redirect: "manual",
        ...(this.signal === undefined ? {} : { signal: this.signal }),
        headers: {
          ...(apiKey && { Authorization: `Bearer ${apiKey}` }),
          "Content-Type": "application/json",
          "User-Agent": `codex-security/${VERSION}`,
        },
        body: JSON.stringify({
          model: this.model,
          dimensions: this.encode ? this.dimensions : undefined,
          encoding_format: "float",
          input: chunks.map(({ input }) => input),
        }),
      });
    } catch (error) {
      this.signal?.throwIfAborted();
      throw new FindingsError(
        "embedding_failed",
        `Could not request finding embeddings: ${errorMessage(error)}`,
      );
    }
    if (!response.ok) {
      void response.body?.cancel().catch(() => undefined);
      throw new FindingsError(
        "embedding_failed",
        `Embedding provider returned HTTP ${response.status}.` +
          (this.apiKey === null &&
          (response.status === 401 || response.status === 403)
            ? " If the endpoint requires a bearer token, set CODEX_SECURITY_EMBEDDINGS_API_KEY or pass a key to OpenAiFindingEmbedder."
            : ""),
      );
    }

    let payload: {
      model?: unknown;
      data?: unknown;
      usage?: { prompt_tokens?: unknown };
    } | null;
    try {
      payload = (await response.json()) as typeof payload;
    } catch {
      this.signal?.throwIfAborted();
      throw invalidEmbeddingResponse();
    }
    const inputTokens = payload?.usage?.prompt_tokens;
    if (
      typeof inputTokens === "number" &&
      Number.isSafeInteger(inputTokens) &&
      inputTokens >= 0
    )
      onUsage(inputTokens);
    if (payload?.model !== this.model) {
      const returned =
        typeof payload?.model === "string"
          ? `model ${JSON.stringify(payload.model)}`
          : "no model name";
      throw invalidEmbeddingResponse(
        `${returned}. Expected ${JSON.stringify(this.model)}`,
      );
    }
    if (!Array.isArray(payload.data) || payload.data.length !== chunks.length) {
      throw invalidEmbeddingResponse();
    }
    const seen = new Set<number>();
    for (const item of payload.data) {
      const index: unknown = item?.index;
      const embedding: unknown = item?.embedding;
      if (!Array.isArray(embedding)) throw invalidEmbeddingResponse();
      if (embedding.length !== this.dimensions) {
        throw invalidEmbeddingResponse(
          `a vector of length ${embedding.length}. Expected ${this.dimensions}`,
        );
      }
      if (
        typeof index !== "number" ||
        !Number.isInteger(index) ||
        index < 0 ||
        index >= chunks.length ||
        seen.has(index) ||
        !embedding.every(
          (value: unknown) =>
            typeof value === "number" && Number.isFinite(value),
        ) ||
        embedding.every((value) => value === 0)
      ) {
        throw invalidEmbeddingResponse();
      }
      seen.add(index);
      const chunk = chunks[index]!;
      const vector = vectors[chunk.findingIndex]!;
      const weight = typeof chunk.input === "string" ? 1 : chunk.input.length;
      for (let dimension = 0; dimension < embedding.length; dimension++) {
        vector[dimension] =
          (vector[dimension] ?? 0) + embedding[dimension]! * weight;
      }
    }
  }
}

function invalidEmbeddingResponse(detail = "invalid vectors"): FindingsError {
  return new FindingsError(
    "embedding_failed",
    `Embedding provider returned ${detail}.`,
  );
}
