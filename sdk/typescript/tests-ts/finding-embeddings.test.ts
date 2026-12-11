import { readJson } from "./support/json.js";
import { rejecting } from "./support/errors.js";
import { join } from "node:path";
import { setImmediate as nextTurn } from "node:timers/promises";
import { expect, test, mock } from "bun:test";
import { Tiktoken } from "js-tiktoken/lite";
import cl100kBase from "js-tiktoken/ranks/cl100k_base";
import type { Finding, FindingsDocument } from "../src/models.js";
import {
  DEFAULT_EMBEDDING,
  EMBEDDING_DIMENSIONS,
  EMBEDDING_MODEL,
  EMBEDDINGS_URL,
  OpenAiFindingEmbedder,
  type EmbeddingUsageObservation,
} from "../src/server/embeddings.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { VERSION } from "../src/version.js";

const example = (
  await readJson<FindingsDocument>(
    join(PLUGIN_ROOT, "examples/legacy-completed-scan/findings.json"),
  )
).findings[0]!;
const encoding = new Tiktoken(cl100kBase);

function vector(axis = 0): number[] {
  const values = Array<number>(EMBEDDING_DIMENSIONS).fill(0);
  values[axis] = 1;
  return values;
}

const data = [{ index: 0, embedding: vector() }];
const success = async () => Response.json({ model: EMBEDDING_MODEL, data });
type Args = ConstructorParameters<typeof OpenAiFindingEmbedder>;
function provider(options: {
  key?: Args[0];
  request?: Args[1];
  signal?: Args[3];
  observer?: Args[4];
  endpoint?: Args[2];
}) {
  const observations: EmbeddingUsageObservation[] = [];
  const embedder = new OpenAiFindingEmbedder(
    options.key ?? "synthetic-key",
    options.request ?? success,
    options.endpoint,
    options.signal,
    options.observer ?? ((usage) => observations.push(usage)),
  );
  return {
    observations,
    embed: (findings: readonly Finding[] = [example]) =>
      embedder.embed(findings),
  };
}

function batch(
  outcome: EmbeddingUsageObservation["outcome"],
  inputTokens: number | null,
  inputCount = 1,
) {
  return {
    model: EMBEDDING_MODEL,
    inputCount,
    inputTokens,
    outcome,
    durationMs: expect.any(Number),
  };
}

test.each(["request", "body"])(
  "cancellation during the %s preserves the original reason and usage",
  async (stage) => {
    const controller = new AbortController();
    const canceled = new Error("Canceled");
    function cancel(): never {
      controller.abort(canceled);
      throw new TypeError("Synthetic transport failure");
    }
    const { embed, observations } = provider({
      signal: controller.signal,
      request: async (_, init) => {
        expect(init.signal).toBe(controller.signal);
        if (stage === "request") cancel();
        const response = new Response();
        response.json = cancel;
        return response;
      },
    });
    await expect(embed()).rejects.toBe(canceled);
    expect(observations).toEqual([batch("canceled", null)]);
  },
);

test("cancellation before acquisition skips the key callback and preserves empty-input and missing-key behavior", async () => {
  const signal = AbortSignal.abort(new Error("Canceled"));
  const key = mock(() => "key");
  const request = mock(success);
  const { embed } = provider({ key, signal, request });
  expect(await embed([])).toEqual([]);
  await expect(embed()).rejects.toBe(signal.reason);
  expect(key).not.toHaveBeenCalled();
  const missing = new OpenAiFindingEmbedder(
    undefined,
    request,
    undefined,
    signal,
  );
  expect(await missing.embed([])).toEqual([]);
  await expect(missing.embed([example])).rejects.toMatchObject({
    code: "embedding_unavailable",
  });
  expect(request).not.toHaveBeenCalled();
});

test.each(["late key", "empty key", "exception"])(
  "cancellation during credential acquisition takes precedence over a %s",
  async (result) => {
    const controller = new AbortController();
    const canceled = new Error("Canceled");
    const request = mock(success);
    const { embed } = provider({
      request,
      signal: controller.signal,
      key: async () => {
        await nextTurn();
        controller.abort(canceled);
        if (result === "exception") throw new Error("Unavailable");
        return result === "empty key" ? "" : "late credential";
      },
    });
    await expect(embed()).rejects.toBe(canceled);
    expect(request).not.toHaveBeenCalled();
  },
);

test("uses the configured embedding model and preserves response indexes", async () => {
  const findings = [
    example,
    { ...example, title: "Different full report <|endoftext|> ✓" },
  ];
  const embedder = new OpenAiFindingEmbedder(
    "synthetic-key",
    async (url, init) => {
      expect(url).toBe("https://api.openai.com/v1/embeddings");
      expect(init.headers).toMatchObject({
        Authorization: "Bearer synthetic-key",
        "User-Agent": `codex-security/${VERSION}`,
      });
      const request = JSON.parse(String(init.body));
      expect(request).toMatchObject({
        model: EMBEDDING_MODEL,
        dimensions: EMBEDDING_DIMENSIONS,
        encoding_format: "float",
      });
      expect(
        request.input.map((tokens: number[]) => encoding.decode(tokens)),
      ).toEqual(findings.map((finding) => JSON.stringify(finding)));
      return Response.json({
        model: EMBEDDING_MODEL,
        data: [
          { index: 1, embedding: vector(1) },
          { index: 0, embedding: vector(0) },
        ],
      });
    },
  );
  expect(await embedder.embed(findings)).toEqual([
    { model: EMBEDDING_MODEL, vector: vector(0) },
    { model: EMBEDDING_MODEL, vector: vector(1) },
  ]);
});

// 14,336 tokens including JSON punctuation. The two chunks weigh 8,192 and 6,144 (4:3).
const longFinding = { title: " evidence".repeat(14_332) } as Finding;

test("a long finding crossing the request budget keeps its bytes and pools vectors by chunk size", async () => {
  const sizes: number[] = [];
  const authorizations: string[] = [];
  const chunks: number[][] = [];
  let credentials = 0;
  const { embed, observations } = provider({
    key: async () => `key-${++credentials}`,
    request: async (_, init) => {
      authorizations.push(new Headers(init.headers).get("authorization")!);
      const input: number[][] = JSON.parse(String(init.body)).input;
      sizes.push(input.length);
      expect(
        input.reduce((sum, chunk) => sum + chunk.length, 0),
      ).toBeLessThanOrEqual(300_000);
      chunks.push(...input);
      return Response.json({
        model: EMBEDDING_MODEL,
        data: input.map((chunk, index) => ({
          index,
          embedding: vector(chunk.length === 8192 ? 0 : 1),
        })),
        usage: { prompt_tokens: sizes.length === 1 ? 17 : 0 },
      });
    },
  });
  const result = await embed(Array(21).fill(longFinding));
  expect(authorizations).toEqual(["Bearer key-1", "Bearer key-2"]);
  expect(observations).toEqual([
    batch("completed", 17, sizes[0]),
    batch("completed", 0, sizes[1]),
  ]);
  expect(chunks).toHaveLength(42);
  expect(result).toHaveLength(21);
  for (let i = 0; i < result.length; i++) {
    expect(result[i]!.vector.slice(0, 2)).toEqual([0.8, 0.6]);
    const pair = chunks.slice(i * 2, i * 2 + 2);
    expect(pair.map((chunk) => chunk.length)).toEqual([8192, 6144]);
    expect(encoding.decode(pair.flat())).toBe(JSON.stringify(longFinding));
  }
});

test("direct OpenAI v3 models support shorter vectors and chunk long findings", async () => {
  const model = "text-embedding-3-small";
  const { embed } = provider({
    endpoint: { url: EMBEDDINGS_URL, model, dimensions: 2 },
    request: async (url, init) => {
      expect(url).toBe(EMBEDDINGS_URL);
      const body = JSON.parse(String(init.body));
      expect(body).toMatchObject({ model, dimensions: 2 });
      expect(encoding.decode(body.input.flat())).toBe(
        JSON.stringify(longFinding),
      );
      return Response.json({
        model,
        data: [
          { index: 1, embedding: [0, 1] },
          { index: 0, embedding: [1, 0] },
        ],
      });
    },
  });
  expect(await embed([longFinding])).toEqual([{ model, vector: [0.8, 0.6] }]);
});

test.each([307, 308])(
  "reports HTTP %i at the configured embedding endpoint",
  async (status) => {
    const local = { hostname: "127.0.0.1", port: 0 };
    const redirected = mock(success);
    using target = Bun.serve({ ...local, fetch: redirected });
    using server = Bun.serve({
      ...local,
      fetch: () => Response.redirect(target.url, status),
    });
    const { embed } = provider({
      endpoint: { url: server.url.href, ...DEFAULT_EMBEDDING },
      request: fetch,
    });
    await expect(embed()).rejects.toThrow(`HTTP ${status}`);
    expect(redirected).not.toHaveBeenCalled();
  },
);

test("custom models receive complete text in batches bounded by UTF-8 size", async () => {
  const finding = { ...example, title: "🦋a".repeat(1130) };
  const text = JSON.stringify(finding);
  const { embed } = provider({
    endpoint: {
      url: "https://embeddings.example.com",
      model: "local",
      dimensions: 1,
    },
    request: async (_, init) => {
      const input: string[] = JSON.parse(String(init.body)).input;
      expect(input.every((value) => value === text)).toBe(true);
      expect(input.length * Buffer.byteLength(text)).toBeLessThanOrEqual(
        300_000,
      );
      return Response.json({
        model: "local",
        data: input.map((_, index) => ({ index, embedding: [1] })),
      });
    },
  });
  expect(await embed(Array(64).fill(finding))).toHaveLength(64);
});

test("custom vectors can exceed the argument count of a single call", async () => {
  const dimensions = 1_048_576;
  const embedding = Array<number>(dimensions).fill(0);
  embedding[0] = 3e200;
  embedding[dimensions - 1] = 4e200;
  const model = "custom";
  const { embed } = provider({
    endpoint: { url: "https://embeddings.example.com", model, dimensions },
    request: async () =>
      Response.json({ model, data: [{ index: 0, embedding }] }),
  });
  const [result] = await embed();
  expect(result!.vector).toHaveLength(dimensions);
  expect(result!.vector[0]).toBeCloseTo(0.6, 12);
  expect(result!.vector.at(-1)).toBeCloseTo(0.8, 12);
});

test("splits bulk requests at the provider input count limit", async () => {
  const { embed, observations } = provider({
    request: async (_, init) => {
      const input: number[][] = JSON.parse(String(init.body)).input;
      const embedding = vector(input[0]!.length === 6144 ? 1 : 0);
      const response = new Response();
      response.json = async () => ({
        model: EMBEDDING_MODEL,
        data: input.map((_, index) => ({ index, embedding })),
      });
      return response;
    },
  });
  // 2,048 findings produce 2,049 inputs. The final finding spans both requests.
  const findings = Array<Finding>(2047).fill({ findingId: "a" } as Finding);
  const results = await embed([...findings, longFinding]);
  expect(results).toHaveLength(2048);
  expect(results[2046]!.vector).toEqual(vector(0));
  expect(results[2047]!.vector.slice(0, 2)).toEqual([0.8, 0.6]);
  expect(observations.map(({ inputCount }) => inputCount)).toEqual([2048, 1]);
});

test("omitted and invalid provider usage stay unknown", async () => {
  const responses = [undefined, { prompt_tokens: -1 }];
  const { embed, observations } = provider({
    request: async () =>
      Response.json({ model: EMBEDDING_MODEL, data, usage: responses.shift() }),
  });
  await embed();
  await embed();
  expect(observations).toEqual([
    batch("completed", null),
    batch("completed", null),
  ]);
});

test.each(["throw", "reject", "pending"])(
  "a usage observer may %s without delaying results",
  async (failure) => {
    const observer = mock(() => {
      if (failure === "throw") throw new Error("Observer failure");
      if (failure === "reject")
        return Promise.reject(new Error("Observer failure"));
      return new Promise(() => {});
    });
    const { embed } = provider({ observer });
    expect((await embed())[0]?.vector).toEqual(vector());
    await nextTurn();
    expect(observer).toHaveBeenCalledTimes(1);
  },
);

test.each([
  [{ usage: { prompt_tokens: 23 } }, 23],
  [{ model: "text-embedding-3-small" }, null],
] as const)("rejects invalid model metadata %j", async (metadata, tokens) => {
  const { embed, observations } = provider({
    request: async () => Response.json({ data, ...metadata }),
  });
  await expect(embed()).rejects.toMatchObject({ code: "embedding_failed" });
  expect(observations).toEqual([batch("failed", tokens)]);
});

test.each([
  ['model "local:latest". Expected "local"', "local:latest", [1, 0]],
  ['no model name. Expected "local"', undefined, [1, 0]],
  ["a vector of length 3. Expected 2", "local", [1, 0, 0]],
] as const)(
  "reports that the custom provider returned %s",
  async (detail, model, embedding) => {
    const { embed } = provider({
      endpoint: {
        url: "https://embeddings.example.com",
        model: "local",
        dimensions: 2,
      },
      request: async () =>
        Response.json({ model, data: [{ index: 0, embedding }] }),
    });
    await expect(embed()).rejects.toMatchObject({
      code: "embedding_failed",
      message: `Embedding provider returned ${detail}.`,
    });
  },
);

test("a transport error preserves its diagnostic", async () => {
  const failed = provider({ request: rejecting("ECONNREFUSED") });
  await expect(failed.embed()).rejects.toMatchObject({
    code: "embedding_failed",
    message: expect.stringContaining("ECONNREFUSED"),
  });
  expect(failed.observations).toEqual([batch("failed", null)]);
});

test("credential renewal errors and empty responses never reuse a stale key", async () => {
  const key = mock(() => "")
    .mockReturnValueOnce("key")
    .mockImplementationOnce(() => {
      throw new Error("Credential source unavailable");
    });
  const request = mock(success);
  const { embed } = provider({ key, request });
  expect(await embed([])).toEqual([]);
  expect(key).not.toHaveBeenCalled();
  await embed();
  for (const message of [
    "Credential source unavailable",
    "Missing embedding credentials",
  ]) {
    await expect(embed()).rejects.toMatchObject({
      code: "embedding_failed",
      message: expect.stringContaining(message),
    });
  }
  expect(request).toHaveBeenCalledTimes(1);
});

test.each(["no body", "rejected cleanup", "pending cleanup"])(
  "HTTP failures release the stream and preserve the status (%s)",
  async (scenario) => {
    const cancel = mock(() =>
      scenario === "pending cleanup"
        ? new Promise<void>(() => {})
        : Promise.reject(new Error("cleanup failed")),
    );
    const body = scenario === "no body" ? null : new ReadableStream({ cancel });
    const { embed, observations } = provider({
      request: async () => new Response(body, { status: 503 }),
    });
    await expect(embed()).rejects.toMatchObject({
      code: "embedding_failed",
      message: "Embedding provider returned HTTP 503.",
    });
    if (body) expect(cancel).toHaveBeenCalledTimes(1);
    expect(observations).toEqual([batch("failed", null)]);
  },
);

test.each([
  { input: "separate findings", findings: [example, example] },
  { input: "a chunked finding", findings: [longFinding] },
])("rejects invalid vectors for $input", async ({ findings }) => {
  const item = (index: number, embedding = vector()) => ({ index, embedding });
  for (const data of [
    [item(0), item(1), item(0)],
    [item(0, [1]), item(1)],
    [item(0), item(0)],
    [item(0), item(2)],
    [item(1), item(0, vector().fill(0))],
  ]) {
    const { embed, observations } = provider({
      request: async () => Response.json({ model: EMBEDDING_MODEL, data }),
    });
    await expect(embed(findings)).rejects.toMatchObject({
      code: "embedding_failed",
    });
    expect(observations).toEqual([batch("failed", null, 2)]);
  }
});
