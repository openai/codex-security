import { setFindingIdentity, sha256 } from "./support/finding-identity.js";
import { getEventListeners } from "node:events";
import { setImmediate as nextTurn } from "node:timers/promises";
import { writeFile, mkdir, symlink } from "node:fs/promises";
import { join } from "node:path";
import * as timers from "node:timers/promises";
import { onTestFinished, expect, mock, spyOn, test } from "bun:test";
import {
  LocalDeduplication,
  type FindingEmbeddingBinding,
} from "../src/deduplication/local.js";
import { deduplicateScanDirectoryInternal } from "../src/deduplication/scan.js";
import { FindingWorkflow } from "../src/finding-workflow.js";
import {
  EMBEDDING_DIMENSIONS,
  EMBEDDING_MODEL,
  OpenAiFindingEmbedder,
  type FindingEmbedder,
} from "../src/server/embeddings.js";
import { SqliteFindingsStore } from "../src/server/sqlite-store.js";
import type { JsonObject } from "../src/config.js";
import {
  prepareCodexSecurityCredentialHome,
  runWorkbench,
  type StartCodex,
} from "../src/runtime.js";
import { parse } from "smol-toml";
import { loopbackCodexEnvironment } from "./support/loopback-model.js";
import {
  openWorkflowStore,
  storedReviews,
  workflowFixture,
} from "./support/workflow-fixture.js";
import {
  emptyNeighborhoodReviewer,
  mockEmbeddingApi,
  vector,
} from "./support/deduplication.js";
import { rejecting } from "./support/errors.js";
import { initGitFixture } from "./git-fixture.js";
import { LEGACY_FINDINGS_PATH, PLUGIN_ROOT } from "./plugin-root.js";
import type { Finding, ScanManifest } from "../src/models.js";
import type { CodexReview } from "../src/deduplication/codex-review.js";
import { comparisonEnvironment } from "../src/scan-comparison.js";

import { readJson, writeJson } from "./support/json.js";
import { reseal } from "./support/sealed-scan.js";

const same = { decision: "SAME", rationale: "Same control" } as const;
const different = {
  decision: "DISTINCT",
  rationale: "Independent fixes",
} as const;
function submit<T>(
  review: CodexReview<T>,
  pair: typeof same | typeof different = different,
) {
  return review.validate(
    review.stage === "screening" ? { decisions: { "pair-1": same } } : pair,
  );
}

function neighborOf(anchor: Finding, id = "csf_neighbor") {
  return {
    ...anchor,
    findingId: id,
    fingerprints: {
      ...anchor.fingerprints,
      primary: `codex-security/v1:sha256:${sha256(id)}`,
    },
  };
}

const embeddingSpace = {
  model: EMBEDDING_MODEL,
  dimensions: EMBEDDING_DIMENSIONS,
  cacheNamespace: "synthetic-default-v1",
};

async function fixture() {
  const value = await workflowFixture();
  onTestFinished(() => value[Symbol.asyncDispose]());
  const manifest = await readJson<ScanManifest>(
    join(value.scanDir, "scan-manifest.json"),
  );
  const targetId = `target_sha256_${sha256(`local-workspace\0${value.repository}`)}`;
  manifest.scan.target.targetId = targetId;
  const anchor = value.document.findings[0]!;
  setFindingIdentity(manifest.scan, anchor);
  await writeJson(join(value.scanDir, "findings.json"), value.document);
  await reseal(value.scanDir, manifest);
  const workbench = async (
    args: readonly string[],
    input?: string,
    signal?: AbortSignal,
  ) =>
    runWorkbench(
      {
        environment: value.environment,
        pluginRoot: PLUGIN_ROOT,
        signal,
      },
      args,
      input,
    );
  const embed = mock(async (findings: readonly Finding[]) =>
    findings.map(() => ({ model: EMBEDDING_MODEL, vector })),
  );
  const embedding: FindingEmbeddingBinding = {
    ...embeddingSpace,
    embedder: { embed },
  };
  const local = (
    embedder: FindingEmbedder = { embed },
    allRepositories = false,
    signal?: AbortSignal,
  ) =>
    new LocalDeduplication(
      value.environment,
      allRepositories ? { allRepositories: true } : { repositoryId: targetId },
      value.repository,
      signal,
      undefined,
      { ...embedding, embedder },
    );
  const store = new SqliteFindingsStore(value.environment);
  const insertFinding = (finding: Finding, repository = targetId) =>
    store.insert(
      [{ finding, embedding: { model: EMBEDDING_MODEL, vector } }],
      repository,
    );
  type DirectoryArgs = Parameters<typeof deduplicateScanDirectoryInternal>;
  function dedupe(
    options: Partial<DirectoryArgs[1]> = {},
    dependencies: DirectoryArgs[2] = { reviewer: emptyNeighborhoodReviewer() },
  ) {
    return deduplicateScanDirectoryInternal(
      value.scanDir,
      { repository: value.repository, embedding, ...options },
      {
        environment: value.environment,
        fetch: rejecting("Unexpected publication"),
        ...dependencies,
      },
    );
  }
  return {
    ...value,
    targetId,
    anchor,
    workbench,
    embed,
    embedding,
    local,
    store,
    insertFinding,
    dedupe,
  };
}

test("fresh and resumed workflows reuse embeddings from directory dedupe", async () => {
  const f = await fixture();
  for (const workflowId of [undefined, "reuse", "reuse"]) {
    const result = await f.dedupe({ workflowId });
    expect(result.deduplicationStatus).toBe("completed");
    expect(f.embed).toHaveBeenCalledTimes(1);
  }
  expect(f.embed).toHaveBeenCalledWith([f.anchor]);
});

test("the primary key and custom endpoint survive a copied Windows environment", async () => {
  const f = await fixture();
  const endpoint = "https://synthetic.invalid/embeddings";
  const request = mockEmbeddingApi();
  const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
  let local: LocalDeduplication;
  try {
    // Only construction reads embedding configuration. Restore before any async work.
    Object.defineProperty(process, "platform", { value: "win32" });
    local = new LocalDeduplication(
      {
        ...f.environment,
        codex_security_embeddings_url: endpoint,
        openai_api_key: "primary",
        CODEX_API_KEY: "secondary",
      },
      { repositoryId: f.targetId },
      f.repository,
    );
  } finally {
    Object.defineProperty(process, "platform", platform);
  }
  await local.prepare([f.anchor], f.targetId);
  expect(request.mock.calls[0]![0]).toBe(endpoint);
  expect(request.mock.calls[0]![1]?.headers).toMatchObject({
    Authorization: "Bearer primary",
  });
});

test.each([
  ["qwen3-embedding:0.6b", "1024", undefined, "URL"],
  ["text-embedding-3-private", "1024", undefined, "URL"],
  ["third", "3", "", "URL"],
  ["", "", "https://example.invalid", "MODEL"],
  ["", "3", "https://example.invalid", "MODEL"],
  ["first", "", "https://example.invalid", "DIMENSIONS"],
  ["first", "0", "https://example.invalid", "DIMENSIONS"],
] as const)(
  "rejects model %p, dimensions %p and endpoint %p before embedding",
  (model, dimensions, url, field) => {
    expect(
      () =>
        new LocalDeduplication(
          {
            CODEX_SECURITY_EMBEDDINGS_MODEL: model,
            CODEX_SECURITY_EMBEDDINGS_DIMENSIONS: dimensions,
            CODEX_SECURITY_EMBEDDINGS_URL: url,
            CODEX_SECURITY_EMBEDDINGS_API_KEY: "synthetic-embedding-key",
          },
          { repositoryId: "synthetic" },
          ".",
        ),
    ).toThrow("CODEX_SECURITY_EMBEDDINGS_" + field);
  },
);

test("custom endpoints isolate review credentials and reuse text embeddings until the model changes", async () => {
  const f = await fixture();
  const requests: object[] = [];
  using server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const body = (await request.json()) as { model: string; input: string[] };
      requests.push({
        ...body,
        authorization: request.headers.get("authorization"),
        input: body.input.map((text) => JSON.parse(text)),
      });
      return Response.json({
        model: body.model,
        data: [{ index: 0, embedding: [3, 4, 0] }],
      });
    },
  });
  const run = (model: string, key?: string) =>
    f.dedupe(
      { embedding: undefined },
      {
        environment: {
          ...f.environment,
          OPENAI_API_KEY: "synthetic-review-key",
          CODEX_SECURITY_EMBEDDINGS_API_KEY: key,
          CODEX_SECURITY_EMBEDDINGS_URL: String(server.url),
          CODEX_SECURITY_EMBEDDINGS_MODEL: model,
          CODEX_SECURITY_EMBEDDINGS_DIMENSIONS: "3",
        },
        reviewer: emptyNeighborhoodReviewer(),
      },
    );
  await run("first", "synthetic-embedding-key");
  await run("first", "rotated-embedding-key");
  await run("text-embedding-3-small");
  await expect(run("third", "")).rejects.toThrow(
    "CODEX_SECURITY_EMBEDDINGS_API_KEY",
  );
  expect(requests).toEqual(
    ["first", "text-embedding-3-small"].map((model) => ({
      model,
      authorization:
        model === "first" ? "Bearer synthetic-embedding-key" : null,
      encoding_format: "float",
      input: [f.anchor],
    })),
  );
});

test("directory dedupe recovers from throttling and a lost connection, then reuses the measured embedding", async () => {
  const f = await fixture();
  const cancel = mock(() => new Promise<void>(() => {}));
  const request = mockEmbeddingApi()
    .mockResolvedValueOnce(
      new Response(new ReadableStream({ cancel }), {
        status: 429,
        headers: {
          Date: "Fri, 06 Nov 2026 08:48:00 GMT",
          "Retry-After": "Fri, 06 Nov 2026 08:48:05 GMT",
        },
      }),
    )
    .mockRejectedValueOnce(new TypeError("connection lost"));
  const onEmbeddingUsage = mock();
  const run = (settings: NodeJS.ProcessEnv = {}) =>
    f.dedupe(
      { embedding: undefined, onEmbeddingUsage },
      {
        environment: {
          ...f.environment,
          OPENAI_API_KEY: "synthetic-key",
          ...settings,
        },
        reviewer: emptyNeighborhoodReviewer(),
      },
    );
  {
    using timer = spyOn(timers, "setTimeout").mockResolvedValue(undefined);
    expect((await run()).deduplicationStatus).toBe("completed");
    const waits = timer.mock.calls.map(([ms]) => ms);
    expect(waits).toHaveLength(2);
    expect(waits[0]).toBe(5_000);
    expect(waits[1]).toBeGreaterThanOrEqual(2_000);
    expect(waits[1]).toBeLessThanOrEqual(4_000);
  }
  expect(cancel).toHaveBeenCalledTimes(1);
  expect(request).toHaveBeenCalledTimes(3);
  expect(onEmbeddingUsage).toHaveBeenCalledWith({
    model: EMBEDDING_MODEL,
    inputCount: 1,
    inputTokens: 41,
    outcome: "completed",
    durationMs: expect.any(Number),
  });
  const explicitDefault = await run({
    CODEX_SECURITY_EMBEDDINGS_MODEL: EMBEDDING_MODEL,
    CODEX_SECURITY_EMBEDDINGS_DIMENSIONS: String(EMBEDDING_DIMENSIONS),
  });
  expect(explicitDefault.deduplicationStatus).toBe("completed");
  expect(request).toHaveBeenCalledTimes(3);
  expect(onEmbeddingUsage).toHaveBeenCalledTimes(1);
});

test("replaying a lost group acknowledgement ignores native SQLite activity and reuses local work", async () => {
  const f = await fixture();
  const neighbor = neighborOf(f.anchor);
  await f.insertFinding(neighbor);
  const sqliteHome = join(f.repository, "runtime", "from-config");
  await mkdir(f.environment.CODEX_HOME, { recursive: true });
  await writeFile(
    join(f.environment.CODEX_HOME, "config.toml"),
    `sqlite_home = ${JSON.stringify(sqliteHome)}\n`,
  );
  const options = { workflowId: "local-workflow" };
  const stages: string[] = [];
  let loseAcknowledgement = true;
  const deps = {
    environment: { ...f.environment, OPENAI_API_KEY: "review-key" },
    runWorkbench: async (args: readonly string[], input?: string) => {
      const result = await f.workbench(args, input);
      if (args[0] === "store-dedupe-groups" && loseAcknowledgement) {
        loseAcknowledgement = false;
        throw new Error("Lost group acknowledgement");
      }
      return result;
    },
    reviewRunner: {
      async run<T>(review: CodexReview<T>) {
        stages.push(review.stage);
        await mkdir(sqliteHome, { recursive: true });
        await writeFile(join(sqliteHome, "state_5.sqlite"), review.stage);
        return submit(review, same);
      },
    },
  };
  await expect(f.dedupe(options, deps)).rejects.toThrow(
    "Lost group acknowledgement",
  );
  const ids = [f.anchor.findingId, neighbor.findingId].sort();
  const stored = await f.store.listDedupeGroups(f.anchor.findingId);
  expect(stored.map((g) => g.findingIds)).toEqual([ids]);
  await writeFile(
    join(sqliteHome, "state_5.sqlite-wal"),
    "later native activity",
  );
  expect(await f.dedupe(options, deps)).toMatchObject({
    deduplicationStatus: "completed",
    duplicateGroups: [ids],
  });
  expect(await f.store.listDedupeGroups(neighbor.findingId)).toEqual(stored);
  expect(stages).toEqual(["screening", "pair-review"]);
  expect(
    f.embed.mock.calls.map(([values]) => values.map((v) => v.findingId).sort()),
  ).toEqual([ids]);
  const workflow = await new FindingWorkflow(
    options.workflowId,
    f.environment,
  ).get();
  expect(workflow?.destination).toStartWith("sqlite:");
  expect(workflow?.stages).toMatchObject({
    publish: { status: "pending" },
    dedupe: { status: "completed" },
  });
  await expect(
    f.dedupe(
      {
        ...options,
        embedding: undefined,
        findingsUrl: "http://synthetic.invalid",
      },
      deps,
    ),
  ).rejects.toThrow("different destination");
});

test("environment-selected native WAL activity is excluded but an ignored source edit invalidates review", async () => {
  const f = await fixture();
  await f.insertFinding(neighborOf(f.anchor));
  const sqliteHome = join(f.repository, "runtime", "from-environment");
  const source = join(f.repository, "source.py");
  initGitFixture(f.repository, { ".gitignore": "runtime/\nsource.py\n" });
  await writeFile(source, "original");
  const stages: string[] = [];
  await expect(
    f.dedupe(
      { workflowId: "source-change" },
      {
        environment: {
          ...f.environment,
          OPENAI_API_KEY: "review-key",
          CODEX_SQLITE_HOME: sqliteHome,
        },
        reviewRunner: {
          async run<T>(review: CodexReview<T>) {
            stages.push(review.stage);
            if (review.stage === "screening") {
              await mkdir(sqliteHome, { recursive: true });
              await writeFile(
                join(sqliteHome, "state_5.sqlite-wal"),
                "native write",
              );
            } else await writeFile(source, "changed");
            return submit(review, same);
          },
        },
      },
    ),
  ).rejects.toThrow("Source changed during deduplication");
  expect(stages).toEqual(["screening", "pair-review"]);
  expect(await f.store.listDedupeGroups(f.anchor.findingId)).toEqual([]);
  const saved = storedReviews(f.environment, "source-change");
  expect(saved.map((row) => JSON.parse(row.result_json))).toEqual([
    { decisions: { "pair-1": same } },
  ]);
});

const ambient = 'model = "ambient-model"\nmodel_reasoning_effort = "medium"\n';
const managed = 'model = "stored-model"\nmodel_reasoning_effort = "high"\n';
const provider = `model_provider = "other"
[model_providers.other]
name = "Synthetic provider"
wire_api = "responses"
base_url = "https://provider.example.test/v1"
env_key = "SYNTHETIC_PROVIDER_KEY"
`;

test.each([
  [
    "stored login on another endpoint",
    ambient + provider,
    'model = "stored-model"\n' +
      provider.replace("provider.example", "managed.example"),
    "stored-model",
    undefined,
    1,
  ],
  ["compatible managed defaults", ambient, "", "ambient-model", "medium", 1],
  [
    "environment key",
    ambient + provider,
    managed,
    "ambient-model",
    "medium",
    0,
  ],
  [
    "command auth",
    ambient + provider + 'auth = { command = "synthetic-auth" }',
    managed,
    "ambient-model",
    "medium",
    0,
  ],
] as const)(
  "both review stages use the effective %s settings",
  async (selection, caller, stored, model, effort, probes) => {
    const f = await fixture();
    const home = join(f.environment.CODEX_SECURITY_STATE_DIR, "codex-home");
    for (const [directory, settings] of [
      [f.environment.CODEX_HOME, caller],
      [home, stored],
    ] as const) {
      await mkdir(directory, { recursive: true });
      await writeFile(join(directory, "config.toml"), settings);
    }
    const accountStatus = mock(async () => ({
      authenticated: true,
      details: "Signed in",
    }));
    const calls: string[][] = [];
    await f.dedupe(
      { embedding: undefined, findingsUrl: "https://synthetic.invalid" },
      {
        environment: {
          ...f.environment,
          ...(selection === "environment key"
            ? { OPENAI_API_KEY: "synthetic" }
            : {}),
        },
        resolveReviewEnvironment: (source, _, signal) =>
          comparisonEnvironment(
            source,
            accountStatus,
            signal,
            async () => home,
          ),
        fetch: async () =>
          Response.json({
            finding: f.anchor,
            potentialDuplicates: [neighborOf(f.anchor)],
          }),
        reviewRunner: {
          async run<T>(review: CodexReview<T>) {
            calls.push([review.stage, review.model, review.effort]);
            return submit(review);
          },
        },
      },
    );
    expect(calls).toEqual([
      ["screening", model, effort ?? "xhigh"],
      ["pair-review", model, effort ?? "high"],
    ]);
    expect(accountStatus).toHaveBeenCalledTimes(probes);
  },
);

test("preserves home settings when a review selects the managed login", async () => {
  const f = await fixture();
  const ambientHome = join(f.root, "original[1]");
  const alias = join(f.root, "alias");
  const environment = {
    ...f.environment,
    ...loopbackCodexEnvironment(alias),
  };
  const managedHome = await prepareCodexSecurityCredentialHome(environment);
  await mkdir(ambientHome);
  await symlink(ambientHome, alias, "junction");
  for (const home of [ambientHome, managedHome])
    await writeFile(
      join(home, "config.toml"),
      'cli_auth_credentials_store = "file"\nopenai_base_url = "http://127.0.0.1:1/v1"\n',
    );
  await writeFile(
    join(managedHome, "auth.json"),
    JSON.stringify({ OPENAI_API_KEY: "synthetic" }),
    { mode: 0o600 },
  );
  await f.insertFinding(neighborOf(f.anchor));
  const startReviewCodex = mock<StartCodex>(() => {
    throw new Error("Stopped before starting the review");
  });
  await expect(f.dedupe({}, { environment, startReviewCodex })).rejects.toThrow(
    "Stopped before starting the review",
  );
  const [, args, options] = startReviewCodex.mock.calls[0]!;
  expect(options.env?.["CODEX_HOME"]).toBe(managedHome);
  const permission = args.find((arg) =>
    arg.startsWith("permissions.codex_security_review="),
  )!;
  const policy = parse(permission)["permissions"];
  for (const home of [ambientHome, managedHome])
    expect(policy).toMatchObject({
      codex_security_review: { filesystem: { [home]: { ".": "deny" } } },
    });
});

test("a changed provider endpoint invalidates the saved screening even with the same model and effort", async () => {
  const f = await fixture();
  await f.insertFinding(neighborOf(f.anchor));
  const home = join(f.root, "effective-home");
  await mkdir(home);
  const config = join(home, "config.toml");
  await writeFile(config, managed + provider);
  const stages: string[] = [];
  let fail = true;
  const run = () =>
    f.dedupe(
      { workflowId: "changed-provider" },
      {
        resolveReviewEnvironment: async () => ({ CODEX_HOME: home }),
        reviewRunner: {
          async run<T>(review: CodexReview<T>) {
            stages.push(review.stage);
            expect([review.model, review.effort]).toEqual([
              "stored-model",
              "high",
            ]);
            if (fail && review.stage === "pair-review")
              throw new Error("Interrupted review");
            return submit(review);
          },
        },
      },
    );
  await expect(run()).rejects.toThrow("Interrupted review");
  await writeFile(
    config,
    managed + provider.replace("provider.example", "changed.example"),
  );
  fail = false;
  expect((await run()).deduplicationStatus).toBe("completed");
  expect(stages).toEqual([
    "screening",
    "pair-review",
    "screening",
    "pair-review",
  ]);
});

test("all-repository reviews honor source associations for a prototype-like finding ID", async () => {
  const f = await fixture();
  const neighbor = neighborOf(f.anchor, "__proto__");
  await f.insertFinding(neighbor, "repository-b");
  const contexts: unknown[] = [];
  const result = await f.dedupe(
    { allRepositories: true },
    {
      reviewRunner: {
        async run<T>(review: CodexReview<T>) {
          const line = review.prompt
            .split("\n")
            .find((line) => line.startsWith('{"approvedRepositoryId":'))!;
          contexts.push(JSON.parse(line));
          return submit(review, same);
        },
      },
    },
  );
  const expected = {
    approvedRepositoryId: f.targetId,
    findings: [
      { findingId: f.anchor.findingId, repositoryIds: [f.targetId] },
      { findingId: neighbor.findingId, repositoryIds: ["repository-b"] },
    ],
  };
  expect(contexts).toEqual([expected, expected]);
  const group = ["__proto__", f.anchor.findingId];
  expect(result.duplicateGroups).toEqual([group]);
  expect(await f.store.listDedupeGroups(neighbor.findingId)).toMatchObject([
    { findingIds: group },
  ]);
  expect(await readJson(join(f.scanDir, "findings.json"))).toEqual(f.document);
});

test("an embedder cannot change the vector space of an in-flight cache write", async () => {
  const f = await fixture();
  const binding = {
    ...f.embedding,
    embedder: {
      async embed() {
        binding.model = "other-model";
        binding.dimensions = 2;
        return [{ model: binding.model, vector: [1, 0] }];
      },
    },
  };
  await expect(f.dedupe({ embedding: binding })).rejects.toThrow(
    "embedding_failed",
  );
  // An inconsistent vector would suppress this provider call on the next run.
  await f.dedupe();
  expect(f.embed).toHaveBeenCalledWith([f.anchor]);
});

test("injected reviews cannot rewrite the next stage's evidence or change the representative", async () => {
  const f = await fixture();
  const neighbor = neighborOf(f.anchor, "z");
  neighbor.severity = { level: "informational" };
  await f.insertFinding(neighbor);
  const result = await f.dedupe(
    {},
    {
      reviewer: {
        async screen(items) {
          const candidate = items[1]!;
          candidate.findingId = "other";
          if (candidate.severity) candidate.severity.level = "critical";
          return { decisions: { "pair-1": same } };
        },
        async reviewPair(items) {
          expect(items[1]).toEqual(neighbor);
          items[0]!.severity = { level: "informational" };
          items[1]!.severity = { level: "critical" };
          return same;
        },
      },
    },
  );
  expect(result.uniqueFindingIds).toEqual([f.anchor.findingId]);
  expect(result.duplicateGroups).toEqual([
    [f.anchor.findingId, neighbor.findingId],
  ]);
});

test("each change of model, dimensions or namespace invalidates the prepared vector space", async () => {
  const f = await fixture();
  let prior: LocalDeduplication | undefined;
  for (const [model, dimensions, cacheNamespace] of [
    ["first", 3, "v1"],
    ["second", 3, "v1"],
    ["second", 2, "v1"],
    ["second", 2, "v2"],
  ] as const) {
    const embed = mock(async () => [
      { model, vector: [1, 0, 0].slice(0, dimensions) },
    ]);
    const current = new LocalDeduplication(
      f.environment,
      { repositoryId: f.targetId },
      f.repository,
      undefined,
      undefined,
      {
        model,
        dimensions,
        cacheNamespace,
        embedder: { embed },
      },
    );
    await current.prepare([f.anchor], f.targetId);
    expect(embed).toHaveBeenCalledTimes(1);
    if (prior) {
      await expect(
        prior.potentialDuplicates(f.anchor.findingId),
      ).rejects.toThrow("Findings changed");
      await expect(prior.storeDedupeGroups([])).rejects.toThrow(
        "Findings changed",
      );
    }
    prior = current;
  }
});

test("a local embedding cannot be sent to a remote service", async () => {
  const f = await fixture();
  await expect(
    f.dedupe({ findingsUrl: "https://synthetic.invalid" }),
  ).rejects.toThrow(
    "Custom embeddings are only supported for local deduplication",
  );
  expect(f.embed).not.toHaveBeenCalled();
});

test("overlapping preparations retain current evidence and reject stale embeddings, reads and group writes", async () => {
  const f = await fixture();
  const newer = { ...f.anchor, title: "Current stored evidence" };
  const other = neighborOf(f.anchor);
  await f.insertFinding(other, "other-repository");
  const racing = f.local({
    async embed(findings) {
      const vectors = await f.embed(findings);
      if (f.embed.mock.calls.length === 1) {
        await f.insertFinding(newer);
        await racing.prepare([f.anchor], f.targetId);
        // If this stale vector replaces the newer one, the cross-repository
        // neighbor below will no longer match.
        return [{ model: EMBEDDING_MODEL, vector: vector.toReversed() }];
      }
      return vectors;
    },
  });
  await expect(racing.prepare([f.anchor], f.targetId)).rejects.toThrow(
    "Findings changed",
  );
  const local = f.local();
  await local.prepare([f.anchor], f.targetId);
  expect(f.embed.mock.calls).toEqual([[[f.anchor]], [[newer]]]);
  expect(await local.potentialDuplicates(f.anchor.findingId)).toMatchObject({
    finding: newer,
    potentialDuplicates: [],
  });
  const all = f.local(undefined, true);
  await all.prepare([f.anchor], f.targetId);
  expect(
    (await all.potentialDuplicates(f.anchor.findingId)).potentialDuplicates,
  ).toEqual([other]);
  await f.insertFinding({ ...newer, title: "Concurrent update" });
  await expect(local.potentialDuplicates(f.anchor.findingId)).rejects.toThrow(
    "Findings changed",
  );
  await expect(
    all.storeDedupeGroups([[f.anchor.findingId, other.findingId]]),
  ).rejects.toThrow("Findings changed");
  expect(await f.store.listDedupeGroups(f.anchor.findingId)).toEqual([]);
});

test("invalid preparations and missing vectors cannot dispatch an embedding write", async () => {
  const { findings } = await readJson<{ findings: (Finding & JsonObject)[] }>(
    LEGACY_FINDINGS_PATH,
  );
  const anchor = findings[0]!;
  const cacheKeys = { [anchor.findingId]: "key" };
  const missingPeer = structuredClone(anchor);
  missingPeer.findingId = "__proto__";
  const invalid: JsonObject[] = [
    { findingsToEmbed: [] },
    { cacheKeys, findingsToEmbed: {} },
    { cacheKeys, findingsToEmbed: [{ findingId: anchor.findingId }] },
    { cacheKeys: { ...cacheKeys, ["__proto__"]: 123 }, findingsToEmbed: [] },
    { cacheKeys: {}, findingsToEmbed: [] },
    { cacheKeys, findingsToEmbed: [anchor, missingPeer] },
  ];
  const workbench = mock<typeof runWorkbench>(rejecting("Unexpected write"));
  const sparse = [{ model: EMBEDDING_MODEL, vector }];
  delete sparse[0];
  const embed = mock(async () => sparse);
  const repositoryId = "synthetic";
  const local = new LocalDeduplication(
    {},
    { repositoryId },
    ".",
    undefined,
    workbench,
    { ...embeddingSpace, embedder: { embed } },
  );
  const emptyDigest = local.inputDigest;
  workbench.mockResolvedValueOnce({
    cacheKeys: { [anchor.findingId]: "previous" },
    findingsToEmbed: [],
  });
  await local.prepare([anchor], repositoryId);
  const digest = local.inputDigest;
  expect(digest).not.toBe(emptyDigest);
  for (const reply of invalid) {
    workbench.mockResolvedValueOnce(reply);
    await expect(local.prepare([anchor], repositoryId)).rejects.toThrow(
      /invalid preparation|no cache key/u,
    );
    expect(local.inputDigest).toBe(digest);
  }
  expect(embed).not.toHaveBeenCalled();
  workbench.mockResolvedValueOnce({ cacheKeys, findingsToEmbed: [anchor] });
  await expect(local.prepare([anchor], repositoryId)).rejects.toThrow(
    "no vector",
  );
  expect(embed).toHaveBeenCalledWith([anchor]);
  expect(workbench).toHaveBeenCalledTimes(invalid.length + 2);
});

test("a historical neighbor is reviewed verbatim and sorts after a rated finding", async () => {
  const f = await fixture();
  const neighbor = { findingId: "a", evidence: "Stored evidence" };
  await f.insertFinding(neighborOf(f.anchor, neighbor.findingId));
  using db = openWorkflowStore(f.environment);
  db.prepare("UPDATE findings SET details_json = ? WHERE id = ?").run(
    JSON.stringify(neighbor),
    neighbor.findingId,
  );
  mockEmbeddingApi(2);
  const result = await f.dedupe(
    { embedding: undefined },
    {
      environment: { ...f.environment, OPENAI_API_KEY: "synthetic-key" },
      reviewRunner: {
        async run<T>(review: CodexReview<T>) {
          expect(review.prompt).toContain(JSON.stringify(neighbor));
          return submit(review, same);
        },
      },
    },
  );
  expect(result.uniqueFindingIds).toEqual([f.anchor.findingId]);
  expect(result.duplicateGroups).toEqual([
    [f.anchor.findingId, neighbor.findingId],
  ]);
});

test("partial local neighborhoods still reject invalid fields, IDs and source metadata", async () => {
  const finding = { findingId: "a" };
  const replies: JsonObject[] = [
    { finding, potentialDuplicates: [{ findingId: "b", title: 42 }] },
    { finding, potentialDuplicates: [{ title: "missing ID" }] },
    {
      finding,
      potentialDuplicates: [],
      repositoryIds: { ["__proto__"]: false },
    },
  ];
  for (const reply of replies) {
    const local = new LocalDeduplication(
      {},
      { allRepositories: true },
      ".",
      undefined,
      async () => reply,
    );
    await expect(local.potentialDuplicates("a")).rejects.toThrow(
      "invalid neighborhood",
    );
  }
});

test("a local reply for a different anchor cannot complete deduplication", async () => {
  const f = await fixture();
  const { findings } = await readJson<{ findings: JsonObject[] }>(
    join(f.scanDir, "findings.json"),
  );
  await expect(
    f.dedupe(
      {},
      {
        runWorkbench: (args, input, signal) =>
          args[0] === "find-potential-duplicates"
            ? Promise.resolve({
                finding: { ...findings[0], findingId: "other" },
                potentialDuplicates: [],
              })
            : f.workbench(args, input, signal),
        reviewer: emptyNeighborhoodReviewer(),
      },
    ),
  ).rejects.toThrow("different finding");
});

test("preparation checkpoints completed batches across malformed and cancelled embedding responses", async () => {
  const f = await fixture();
  const findings = Array.from({ length: 129 }, (_, index) => ({
    ...neighborOf(f.anchor, `csf_batch_${index}`),
    identity: { anchor: `batch-${index}` },
  }));
  const malformed = f.local({
    embed: async (batch) =>
      f.embed.mock.calls.length === 0 ? f.embed(batch) : [],
  });
  await expect(malformed.prepare(findings, f.targetId)).rejects.toThrow(
    "invalid number of vectors",
  );
  expect(f.embed.mock.calls[0]![0].length).toBeGreaterThan(1);

  for (const outcome of ["late success", "late rejection"]) {
    const controller = new AbortController();
    const reason = new Error("Canceled during embedding");
    let responded = false;
    const embed = mock(async (batch: readonly Finding[]) => {
      queueMicrotask(() => controller.abort(reason));
      await nextTurn();
      responded = true;
      if (outcome === "late rejection")
        throw new Error("Late provider failure");
      return batch.map(() => ({ model: EMBEDDING_MODEL, vector }));
    });
    const local = f.local({ embed }, false, controller.signal);
    await expect(local.prepare(findings, f.targetId)).rejects.toBe(reason);
    expect(responded).toBe(false);
    await nextTurn();
    expect(responded).toBe(true);
    expect(embed).toHaveBeenCalledTimes(1);
  }
  await f.local().prepare(findings, f.targetId);
  await f.local().prepare(findings, f.targetId);
  const completed = f.embed.mock.calls.flatMap(([batch]) =>
    batch.map((f) => f.findingId),
  );
  expect(completed.sort()).toEqual(findings.map((f) => f.findingId).sort());
});

test("cancellation at embedding admission does not start the adapter", async () => {
  const f = await fixture();
  const controller = new AbortController();
  const reason = new Error("Canceled at embedding admission");
  const add = controller.signal.addEventListener.bind(controller.signal);
  const local = new LocalDeduplication(
    f.environment,
    { repositoryId: f.targetId },
    f.repository,
    controller.signal,
    async (...args) => {
      const prepared = await runWorkbench(...args);
      controller.signal.addEventListener = (
        ...args: Parameters<typeof add>
      ) => {
        add(...args);
        controller.abort(reason);
      };
      return prepared;
    },
    f.embedding,
  );
  await expect(local.prepare([f.anchor], f.targetId)).rejects.toBe(reason);
  await nextTurn();
  expect(f.embed).not.toHaveBeenCalled();
});

test("local preparation abandons a pending key without leaking listeners or starting a later request", async () => {
  const f = await fixture();
  const controller = new AbortController();
  const reason = new Error("Canceled");
  const request = mock(rejecting("Unexpected embedding request"));
  let returned = false;
  const embedder = new OpenAiFindingEmbedder(
    async () => {
      queueMicrotask(() => controller.abort(reason));
      await nextTurn();
      returned = true;
      return "late credential";
    },
    request,
    undefined,
    controller.signal,
  );
  const local = f.local(embedder, false, controller.signal);
  await expect(local.prepare([f.anchor], f.targetId)).rejects.toBe(reason);
  expect(returned).toBe(false);
  expect(getEventListeners(controller.signal, "abort")).toEqual([]);
  await nextTurn();
  expect(returned).toBe(true);
  expect(request).not.toHaveBeenCalled();
  await f.local().prepare([f.anchor], f.targetId);
  expect(f.embed).toHaveBeenCalledWith([f.anchor]);
});

test("empty, canceled and mismatched directories do not embed the stored corpus", async () => {
  const f = await fixture();
  await f.insertFinding(f.anchor);
  await f.local().prepare([], f.targetId);
  const signal = AbortSignal.abort(new Error("Canceled"));
  await expect(
    f.local(undefined, true, signal).prepare([f.anchor], f.targetId),
  ).rejects.toBe(signal.reason);
  const repository = join(f.root, "other-checkout");
  await mkdir(repository);
  await expect(f.dedupe({ repository })).rejects.toThrow(
    "scan target does not match",
  );
  expect(f.embed).not.toHaveBeenCalled();
});

test("local workbench calls receive the signal and surface cancellation after commit", async () => {
  const f = await fixture();
  const controller = new AbortController();
  const reason = new Error("Canceled during group commit");
  await expect(
    f.dedupe(
      { signal: controller.signal },
      {
        reviewer: emptyNeighborhoodReviewer(),
        runWorkbench: async (args, input, signal) => {
          expect(signal).toBe(controller.signal);
          const result = await f.workbench(args, input, signal);
          if (args[0] === "store-dedupe-groups") controller.abort(reason);
          return result;
        },
      },
    ),
  ).rejects.toBe(reason);
});

test("commit rejects a member whose repository association changed after review", async () => {
  const f = await fixture();
  const neighbor = neighborOf(f.anchor);
  await f.insertFinding(neighbor);
  const local = f.local();
  await local.prepare([f.anchor], f.targetId);
  using db = openWorkflowStore(f.environment);
  db.prepare(
    "DELETE FROM finding_repositories WHERE finding_id=? AND repository_id=?",
  ).run(neighbor.findingId, f.targetId);
  const commit = local.storeDedupeGroups([
    [f.anchor.findingId, neighbor.findingId],
  ]);
  await expect(commit).rejects.toThrow(/changed/i);
  expect(await f.store.listDedupeGroups(neighbor.findingId)).toEqual([]);
});

test("all-repository commit accepts reviewed foreign members only", async () => {
  const f = await fixture();
  const foreign = neighborOf(f.anchor);
  await f.insertFinding(foreign, "other-repository");
  const local = f.local(undefined, true);
  await local.prepare([f.anchor], f.targetId);
  const pair = [f.anchor.findingId, foreign.findingId];
  const late = neighborOf(f.anchor, "unseen");
  await f.insertFinding(late, "other-repository");
  await expect(
    local.storeDedupeGroups([pair, [f.anchor.findingId, late.findingId]]),
  ).rejects.toThrow(/changed/i);
  expect(await f.store.listDedupeGroups(f.anchor.findingId)).toEqual([]);
  await local.storeDedupeGroups([pair]);
  expect(await f.store.listDedupeGroups(foreign.findingId)).toHaveLength(1);
});
