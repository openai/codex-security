import { hash } from "node:crypto";
import { writePublicationFindings } from "./support/sealed-scan.js";
import { existsSync } from "node:fs";
import { mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { join, relative } from "node:path";
import { onTestFinished, expect, test, mock } from "bun:test";
import type { JsonObject } from "../src/config.js";
import {
  FindingWorkflow,
  type WorkflowState,
} from "../src/finding-workflow.js";
import { publishScanToCustomInternal } from "../src/custom-publish.js";
import { prepareScanPublication } from "../src/publication.js";
import {
  type DeduplicateScanOptions,
  deduplicateScanDirectoryInternal,
} from "../src/deduplication/scan.js";
import { runWorkbench } from "../src/runtime.js";
import type { Finding, FindingsDocument } from "../src/models.js";
import type { CodexReview } from "../src/deduplication/codex-review.js";
import { CheckpointedReviewRunner } from "../src/deduplication/checkpointed-review.js";
import {
  CodexDeduplicationReviewer,
  type DuplicateDecision,
} from "../src/deduplication/deduplication-reviewer.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { DeduplicationReviewError } from "../src/errors.js";
import {
  storedReviews,
  openWorkflowStore,
  workflowFixture,
} from "./support/workflow-fixture.js";
import { rejecting } from "./support/errors.js";
import { workbenchMigrations } from "./support/workbench-fixtures.js";
import { git, initGitFixture } from "./git-fixture.js";

async function fixture(count?: number) {
  const value = await workflowFixture();
  onTestFinished(() => value[Symbol.asyncDispose]());
  const { environment, document, scanDir, repository } = value;
  if (count !== undefined)
    document.findings = await writePublicationFindings(
      scanDir,
      document.scanId,
      count,
    );
  const runtime = { environment, pluginRoot: PLUGIN_ROOT };
  const workbench = (args: readonly string[], input?: string) =>
    runWorkbench(runtime, args, input);
  const dedupe = (
    options: DeduplicateScanOptions,
    deps: Parameters<typeof deduplicateScanDirectoryInternal>[2],
  ) =>
    deduplicateScanDirectoryInternal(
      scanDir,
      { repository, ...options },
      { environment, ...deps },
    );
  return { ...value, dedupe, workbench };
}

function findingFetch(
  document: FindingsDocument,
  onGroupWrite?: (body: string) => void | Promise<void>,
  neighbors = document.findings,
) {
  return async function fetch(url: URL, init: RequestInit) {
    if (url.pathname.endsWith("/bulk/findings"))
      return Response.json(
        document.findings.map((finding) => finding.findingId),
      );
    if (onGroupWrite && url.pathname === "/v1/dedupe-groups") {
      await onGroupWrite(String(init.body));
      return Response.json([]);
    }
    const id = decodeURIComponent(url.pathname.split("/").at(-2)!);
    return Response.json({
      finding: document.findings.find((finding) => finding.findingId === id),
      potentialDuplicates: neighbors.filter(
        (finding) => finding.findingId !== id,
      ),
    });
  };
}

test("completed workflows preserve refusal outcomes without caching a false verdict", async () => {
  const { environment, document, dedupe } = await fixture(2);
  const options = {
    workflowId: "refused-review",
    findingsUrl: "http://synthetic.test",
  };
  let reviews = 0;
  const screening = { decisions: { "pair-1": sameRecommendation } };
  const dependencies = {
    reviewRunner: {
      async run<T>(review: CodexReview<T>): Promise<T> {
        reviews++;
        if (review.stage === "pair-review")
          throw new DeduplicationReviewError({
            stage: review.stage,
            model: review.model,
            category: "refusal",
            attempts: 1,
            reason: "The model refused the deduplication review.",
          });
        return review.validate(screening);
      },
    },
    fetch: findingFetch(document),
  };
  const result = await dedupe(options, dependencies);
  const ids = document.findings.map((f) => f.findingId);
  expect(result).toMatchObject({
    deduplicationStatus: "completed_with_refusals",
    duplicateGroups: [],
    uniqueFindingIds: ids,
    scanRepresentativeFindingIds: ids,
    refusals: [{ decision: "NO_DECISION", stage: "pair-review" }],
  });
  expect(reviews).toBe(3);
  expect(
    storedReviews(environment, options.workflowId).map((row) =>
      JSON.parse(row.result_json),
    ),
  ).toEqual([screening, screening]);
  expect(
    (await new FindingWorkflow(options.workflowId, environment).get())?.stages
      .dedupe,
  ).toEqual({ status: "completed", result });
  expect(await dedupe(options, dependencies)).toEqual(result);
  expect(reviews).toBe(3);
});

type Checkpoint = { key: string; binding: JsonObject; result: unknown };
const timestamp = "2026-08-01T00:00:00Z";
function restoreLegacyWorkflow(
  environment: NodeJS.ProcessEnv,
  state: WorkflowState,
  reviews: Checkpoint[] = [],
) {
  using db = openWorkflowStore(environment);
  db.exec(`DROP TABLE finding_workflow_reviews;
    DROP TABLE finding_workflows;
    DELETE FROM schema_migrations WHERE version IN (38, 39);`);
  for (const { statements } of workbenchMigrations(36, 37))
    db.exec(statements.join("\n"));
  db.query("INSERT INTO finding_workflows VALUES (?, ?, ?, ?)").run(
    state.id,
    JSON.stringify(state),
    timestamp,
    timestamp,
  );
  const add = db.query(
    "INSERT INTO finding_workflow_reviews VALUES (?, ?, ?, ?, ?)",
  );
  for (const { key, binding, result } of reviews)
    add.run(
      state.id,
      key,
      JSON.stringify(binding),
      JSON.stringify(result),
      timestamp,
    );
}

test("a terminated workflow resumes the unfinished stage and reuses the completed stage", async () => {
  const { environment } = await fixture();
  const path = new URL("../src/finding-workflow.ts", import.meta.url).href;
  const publish = {
    status: "completed",
    result: {
      scanId: "scan",
      repositoryId: "repo",
      findingCount: 1,
      findingIds: ["first"],
    },
  };
  const source = `import { FindingWorkflow } from ${JSON.stringify(path)};
const workflow = new FindingWorkflow("interrupted");
await workflow.run("publish", async () => (${JSON.stringify(publish.result)}));
await workflow.run("dedupe", async () => {
  setInterval(() => {}, 1000);
  process.stdout.write("ready");
  await new Promise(() => {});
});`;
  const child = Bun.spawn([process.execPath, "--eval", source], {
    env: environment,
    stdout: "pipe",
    stderr: "pipe",
  });
  try {
    const { value, done } = await child.stdout.getReader().read();
    if (done) throw new Error(await new Response(child.stderr).text());
    expect(new TextDecoder().decode(value)).toBe("ready");
  } finally {
    child.kill();
    await child.exited;
  }
  const workflow = new FindingWorkflow("interrupted", environment);
  expect((await workflow.get())?.stages).toMatchObject({
    publish,
    dedupe: { status: "running" },
  });
  expect(await workflow.run("publish", rejecting("Already published"))).toEqual(
    publish.result,
  );
  const result = {
    scanId: "scan",
    uniqueFindingIds: ["first"],
    duplicateGroups: [],
    deduplicationStatus: "completed" as const,
  };
  expect(await workflow.run("dedupe", async () => result)).toEqual(result);
  expect((await workflow.get())?.stages).toMatchObject({
    publish,
    dedupe: { status: "completed", result },
  });
});

test("a preview preserves a failed publication and a successful retry is reused", async () => {
  const { scanDir, environment, document } = await fixture();
  const options = {
    workflowId: "failed-publication",
    findingsUrl: "https://service.test",
  };
  const workflow = new FindingWorkflow(options.workflowId, environment);
  const ids = document.findings.map((f) => f.findingId);
  let posts = 0;
  const dependencies = {
    environment,
    fetch: async () =>
      ++posts === 1 ? new Response(null, { status: 503 }) : Response.json(ids),
  };
  await expect(
    publishScanToCustomInternal(scanDir, options, dependencies),
  ).rejects.toThrow("HTTP 503");
  const failure = (await workflow.get())?.stages.publish;
  expect(failure).toMatchObject({
    status: "failed",
    error: expect.stringContaining("HTTP 503"),
  });
  const preview = await publishScanToCustomInternal(
    scanDir,
    { ...options, dryRun: true },
    dependencies,
  );
  expect(preview.telemetry).toMatchObject({
    outcome: "preview",
    attempted: false,
  });
  expect((await workflow.get())?.stages.publish).toEqual(failure);
  expect(posts).toBe(1);
  const receipt = await publishScanToCustomInternal(
    scanDir,
    options,
    dependencies,
  );
  expect(receipt).toMatchObject({
    findingIds: ids,
    telemetry: { outcome: "completed", attempted: true },
  });
  expect((await workflow.get())?.stages.publish).toEqual({
    status: "completed",
    result: receipt,
  });
  const reused = await publishScanToCustomInternal(scanDir, options, {
    environment,
    fetch: rejecting("A completed publication must reuse its saved receipt"),
  });
  expect(reused.telemetry).toMatchObject({
    destination: "custom",
    outcome: "completed",
    attempted: false,
    counts: {
      selected: document.findings.length,
      submitted: 0,
      created: 0,
      reused: document.findings.length,
      acknowledged: 0,
      failed: 0,
    },
  });
  expect(reused.telemetry!.attemptId).not.toBe(receipt.telemetry!.attemptId);
  using db = openWorkflowStore(environment);
  for (const change of [
    { findingIds: ids.map(() => "another-finding") },
    { repositoryId: "another-repository" },
  ]) {
    db.query(
      "UPDATE finding_workflows SET results_json = json_set(results_json, '$.publish', json(?)) WHERE id = ?",
    ).run(JSON.stringify({ ...receipt, ...change }), options.workflowId);
    await expect(
      publishScanToCustomInternal(scanDir, options, dependencies),
    ).rejects.toThrow("does not match the sealed scan");
  }
  expect(posts).toBe(2);
});

test("an external directory resumes deduplication without republishing and retains its repository scope", async () => {
  const { scanDir, environment, document, repository } = await fixture();
  const original = await readFile(join(scanDir, "findings.json"), "utf8");
  const workflowId = "resume-example";
  const options = {
    workflowId,
    findingsUrl: "http://synthetic.test/service",
    allRepositories: true,
    repository: relative(process.cwd(), repository),
    expectedScanId: document.scanId,
  };
  const finding = document.findings[0]!;
  let publications = 0;
  let lookups = 0;
  const fetch = async (url: URL) => {
    if (url.pathname.endsWith("/bulk/findings")) {
      publications++;
      return Response.json([finding.findingId]);
    }
    expect(String(url)).toBe(
      `http://synthetic.test/service/v1/finding/${finding.findingId}/potential-duplicates?allRepositories=true`,
    );
    if (++lookups === 1) throw new Error("Synthetic lookup failure");
    return Response.json({ finding, potentialDuplicates: [] });
  };
  const dependencies = { environment, fetch };
  const receipt = await publishScanToCustomInternal(
    scanDir,
    options,
    dependencies,
  );
  const dedupe = () =>
    deduplicateScanDirectoryInternal(scanDir, options, dependencies);
  await expect(dedupe()).rejects.toThrow("Synthetic lookup failure");
  const workflow = new FindingWorkflow(workflowId, environment);
  expect(await workflow.get()).toMatchObject({
    repositoryPath: repository,
    scanId: document.scanId,
    scanDir,
    destination: "http://synthetic.test/service/",
    scope: { allRepositories: true },
    stages: {
      scan: { status: "completed" },
      publish: { status: "completed", result: receipt },
      dedupe: { status: "failed", error: "Synthetic lookup failure" },
    },
  });
  const result = await dedupe();
  expect(result).toEqual({
    scanId: document.scanId,
    uniqueFindingIds: [finding.findingId],
    scanRepresentativeFindingIds: [finding.findingId],
    duplicateGroups: [],
    deduplicationStatus: "completed",
  });
  expect(await dedupe()).toEqual(result);
  await expect(
    deduplicateScanDirectoryInternal(
      scanDir,
      { ...options, allRepositories: false },
      dependencies,
    ),
  ).rejects.toThrow("bound to a different scope");
  expect(publications).toBe(1);
  expect(lookups).toBe(2);
  expect(await readFile(join(scanDir, "findings.json"), "utf8")).toBe(original);
});

test("an empty workflow preserves its result across cancellation at completion and on cached lookup", async () => {
  const { environment, document, workbench, dedupe } = await fixture(0);
  const options = {
    workflowId: "empty-scan",
    findingsUrl: "http://synthetic.test",
  };
  const result = {
    scanId: document.scanId,
    uniqueFindingIds: [],
    scanRepresentativeFindingIds: [],
    duplicateGroups: [],
    deduplicationStatus: "completed" as const,
  };
  const fetch = mock(async (url: URL, init: RequestInit) => {
    expect(url.pathname).toBe("/v1/bulk/findings");
    expect(JSON.parse(init.body as string).findings).toEqual([]);
    return Response.json([]);
  });
  const workflow = new FindingWorkflow(options.workflowId, environment);
  for (const action of ["complete", "begin"]) {
    const controller = new AbortController();
    const reason = new Error(`Canceled after dedupe ${action}`);
    await expect(
      dedupe(
        { ...options, signal: controller.signal },
        {
          fetch,
          runWorkbench: async (args, input) => {
            const response = await workbench(args, input);
            const payload = input ? JSON.parse(input) : {};
            if (payload.stage === "dedupe" && payload.action === action)
              controller.abort(reason);
            return response;
          },
        },
      ),
    ).rejects.toThrow(reason.message);
    expect((await workflow.get())?.stages).toMatchObject({
      publish: {
        status: "completed",
        result: { findingIds: [], findingCount: 0 },
      },
      dedupe: { status: "completed", result },
    });
  }
  expect(await dedupe(options, { fetch })).toEqual(result);
  expect(fetch).toHaveBeenCalledTimes(1);
});

test("does not write workflow metadata into sealed artifacts", async () => {
  const { scanDir, environment } = await fixture();
  await expect(
    publishScanToCustomInternal(
      scanDir,
      { workflowId: "unsafe-location", findingsUrl: "http://synthetic.test" },
      {
        environment: {
          ...environment,
          CODEX_SECURITY_STATE_DIR: join(scanDir, "state"),
        },
        fetch: rejecting("Must not publish"),
      },
    ),
  ).rejects.toThrow("outside the sealed scan artifacts");
  expect(existsSync(join(scanDir, "state"))).toBe(false);
});

const sameRecommendation = {
  decision: "SAME" as const,
  rationale: "REVIEW_OUTPUT_ONLY: one correction covers the supplied paths.",
};

function merged(findings: readonly Finding[]) {
  return {
    ...sameRecommendation,
    canonicalFindingId: findings[0]!.findingId,
    mergedFinding: {
      ...findings[0]!,
      title: "MERGED_OUTPUT_ONLY",
      extensions: { originals: findings },
    },
  };
}
const distinct: DuplicateDecision = {
  decision: "DISTINCT",
  rationale: "REVIEW_OUTPUT_ONLY: independent corrections are required.",
};

test("saves an overlapping pair review after screening fails and reuses it at lower concurrency", async () => {
  const { environment, document, workbench, dedupe } = await fixture(2);
  const first = document.findings[0]!;
  const second = document.findings[1]!;
  const neighbor = { ...first, findingId: `csf_${"0".repeat(24)}` };
  const workflowId = "overlapping-reviews";
  const workflow = new FindingWorkflow(workflowId, environment);
  const pairStarted = Promise.withResolvers<void>();
  const screeningFailed = Promise.withResolvers<void>();
  const failure = new Error("Second screening failed");
  const calls: string[] = [];
  const events: string[] = [];
  let interrupt = true;
  const groupWrites = mock(() => {});
  const dependencies = {
    fetch: findingFetch(document, groupWrites, [neighbor]),
    runWorkbench: async (args: readonly string[], input?: string) => {
      const payload = input ? JSON.parse(input) : {};
      const response = await workbench(args, input);
      if (payload.action === "fail") {
        events.push("workflow-failed");
        throw new Error("Could not acknowledge the failed stage");
      }
      if (
        payload.action === "save-review" &&
        payload.binding.stage === "pair-review"
      )
        events.push("pair-saved");
      return response;
    },
    reviewRunner: {
      async run<T>(review: CodexReview<T>): Promise<T> {
        expect(review.prompt).not.toContain("REVIEW_OUTPUT_ONLY");
        const anchor = review.findingIds![0];
        const isSecond = anchor === second.findingId;
        expect(review.findingIds).toEqual([
          isSecond ? second.findingId : first.findingId,
          neighbor.findingId,
        ]);
        calls.push(`${review.stage}:${isSecond ? "second" : "first"}`);
        if (review.stage === "screening") {
          if (isSecond && interrupt) {
            await pairStarted.promise;
            events.push("screening-failed");
            screeningFailed.resolve();
            throw failure;
          }
          return review.validate({
            decisions: { "pair-1": isSecond ? distinct : sameRecommendation },
          });
        }
        pairStarted.resolve();
        await screeningFailed.promise;
        return review.validate(sameRecommendation);
      },
    },
  };
  const run = (concurrency: number) =>
    dedupe(
      { workflowId, findingsUrl: "http://synthetic.test", concurrency },
      dependencies,
    );
  await expect(run(2)).rejects.toBe(failure);
  expect(events).toEqual(["screening-failed", "pair-saved", "workflow-failed"]);
  expect((await workflow.get())?.stages.dedupe).toMatchObject({
    status: "failed",
    error: failure.message,
  });
  expect(groupWrites).not.toHaveBeenCalled();
  expect(calls.toSorted()).toEqual([
    "pair-review:first",
    "screening:first",
    "screening:second",
  ]);

  calls.length = 0;
  interrupt = false;
  const result = await run(1);
  expect(calls).toEqual(["screening:second"]);
  expect(result.duplicateGroups).toEqual([
    [neighbor.findingId, first.findingId],
  ]);
  expect(groupWrites).toHaveBeenCalledTimes(1);
  expect((await workflow.get())?.stages.dedupe).toEqual({
    status: "completed",
    result,
  });
});

async function groupWrite(withWorkflow = true) {
  const { environment, document, scanDir, workbench, dedupe } =
    await fixture(2);
  const local = document.findings[0]!;
  const foreign = { ...local, findingId: `csf_${"0".repeat(24)}` };
  const localIds = document.findings.map((finding) => finding.findingId).sort();
  const groups = [[foreign.findingId, ...localIds]];
  const result = {
    scanId: document.scanId,
    deduplicationStatus: "completed" as const,
    duplicateGroups: groups,
    uniqueFindingIds: [foreign.findingId],
    scanRepresentativeFindingIds: [localIds[0]!],
  };
  const workflow = new FindingWorkflow("interrupted-group", environment);
  const stage = async () => (await workflow.get())!.stages.dedupe;
  const pending = { result, pendingWrite: { groups } };
  const reviewer = {
    screen: mock(async () => ({ decisions: { "pair-1": sameRecommendation } })),
    reviewPair: mock(async () => sameRecommendation),
  };
  const post = mock((_body: string) => {});
  const fetch = mock(
    findingFetch(
      document,
      async (body) => {
        if (withWorkflow && post.mock.calls.length === 0)
          expect(await stage()).toMatchObject({
            status: "running",
            ...pending,
          });
        post(body);
      },
      [foreign],
    ),
  );
  const options = {
    workflowId: withWorkflow ? workflow.id : undefined,
    findingsUrl: "https://service.test",
  };
  const run = (signal?: AbortSignal, runWorkbench?: typeof workbench) =>
    dedupe({ ...options, signal }, { reviewer, runWorkbench, fetch });
  function expectWrites(count: number) {
    expect(post.mock.calls).toEqual(
      Array.from({ length: count }, () => [JSON.stringify({ groups })]),
    );
    const lookups = fetch.mock.calls.filter(([url]) =>
      url.pathname.endsWith("/potential-duplicates"),
    );
    expect(lookups).toHaveLength(2);
    expect(reviewer.screen).toHaveBeenCalledTimes(2);
    expect(reviewer.reviewPair).toHaveBeenCalledTimes(2);
  }
  return {
    run,
    workflow,
    stage,
    post,
    pending,
    result,
    scanDir,
    environment,
    workbench,
    expectWrites,
  };
}

test.each([true, false])(
  "cancellation after an acknowledged group write reaches the caller (workflow %j)",
  async (withWorkflow) => {
    const f = await groupWrite(withWorkflow);
    const controller = new AbortController();
    const error = new Error("Canceled after group write");
    f.post.mockImplementationOnce(() => controller.abort(error));
    await expect(f.run(controller.signal)).rejects.toBe(error);
    if (withWorkflow) {
      expect(await f.stage()).toEqual({
        status: "completed",
        result: f.result,
      });
      expect(await f.run()).toEqual(f.result);
    }
    f.expectWrites(1);
  },
);

test("replay never sends unrelated, overlapping or malformed groups to the findings service", async () => {
  const f = await groupWrite();
  await f.run();
  const state = (await f.workflow.get())!;
  const members = f.result.duplicateGroups.flat();
  const overlap = [
    ...f.result.uniqueFindingIds,
    ...f.result.scanRepresentativeFindingIds,
  ];
  const unrelated = [members, ["outside", "unrelated"]];
  for (const groups of [
    unrelated,
    [members, overlap],
    [[...members, ...members]],
    [[...members, ""]],
  ]) {
    state.stages.dedupe = {
      status: "failed",
      error: "Interrupted",
      result: { ...f.result, duplicateGroups: groups },
      pendingWrite: { groups },
    };
    // Keep one real legacy upgrade and exercise the same SDK checks for each
    // additional receipt without restarting the workbench.
    if (groups === unrelated) restoreLegacyWorkflow(f.environment, state);
    const replay = async () => JSON.parse(JSON.stringify({ workflow: state }));
    await expect(
      f.run(undefined, groups === unrelated ? undefined : replay),
    ).rejects.toThrow("sealed scan");
  }
  f.expectWrites(1);
});

test("an interrupted request replays a legacy pending write and prepares only the scan-local representative for publication", async () => {
  const f = await groupWrite();
  const controller = new AbortController();
  const error = new Error("Canceled during group write");
  f.post.mockImplementationOnce(() => {
    controller.abort(error);
    throw new Error("Connection reset");
  });
  await expect(f.run(controller.signal)).rejects.toBe(error);
  const state = (await f.workflow.get())!;
  expect(state.stages.dedupe).toMatchObject({ status: "failed", ...f.pending });
  // The old scan-ID workflow omitted the checkout path and stored only the global representative.
  delete state.repositoryPath;
  delete state.stages.dedupe.result!.scanRepresentativeFindingIds;
  restoreLegacyWorkflow(f.environment, state);
  expect(await f.run()).toEqual(f.result);
  const cached = await f.run();
  expect(cached).toEqual(f.result);
  const publication = await prepareScanPublication(f.scanDir, {
    destination: "linear",
    teamId: "synthetic-team",
    environment: f.environment,
    findingIds: cached.scanRepresentativeFindingIds,
  });
  expect(publication.issues.map((issue) => issue.findingId)).toEqual(
    f.result.scanRepresentativeFindingIds,
  );
  const saved = await f.stage();
  expect(saved.status).toBe("completed");
  expect(saved.pendingWrite).toBeUndefined();
  f.expectWrites(2);
});

test("a prepared group survives failures recording, sending and completing the write", async () => {
  const f = await groupWrite();
  const stop = new Error("Lost acknowledgement");
  const failed = { status: "failed", ...f.pending };
  await expect(
    f.run(undefined, async (args, input) => {
      const response = await f.workbench(args, input);
      if (input && JSON.parse(input).action === "prepare-dedupe") throw stop;
      return response;
    }),
  ).rejects.toBe(stop);
  expect(await f.stage()).toMatchObject(failed);
  expect(f.post).not.toHaveBeenCalled();

  f.post.mockImplementationOnce(() => {
    throw stop;
  });
  await expect(f.run()).rejects.toBe(stop);
  expect(await f.stage()).toMatchObject(failed);
  expect(f.post).toHaveBeenCalledTimes(1);

  await expect(
    f.run(undefined, async (args, input) => {
      const request = input && JSON.parse(input);
      if (request?.stage === "dedupe" && request.action === "complete")
        throw stop;
      return f.workbench(args, input);
    }),
  ).rejects.toBe(stop);
  expect(await f.stage()).toMatchObject(failed);
  expect(f.post).toHaveBeenCalledTimes(2);

  expect(await f.run()).toEqual(f.result);
  expect(await f.stage()).toEqual({ status: "completed", result: f.result });
  f.expectWrites(3);
});

test("the Node workbench stores and resumes typed screening and pair decisions on older workflow databases", async () => {
  const { environment, repository, document } = await fixture();
  const workflow = new FindingWorkflow("all-decisions", environment);
  await workflow.bind({});
  // A database with typed workflow columns might still lack the earlier review table.
  {
    using db = openWorkflowStore(environment);
    db.exec(
      "DROP TABLE finding_workflow_reviews; DELETE FROM schema_migrations WHERE version IN (37, 39)",
    );
  }
  const originals = [
    document.findings[0]!,
    { ...document.findings[0]!, findingId: `csf_${"f".repeat(24)}` },
  ];
  let calls = 0;
  const checkpoints: Checkpoint[] = [];
  const recordCheckpoint: typeof runWorkbench = async (
    options,
    args,
    input,
  ) => {
    const payload = input ? JSON.parse(input) : {};
    const result = await runWorkbench(options, args, input);
    if (payload.action === "save-review") checkpoints.push(payload);
    return result;
  };
  const runner = {
    async run<T>(review: CodexReview<T>): Promise<T> {
      calls++;
      return review.validate(
        review.model === "gpt-5.6-luna"
          ? {
              decisions: { "pair-1": { ...distinct } },
            }
          : merged(originals),
      );
    },
  };
  const makeReviewer = async () =>
    new CodexDeduplicationReviewer(
      new CheckpointedReviewRunner(
        new FindingWorkflow(workflow.id, environment, recordCheckpoint),
        runner,
        await workflow.sourceSnapshot(repository),
        { allRepositories: true },
        "synthetic-settings-hash",
      ),
    );
  const first = await makeReviewer();
  const screening = await first.screen(originals);
  const pair = await first.reviewPair(originals);
  expectRows(false);
  restoreLegacyWorkflow(environment, (await workflow.get())!, checkpoints);
  const resumed = await makeReviewer();
  expect(await resumed.screen(originals)).toEqual(screening);
  expect(await resumed.reviewPair(originals)).toEqual(pair);
  expect(pair).toEqual(merged(originals));
  expect(calls).toBe(2);
  expect(checkpoints).toHaveLength(2);
  expectRows(true);
  {
    using db = openWorkflowStore(environment);
    db.query(
      "UPDATE finding_workflow_reviews SET result_json=? WHERE review_key=?",
    ).run(
      JSON.stringify(
        merged([{ ...originals[0]!, findingId: `csf_${"0".repeat(24)}` }]),
      ),
      checkpoints[1]!.key,
    );
  }
  await expect(resumed.reviewPair(originals)).rejects.toThrow(
    "must belong to the assigned findings",
  );

  function expectRows(legacy: boolean) {
    const rows = storedReviews(environment, workflow.id);
    expect(rows).toHaveLength(2);
    for (const { key, binding, result } of checkpoints) {
      const source = binding["source"] as JsonObject;
      const row = rows.find((row) => row.review_key === key)!;
      expect(row).not.toHaveProperty("binding_json");
      expect(row).toMatchObject({
        workflow_id: workflow.id,
        review_contract_version: binding["version"],
        codex_version: binding["codexVersion"],
        source_repository_path: source["repository"],
        source_revision: source["revision"],
        source_refs_digest: source["refsDigest"],
        source_content_digest: source["content"],
        scope_repository_id: null,
        scope_all_repositories: 1,
        model: binding["model"],
        effort: binding["effort"],
        settings_digest: binding["settingsDigest"],
        prompt_digest: binding["promptDigest"],
        contract_digest: binding["contractDigest"],
      });
      if (legacy) expect(row.created_at).toBe(timestamp);
      expect(JSON.parse(row.result_json)).toEqual(result);
    }
  }
});

test("source snapshots include revisions and ignored content without following directory links", async () => {
  const { environment, repository, root } = await fixture();
  initGitFixture(repository, {
    ".gitignore": "ignored.txt\n",
    "tracked-directory/source.txt": "tracked source",
  });
  const workflow = new FindingWorkflow("source-snapshots", environment);
  const first = await workflow.sourceSnapshot(repository);
  await writeFile(join(repository, "ignored.txt"), "ignored source");
  const second = await workflow.sourceSnapshot(repository);
  expect(second["revision"]).toBe(first["revision"]);
  expect(second["content"]).not.toBe(first["content"]);
  git(
    repository,
    "commit",
    "--quiet",
    "--allow-empty",
    "-m",
    "Next synthetic revision",
  );
  const beforeRef = await workflow.sourceSnapshot(repository);
  expect(beforeRef["revision"]).not.toBe(first["revision"]);
  git(repository, "branch", "synthetic-source-reference");
  const afterRef = await workflow.sourceSnapshot(repository);
  expect(afterRef["revision"]).toBe(beforeRef["revision"]);
  expect(afterRef["refsDigest"]).not.toBe(beforeRef["refsDigest"]);
  const outside = join(root, "outside");
  await mkdir(outside);
  for (const name of ["linked", "tracked-directory"]) {
    const path = join(repository, name);
    await rm(path, { recursive: true, force: true });
    await writeFile(join(outside, "source.txt"), "before");
    await symlink(
      outside,
      path,
      process.platform === "win32" ? "junction" : "dir",
    );
    const before = await workflow.sourceSnapshot(repository);
    await writeFile(join(outside, "source.txt"), "after");
    expect(await workflow.sourceSnapshot(repository)).toEqual(before);
  }
});

test("plain source snapshots ignore nested Git metadata and still track nested files", async () => {
  const { environment, repository } = await fixture();
  const nested = join(repository, "nested");
  initGitFixture(nested, { "README.md": "initial\n" });
  const workflow = new FindingWorkflow("nested-source", environment);
  const snapshot = () =>
    workflow.sourceSnapshot(repository, { gitDisabled: true });
  const before = await snapshot();
  expect(before["revision"]).toBe("unversioned");
  expect(before["refsDigest"]).toBe(hash("sha256", ""));
  await writeFile(join(nested, ".git", "runtime-cache"), "bookkeeping");
  expect(await snapshot()).toEqual(before);
  await writeFile(join(nested, "README.md"), "changed\n");
  expect((await snapshot())["content"]).not.toBe(before["content"]);
});

test.skipIf(process.platform === "win32")(
  "source snapshots bind non-UTF-8 packed refs unless Git is disabled",
  async () => {
    const { environment, repository } = await fixture();
    initGitFixture(repository, { "README.md": "initial\n" });
    const workflow = new FindingWorkflow("packed-refs", environment);
    const initial = await workflow.sourceSnapshot(repository);
    expect(initial["revision"]).toBe(git(repository, "rev-parse", "HEAD"));
    const disabled = await workflow.sourceSnapshot(repository, {
      gitDisabled: true,
    });
    await writeFile(
      join(repository, ".git", "packed-refs"),
      Buffer.from(
        String(initial["revision"]) + " refs/heads/caf\xe9\n",
        "latin1",
      ),
    );
    const changed = await workflow.sourceSnapshot(repository);
    expect(changed["revision"]).toBe(initial["revision"]);
    expect(changed["refsDigest"]).not.toBe(initial["refsDigest"]);
    expect(
      await workflow.sourceSnapshot(repository, { gitDisabled: true }),
    ).toEqual(disabled);
  },
);

test("competing reviews cannot replace a decision or fail its pending write", async () => {
  const { environment, document, workbench, dedupe } = await fixture();
  const workflowId = "competing-reviews";
  const workflow = new FindingWorkflow(workflowId, environment);
  const post = mock(() => {});
  const fetch = findingFetch(document, post, [
    { ...document.findings[0]!, findingId: "csf_external" },
  ]);
  const options = { workflowId, findingsUrl: "https://synthetic.invalid" };
  const winner = await dedupe(options, {
    fetch,
    reviewer: {
      screen: async () => ({ decisions: { "pair-1": distinct } }),
      reviewPair: async () => distinct,
    },
    runWorkbench: async (args, input) => {
      if (!input || JSON.parse(input).action !== "prepare-dedupe")
        return workbench(args, input);
      // Delay the winner until the other reviewer has also finished.
      let prepared: Awaited<ReturnType<typeof workbench>> | undefined;
      const loser = await dedupe(options, {
        fetch,
        reviewer: {
          screen: async () => ({ decisions: { "pair-1": sameRecommendation } }),
          reviewPair: async () => sameRecommendation,
        },
        runWorkbench: async (other, payload) => {
          if (payload && JSON.parse(payload).action === "prepare-dedupe")
            prepared = await workbench(args, input);
          return workbench(other, payload);
        },
      }).catch((error: unknown) => error);
      const saved = (await workflow.get())!.stages.dedupe;
      expect(prepared).toBeDefined();
      expect(post).not.toHaveBeenCalled();
      expect(loser).toBeInstanceOf(Error);
      expect(saved.status).toBe("running");
      expect(saved.pendingWrite?.groups).toEqual([]);
      return prepared!;
    },
  });
  expect((await workflow.get())!.stages.dedupe).toEqual({
    status: "completed",
    result: winner,
  });
  expect(winner.duplicateGroups).toEqual([]);
});
