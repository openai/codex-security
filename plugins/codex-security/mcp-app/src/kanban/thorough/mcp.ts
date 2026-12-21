import { isAbsolute } from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod/v4";
import { boardRequest, type BoardHost } from "../../server/board-host.ts";
import {
  readingAnnotations,
  writingAnnotations,
} from "../../server/tool-annotations.ts";
import type { BoardConnection } from "../index.ts";
import type { openBindings } from "./bindings.ts";
import { challenge, threat, trace, validate, discovery } from "./schemas.ts";
import {
  inventory,
  start,
  loadPlan,
  reconcile,
  CoverageCache,
  stages,
  type Plan,
  type Inventory,
} from "./engine.ts";
import { runPool, diagnostic, type PoolResult } from "./pool.ts";
import {
  views,
  page,
  present,
  summary,
  type ThoroughResult,
} from "./presentation.ts";

const identifier = z.string().regex(/^[a-f0-9]{32}$/u);
const planInput = z.strictObject({
  repo: z.string().refine(isAbsolute, "Select an absolute repository path."),
  ref: z
    .string()
    .regex(/\S/u)
    .describe(
      "Local Git commit or ref to pin. Uncommitted changes are excluded.",
    ),
  scope: z
    .array(z.string().min(1))
    .optional()
    .describe(
      "Literal repository-relative paths. Omit to review the entire committed tree.",
    ),
  userContext: z.string().optional(),
  requestId: z
    .string()
    .regex(/\S/u)
    .describe(
      "Reuse this ID and the same arguments to recover an interrupted plan.",
    ),
});
const runInput = z.strictObject({
  boardId: identifier,
  maxReviews: z
    .int()
    .positive()
    .describe(
      "Maximum additional claim attempts for this call, including failed reviews.",
    ),
  concurrency: z.int().positive().default(1),
});
const getInput = z.strictObject({
  boardId: identifier,
  view: z.enum(views).default("gaps"),
  offset: z.int().nonnegative().default(0),
  limit: z.int().min(1).max(500).default(100),
  atCursor: z
    .int()
    .nonnegative()
    .optional()
    .describe("Pass the cursor from the previous page to detect changes."),
});

type Request = Awaited<ReturnType<typeof boardRequest>>;
type Extra = Parameters<typeof boardRequest>[1];
type Bindings = ReturnType<typeof openBindings>;

async function withStore(
  request: Request,
  action: (
    connection: BoardConnection,
    bindings: Bindings,
  ) => Promise<ThoroughResult>,
) {
  const { openBindings } = await import("./bindings.ts");
  const connection = request.openBoard();
  try {
    const bindings = openBindings(request.dataDir);
    try {
      return present(await action(connection, bindings), request.dataDir);
    } finally {
      bindings.close();
    }
  } finally {
    connection.close();
  }
}

const saveInput = (q: z.infer<typeof planInput>) =>
  JSON.stringify([q.repo, q.ref, q.scope, q.userContext]);
const snapshot = (
  request: Request,
  target:
    | Plan
    | (Pick<Plan, "repo" | "commit" | "userContext"> & { scope?: string[] }),
  withReader = false,
) =>
  inventory({
    withReader,
    ...target,
    assumptionPolicy:
      "digest" in target ? (target.assumptionPolicy ?? null) : undefined,
    signal: request.signal,
    checkRead: request.assertReadable,
  });

type Coordinator = {
  host: BoardHost;
  cacheFor(dataDir: string): CoverageCache;
};
async function plan(
  { host, cacheFor }: Coordinator,
  extra: Extra,
  q: z.infer<typeof planInput>,
) {
  const request = await boardRequest(host, extra, q.repo);
  return withStore(request, async (c, bindings) => {
    const input = saveInput(q);
    const saved = bindings.retry(q.requestId, input);
    const target = saved?.plan ?? {
      repo: q.repo,
      commit: q.ref,
      scope: q.scope,
      userContext: q.userContext,
    };
    const inv = await snapshot(request, target);
    try {
      const binding = bindings.reserve(q.requestId, input, inv.plan);
      let boardId = binding.boardId;
      if (!boardId) {
        ({ boardId } = await start(c, inv, {
          runId: binding.runId,
          signal: request.signal,
        }));
        bindings.bind(q.requestId, boardId);
      }
      const coverage = await reconcile(c, inv, boardId, {
        signal: request.signal,
      });
      cacheFor(request.dataDir).save(inv, coverage);
      return summary(coverage);
    } finally {
      await inv.dispose();
    }
  });
}

async function resume(
  { host, cacheFor }: Coordinator,
  extra: Extra,
  q: z.infer<typeof getInput> | z.infer<typeof runInput>,
) {
  const { boardId } = q;
  return withStore(await boardRequest(host, extra), async (c, bindings) => {
    const { plan } = bindings.lookup(boardId);
    const request = await boardRequest(host, extra, plan.repo);
    const { signal } = request;
    const cache = cacheFor(request.dataDir);
    if ("view" in q) {
      const coverage = await cache.lookup(
        c,
        boardId,
        plan,
        request.assertReadable,
        signal,
      );
      if (coverage) return page(coverage, q);
    }
    const { assertSamePlan } = await import("./bindings.ts");
    assertSamePlan(plan, await loadPlan(c, boardId, request.signal));
    const inv = await snapshot(request, plan, !("view" in q));
    try {
      assertSamePlan(plan, inv.plan);
      const result =
        "view" in q ? undefined : await review(host, q, c, request, inv);
      let coverage;
      try {
        coverage = await reconcile(c, inv, boardId, { signal });
      } catch (error) {
        signal.throwIfAborted();
        if (!result?.interruption) throw error;
        return { boardId, ...result, coverageError: diagnostic(error) };
      }
      cache.save(inv, coverage);
      return "view" in q
        ? page(coverage, q)
        : { ...summary(coverage), ...result };
    } finally {
      await inv.dispose();
    }
  });
}

async function review(
  host: BoardHost,
  q: z.infer<typeof runInput>,
  connection: BoardConnection,
  request: Request,
  inv: Inventory,
): Promise<PoolResult> {
  const { workingDirectory } = inv;
  const all = stages(inv, { pluginRoot: host.pluginRoot });
  // Resolve outstanding questions before starting another file review.
  const order = [threat, trace, validate];
  if (inv.plan.assumptionPolicy) order.push(challenge);
  order.push(discovery);
  const priority = Object.fromEntries(order.map((s) => [s, all[s]]));
  const { serveSnapshot } = await import("./reader-server.ts");
  const reader = await serveSnapshot(workingDirectory);
  try {
    const executor = request.executor(reader);
    try {
      await executor.prepareParentTurn(workingDirectory, request.signal);
    } catch (error) {
      request.signal.throwIfAborted();
      return {
        interruption: { message: diagnostic(error) },
        budget: {
          maxReviews: q.maxReviews,
          attempted: 0,
          failed: 0,
          finished: 0,
        },
      };
    }
    return await runPool({
      ...q,
      connection,
      executor,
      workingDirectory,
      stages: priority,
      signal: request.signal,
    });
  } finally {
    await reader.close();
  }
}

/** Register only on the parent server, never the artifact-writer server. */
export function registerThoroughTools(server: McpServer, host: BoardHost) {
  let cached: { dataDir: string; cache: CoverageCache } | undefined;
  const coordinator: Coordinator = {
    host,
    cacheFor(dataDir) {
      if (cached?.dataDir !== dataDir)
        cached = { dataDir, cache: new CoverageCache() };
      return cached.cache;
    },
  };
  const _meta = { ui: { visibility: ["model"] } };
  server.registerTool(
    "plan_codex_security_thorough_scan",
    {
      title: "Plan a thorough scan",
      inputSchema: planInput,
      _meta,
      annotations: writingAnnotations,
      description:
        "Inventory a user-selected Git tree and create its durable review board. Makes no model calls. Returns the board ID, pinned commit and coverage denominator.",
    },
    (q, extra) => plan(coordinator, extra, q),
  );
  server.registerTool(
    "run_codex_security_thorough_scan",
    {
      title: "Run or resume thorough reviews",
      inputSchema: runInput,
      _meta,
      annotations: { ...writingAnnotations, idempotentHint: false },
      description:
        "Spend the user-approved budget on ready tickets. Each claim can start one native Codex review. Cancellation preserves accepted work. Check Get before authorizing more reviews after an interruption.",
    },
    (q, extra) => resume(coordinator, extra, q),
  );
  server.registerTool(
    "get_codex_security_thorough_scan",
    {
      title: "Check thorough scan coverage",
      inputSchema: getInput,
      _meta,
      annotations: readingAnnotations,
      description:
        "Reconcile saved evidence with the planned Git tree. Gaps include unfinished source reviews, unanswered assumption challenges and unresolved candidates. Inspect all files, challenges, candidates, reportable findings, issues or lines of the threat model. Makes no model calls.",
    },
    (q, extra) => resume(coordinator, extra, q),
  );
}
