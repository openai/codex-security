import { z } from "zod";
import { createDependencySourceWorkTools } from "./analyzers/repository/source-worklist.js";
import type { DependencyAttemptStore } from "./attempt-store.js";
import type { DependencyEvidenceRecord } from "./evidence-sources.js";
import {
  createDependencyGraphEvidenceTools,
  type DependencyEvidenceGraph,
} from "./graph-evidence.js";
import {
  createInvestigationNotes,
  openInvestigationGraph,
  auditTools,
  toolRegistry,
  type InvestigationTools,
} from "./investigation-session.js";

export const planSchema = z.strictObject({
  explanation: z.string().optional(),
  plan: z.array(
    z.strictObject({
      step: z.string().trim().min(1),
      status: z.enum(["pending", "in_progress", "completed"]),
    }),
  ),
});

// Each process has a local view. Catch up before queries and serialize
// validation plus append, so competing assignments see the same prior work.
function journal(store: DependencyAttemptStore, kind: string) {
  let cursor = 0;
  return <E, R>(apply: (entry: E) => R, entry?: E): R | undefined => {
    function sync() {
      for (;;) {
        const next = store.get<E>(kind, String(cursor));
        if (next === undefined) break;
        apply(next);
        cursor++;
      }
    }
    if (entry === undefined) {
      store.read(sync);
      return;
    }
    let result: R | undefined;
    store.transaction(() => {
      sync();
      store.set(kind, String(cursor), entry);
      // Use the stored JSON on the first application too. Some graph keys
      // include serialized receipt selections and native match objects.
      result = apply(store.get<E>(kind, String(cursor))!);
      cursor++;
    });
    return result;
  };
}

/** Open shared research in an attempt already bound to this target by the host. */
export function createInvestigationWorkspace(options: {
  store: DependencyAttemptStore;
  repository: string;
  revision: string;
  signal?: AbortSignal;
  assertWritable?: () => void;
  getRecord: (id: string) => DependencyEvidenceRecord | undefined;
  seedGraph?: (
    graph: Pick<DependencyEvidenceGraph, "recordObservations">,
  ) => void;
}) {
  const { store, signal, getRecord } = options;
  const work = createDependencySourceWorkTools(journal(store, "source-work"));
  const notes = createInvestigationNotes(options);
  let graph: ReturnType<typeof openInvestigationGraph> | undefined;
  async function loadGraph() {
    const changes = journal(store, "graph-change");
    let seeding = true;
    const g = await openInvestigationGraph(options, true, {
      productionDiscovery: false,
      fullTraceReply: true,
      // Rebuild immutable inputs once, before replaying any journal entries.
      journal: (apply, entry) =>
        seeding && entry !== undefined ? apply(entry) : changes(apply, entry),
    });
    options.seedGraph?.(g);
    seeding = false;
    return g;
  }
  function openGraph() {
    return (graph ??= loadGraph());
  }
  function updatePlan(raw: unknown) {
    const plan = planSchema.parse(raw);
    store.set("plan", "active", plan);
    return plan;
  }
  return {
    async graphSummary() {
      const counts: Record<string, unknown> =
        options.seedGraph || store.size("graph-change")
          ? await (await openGraph()).call("query-graph", {}, signal)
          : {};
      return {
        code_paths_found: counts["code_paths_found"] ?? 0,
        services_found: counts["services_found"] ?? 0,
        witnesses_found: counts["witnesses_found"] ?? 0,
        observed_calls_found: counts["observed_calls_found"] ?? 0,
        observations_omitted: counts["observations_omitted"] ?? 0,
      };
    },
    coverage: () =>
      store.read(() => ({
        plan: store.get<z.infer<typeof planSchema>>("plan", "active") ?? null,
        sourceWork: work.query({}),
        limitations: work.coverage.limitations(),
      })),
    async tools(): Promise<InvestigationTools> {
      const g = await openGraph();
      const tools = work.withGraphTools(
        auditTools(
          createDependencyGraphEvidenceTools(g, getRecord, signal),
          (search) => {
            // Looking up existing evidence during review must leave the draft unchanged.
            if (search.tool === "query-graph") return;
            store.transaction(() => {
              if (store.get("investigation", "final")) return;
              store.set("search", String(store.size("search")), search);
            });
          },
        ),
        false,
        notes,
      );
      tools.push({
        name: "update-plan",
        writes: true,
        description:
          "Replace the shared investigation plan with the supplied steps and statuses.",
        inputSchema: z.toJSONSchema(planSchema),
        run: (input) => store.transaction(() => updatePlan(input)),
      });
      return toolRegistry(tools, signal, options.assertWritable);
    },
    async close() {
      await (await graph)?.close();
    },
  };
}
