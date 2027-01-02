import { z } from "zod";
import { planSchema } from "./record-schemas.js";
import { createDependencySourceWorkTools } from "./analyzers/repository/source-worklist.js";
import type { DependencyAttemptStore } from "./attempt-store.js";
import type { DependencyEvidenceRecord } from "./evidence-sources.js";
import {
  graphChangeSchema,
  createDependencyGraphEvidenceTools,
  type DependencyEvidenceGraph,
} from "./graph-evidence.js";
import {
  openInvestigationGraph,
  auditTools,
  toolRegistry,
  type InvestigationTools,
} from "./investigation-session.js";

// Each process has a local view. Catch up before queries and serialize
// validation plus append, so competing assignments see the same prior work.
function journal<E>(
  store: DependencyAttemptStore,
  get: (id: string) => E | undefined,
  set: (id: string, entry: E) => void,
  signal?: AbortSignal,
) {
  let cursor = 0;
  return <R>(apply: (entry: E) => R, entry?: E): R | undefined => {
    function sync() {
      for (;;) {
        const next = get(String(cursor));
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
    store.write(signal, () => {
      sync();
      set(String(cursor), entry);
      // Use the stored JSON on the first application too. Some graph keys
      // include serialized receipt selections and native match objects.
      result = apply(get(String(cursor))!);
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
  getRecord: (id: string) => DependencyEvidenceRecord | undefined;
  seedGraph?: (
    graph: Pick<DependencyEvidenceGraph, "recordObservations">,
  ) => void;
}) {
  const { store, signal, getRecord } = options;
  const work = createDependencySourceWorkTools(
    options,
    journal(
      store,
      (id) => store.get("source-work", id),
      (id, entry) => store.set("source-work", id, entry),
      signal,
    ),
  );
  let graph: ReturnType<typeof openInvestigationGraph> | undefined;
  async function loadGraph() {
    const changes = journal(
      store,
      (id) => store.get("graph-change", id),
      (id, entry) => store.set("graph-change", id, entry),
      signal,
    );
    let seeding = true;
    const g = await openInvestigationGraph(options, true, {
      productionDiscovery: false,
      // Rebuild immutable inputs once, before replaying any journal entries.
      journal: (apply, entry) => {
        if (entry !== undefined && !graphChangeSchema.validate(entry))
          throw new Error("Invalid graph entry");
        return seeding && entry !== undefined
          ? apply(entry)
          : changes(apply, entry);
      },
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
        plan: store.get("plan", "active") ?? null,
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
              if (store.has("investigation", "final")) return;
              store.set("search", String(store.size("search")), search);
            });
          },
        ),
        false,
      );
      tools.push({
        name: "update-plan",
        writes: true,
        description:
          "Replace the shared investigation plan with the supplied steps and statuses.",
        inputSchema: z.toJSONSchema(planSchema),
        run: (input) => store.write(signal, () => updatePlan(input)),
      });
      return toolRegistry(tools, signal, () => store.assertWritable(signal));
    },
    async close() {
      await (await graph)?.close();
    },
  };
}
