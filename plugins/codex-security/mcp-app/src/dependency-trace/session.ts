import * as z from "zod/v4";
import { safeRelativePath } from "../contract-values.js";
import { createDiscoveryScope } from "./discovery-scope.js";
import {
  EvidenceGraph,
  boundGraphResponse,
  type ServiceResolution,
} from "./graph.js";
import { localProvider, openTraceCheckout } from "./provider.js";
import {
  boundTraceResponse,
  traceHistory,
  traceResponse,
  traceSearch,
  traceSummary,
} from "./response.js";
import {
  graphQuerySchema,
  serviceInputSchema,
  traceInputSchema,
} from "./schema.js";
import { createDependencyTracer } from "./trace.js";
import type { TraceObservation } from "./types.ts";

// Replay only graph inputs. Traces and catalog lookups must never run again
// just to reopen the graph in another process.
type GraphChange =
  | { trace: Parameters<EvidenceGraph["addTrace"]>; files?: string[] }
  | { paths: string[]; project?: string }
  | { answer: ServiceResolution }
  | { observations: Parameters<EvidenceGraph["recordObservations"]> };

const dependencyGraphTools = {
  "trace-code": {
    description:
      "Search source files and dependency manifests in the current working tree, including local edits. Use source_terms with a required symbol and optional directory paths to select files for OpenGrep. When supplying exact files, omit source_terms. The graph retains cited dependency declarations, candidate calls, and same-file flows.",
    schema: traceInputSchema,
    search: traceSearch,
  },
  "resolve-services": {
    description:
      "Request a service lookup for checkout-relative files in the configured catalogs. Use query-graph to check its status. Supply a project alone to search local configuration for references to that project.",
    schema: serviceInputSchema,
    search: () => ({ source: "Service catalog resolution" }),
  },
  "query-graph": {
    description: `Read the graph and service lookup status. ${traceHistory} Search names or give a node ID for static paths and citations. Sampled stacks are separate witnesses: select a witness to inspect ordered frames, or node plus witness for its adjacent observed calls. Calls from different witnesses do not form an observed path; missing sampled calls do not prove absence.`,
    schema: graphQuerySchema,
    search: () => ({
      source: "Dependency evidence graph",
      details: [traceHistory],
    }),
  },
};

function catalogInput(args: unknown) {
  const { paths, project } = serviceInputSchema.parse(args);
  return {
    paths: paths?.map((path) => safeRelativePath(path, "Service question")),
    project:
      project === undefined
        ? undefined
        : safeRelativePath(project, "Service project", paths !== undefined),
  };
}

export async function createDependencyGraphSession(
  checkout: string,
  catalogConfigured: boolean,
  {
    fullTraceReply = false,
    traceScopeChanged,
    excludedSourcePaths,
    productionDiscovery = false,
    journal,
  }: {
    fullTraceReply?: boolean;
    traceScopeChanged?: (
      paths: string[],
      signal?: AbortSignal,
    ) => Promise<boolean>;
    excludedSourcePaths?: readonly string[];
    productionDiscovery?: boolean;
    journal?: <T>(
      apply: (entry: GraphChange) => T,
      next?: GraphChange,
    ) => T | undefined;
  } = {},
) {
  const bound = openTraceCheckout(checkout);
  const { root, readRoot } = bound;
  const sourceScope =
    productionDiscovery || excludedSourcePaths?.length
      ? await createDiscoveryScope(
          root,
          readRoot,
          excludedSourcePaths ?? [],
          productionDiscovery,
        ).catch((error) => {
          readRoot.close();
          throw error;
        })
      : undefined;
  const provider = localProvider(bound, sourceScope);
  const tracer = createDependencyTracer(root, provider);
  const graph = new EvidenceGraph();

  function apply(entry: GraphChange) {
    if ("trace" in entry) {
      for (const file of entry.files ?? []) sourceScope?.includeExactFile(file);
      graph.addTrace(...entry.trace);
    } else if ("paths" in entry) {
      graph.requestServices(entry.paths, entry.project, true);
    } else if ("answer" in entry) {
      graph.requestServices([entry.answer.path], entry.answer.project, true);
      graph.resolveServices([entry.answer]);
    } else return graph.recordObservations(...entry.observations);
  }
  function update(entry: GraphChange) {
    return journal ? journal(apply, entry) : apply(entry);
  }

  function serviceResolution() {
    return {
      catalog_configured: catalogConfigured,
      ...graph.serviceResolution(),
    };
  }

  function reply(result: object): Record<string, unknown> & {
    service_resolution: ReturnType<typeof serviceResolution>;
  } {
    return {
      ...result,
      service_resolution: serviceResolution(),
    };
  }

  return {
    tools: Object.entries(dependencyGraphTools).map(
      ([name, { description, schema, search }]) => ({
        search,
        ...(schema === traceInputSchema &&
          fullTraceReply && { bound: boundTraceResponse }),
        name,
        description,
        inputSchema: z.toJSONSchema(schema, { io: "input" }),
      }),
    ),
    async call(name: string, args: unknown, signal?: AbortSignal) {
      journal?.(apply);
      switch (name) {
        case "trace-code": {
          const request = traceInputSchema.parse(args);
          const paths = request.paths?.map((path) =>
            safeRelativePath(path, "Trace scope", true),
          );
          const files = request.files?.map((path) =>
            safeRelativePath(path, "Trace file"),
          );
          const result = await tracer.trace(
            { ...request, paths, files },
            signal,
          );
          if (result.complete && traceScopeChanged) {
            const targets = [...(paths ?? []), ...(files ?? [])];
            if (await traceScopeChanged(targets, signal)) {
              result.complete = false;
              result.limits.push(
                "The traced worktree differs from the pinned revision. Repeat the search in a clean checkout.",
              );
            }
          }
          update({
            trace: [result, catalogConfigured && !request.source_only],
            files,
          });
          const response = traceResponse(result);
          return fullTraceReply
            ? reply(response)
            : boundGraphResponse(reply(traceSummary(response)));
        }
        case "resolve-services": {
          const { paths, project } = catalogInput(args);
          if (paths !== undefined) {
            if (catalogConfigured) update({ paths, project });
            return boundGraphResponse(reply(graph.query()));
          }
          return reply({
            project,
            ...(await provider.findProjectReferences(project!, signal)),
          });
        }
        case "query-graph": {
          const { node, witness, search } = graphQuerySchema.parse(args);
          return boundGraphResponse(
            reply(graph.query(node, { witness, search })),
          );
        }
        default:
          throw new Error(`Unknown dependency graph tool ${name}.`);
      }
    },
    // The SDK verifies catalog receipts before passing an answer to the graph.
    recordCatalogResolution(answer: ServiceResolution) {
      if (!catalogConfigured)
        throw new Error("Service catalogs are unavailable.");
      const { paths, project } = catalogInput({
        paths: [answer.path],
        project: answer.project,
      });
      const path = paths![0]!;
      update({
        answer: { ...answer, path, ...(project !== undefined && { project }) },
      });
      return boundGraphResponse(reply(graph.query()));
    },
    // The host reads observation receipts off-model and owns graph ingestion.
    // This method is deliberately absent from the model-visible tool list.
    recordObservations(
      observations: readonly TraceObservation[],
      receiptId: string,
      recordPrefix: readonly (string | number)[] = ["observations"],
      textBlock: number | null = 0,
    ) {
      return update({
        observations: [observations, receiptId, recordPrefix, textBlock],
      })!;
    },
    close: () => tracer.close(),
  };
}
