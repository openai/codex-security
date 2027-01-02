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
} from "./response.js";
import {
  graphQuerySchema,
  serviceAnswerSchema,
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
  "query-graph": {
    description: `Read the graph and service lookup status. ${traceHistory} Search names or give a node ID for static paths and citations. Sampled stacks are separate witnesses: select a witness to inspect ordered frames, or node plus witness for its adjacent observed calls. Calls from different witnesses do not form an observed path; missing sampled calls do not prove absence.`,
    schema: graphQuerySchema,
    search: () => ({
      source: "Dependency evidence graph",
      details: [traceHistory],
    }),
  },
};

export async function createDependencyGraphSession(
  checkout: string,
  catalogConfigured: boolean,
  {
    traceScopeChanged,
    excludedSourcePaths,
    productionDiscovery = false,
    journal,
  }: {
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
      graph.recordCatalogResolution(entry.answer);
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
        ...(schema === traceInputSchema && { bound: boundTraceResponse }),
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
          // A modified file can be restored before the trace is recorded.
          const targets = [...(paths ?? []), ...(files ?? [])];
          const workspaces = new Map<string, string | undefined>();
          const changed = async () => {
            if (!traceScopeChanged) return false;
            readRoot.verify();
            // A workspace can be outside the requested package directory.
            const inputs =
              targets.length && !targets.includes(".")
                ? [...targets, ...workspaces.keys()]
                : targets;
            if (await traceScopeChanged(inputs, signal)) return true;
            for (const [file, digest] of workspaces)
              if (provider.workspaceChanged(file, digest)) return true;
            return false;
          };
          const changedBefore = await changed();
          const result = await tracer.trace(
            { ...request, paths, files },
            signal,
            traceScopeChanged ? workspaces : undefined,
          );
          if (result.complete && (changedBefore || (await changed()))) {
            result.complete = false;
            result.limits.push(
              "The traced worktree differs from the pinned revision. Repeat the search in a clean checkout.",
            );
          }
          update({
            trace: [result, catalogConfigured && !request.source_only],
            files,
          });
          return reply(traceResponse(result));
        }
        case "resolve-services": {
          const request = serviceInputSchema.parse(args);
          if ("paths" in request) {
            const paths = request.paths.map((path) =>
              safeRelativePath(path, "Service question"),
            );
            const project =
              request.project === undefined
                ? undefined
                : safeRelativePath(request.project, "Service project", true);
            if (catalogConfigured) update({ paths, project });
            return boundGraphResponse(reply(graph.query()));
          }
          const project = safeRelativePath(request.project, "Service project");
          return reply({
            project,
            ...(await provider.findProjectReferences(project, signal)),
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
      const { path, project } = serviceAnswerSchema.parse(answer);
      update({
        answer: {
          ...answer,
          path: safeRelativePath(path, "Service question"),
          ...(project !== undefined && {
            project: safeRelativePath(project, "Service project", true),
          }),
        },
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
