import type { SearchSummary } from "./investigation-session.js";
import { z } from "zod";
import { safeRelativePath } from "../contract-values.js";
import { type DependencyEvidenceRecord } from "./evidence-sources.js";
import { asRecord, isRecord } from "../record.js";

import {
  dependencyReceiptSelectionSchema,
  type DependencyReceiptSelection,
  evidenceField,
  readReceiptPayload,
  requireEvidenceField,
} from "./evidence.js";
const { record: path, textBlock: block } =
  dependencyReceiptSelectionSchema.shape;
const receipt = z.object({
  receiptId: z.string().min(1),
  textBlock: block.describe(
    "Use null for structured content or the index of a returned JSON text block.",
  ),
});
const resolveServices = "resolve-services";

function catalogTarget(args: unknown, path: FieldPath) {
  if (!isRecord(args) || args["provenance"] !== "caller_imported")
    return requireEvidenceField(args, path);
  const original = args["arguments"];
  // Older hosted lookups included the receipt wrapper in their selectors.
  if (path[0] === "arguments" && evidenceField(original, path) === undefined)
    return requireEvidenceField(args, path);
  return requireEvidenceField(original, path);
}

const projectInput = z.strictObject({
  project: z
    .string()
    .min(1)
    .describe("Checkout-relative project directory or build file."),
});
const serviceInput = z.strictObject({
  path: z
    .string()
    .min(1)
    .describe("Checkout-relative file whose services you looked up."),
  project: projectInput.shape.project.optional(),
  lookups: z
    .array(
      receipt.extend({
        target: path.describe(
          "Field in the original tool arguments that names the file or its consuming project.",
        ),
        records: path.describe(
          "Field in the returned JSON containing the service records for this lookup.",
        ),
        name: path.describe(
          "Service name field relative to each selected record.",
        ),
        id: path.describe(
          "Stable service ID field relative to each selected record.",
        ),
      }),
    )
    .min(1),
});

function hasMoreResults(value: unknown) {
  const page = asRecord(value);
  const cursor = page?.["nextCursor"];
  return (
    page?.["truncated"] === true ||
    page?.["hasMore"] === true ||
    (typeof cursor === "string" && cursor.length > 0)
  );
}

const resourceInput = receipt.extend({
  document: path
    .default([])
    .describe("Select the graph evidence document within the returned JSON."),
});
export const dependencyGraphEvidenceFormat = "codex-security-graph-evidence/v1";
// An inferred parent combines separate samples. Adjacent frames in that
// result cannot be recorded as an observed call.
export const sampledGraphMetadata = z.unknown().refine((raw) => {
  const metadata = asRecord(raw);
  const scope = asRecord(metadata?.["scope"]);
  const query = asRecord(scope?.["query"]);
  return (
    query?.["kind"] !== "async_parent" &&
    metadata?.["instance_correlation_verified"] !== false &&
    typeof metadata?.["join_basis"] !== "string"
  );
}, "An inferred graph join is not a captured call stack.");

const traceEntity = z.object({
  kind: z.string().min(1),
  name: z.string(),
  scope: z.string().optional(),
});

export const dependencyGraphEvidenceDocument = z.object({
  format: z.literal(dependencyGraphEvidenceFormat),
  metadata: sampledGraphMetadata.optional(),
  frame_order: z.literal("root_first"),
  observations: z.array(
    z.object({
      id: z.string().min(1),
      kind: z.literal("sampled_stack"),
      scope: z.record(z.string(), z.json()),
      frames: z.array(traceEntity),
    }),
  ),
});

type FieldPath = z.infer<typeof path>;
const catalogServiceSchema = z.strictObject({
  name: z.string(),
  scope: z.string(),
  source: z.string(),
  receiptSelections: z.array(dependencyReceiptSelectionSchema),
});
type Service = z.infer<typeof catalogServiceSchema>;

const catalogAnswerSchema = z.strictObject({
  path: z.string(),
  project: z.string().optional(),
  services: z.array(catalogServiceSchema),
  complete: z.boolean(),
  receiptSelections: catalogServiceSchema.shape.receiptSelections,
  source: z.string(),
});

// Check the fields needed for replay. Leave provider-specific details intact.
const traceLocation = { source: z.string(), line: z.number().optional() };
const traceScope = z.looseObject({
  evidence: z.array(
    z.looseObject({
      ...traceLocation,
      step: z.looseObject({
        from: traceEntity,
        relation: z.string(),
        to: traceEntity.optional(),
      }),
    }),
  ),
  textMatches: z
    .array(z.looseObject({ ...traceLocation, text: z.string() }))
    .optional(),
  ruleExecution: z.looseObject({ id: z.string() }).optional(),
});
export const graphChangeSchema = z.union([
  z.strictObject({
    trace: z.tuple([
      z.looseObject({ scopes: z.array(traceScope) }),
      z.boolean(),
    ]),
    files: z.array(z.string()).optional(),
  }),
  z.strictObject({
    paths: z.array(z.string()),
    project: z.string().optional(),
  }),
  z.strictObject({ answer: catalogAnswerSchema }),
  z.strictObject({
    observations: z.tuple([
      dependencyGraphEvidenceDocument.shape.observations,
      receipt.shape.receiptId,
      path,
      block,
    ]),
  }),
]);
export type GraphChange = z.infer<typeof graphChangeSchema>;

export interface DependencyEvidenceGraph {
  tools: {
    name: string;
    description: string;
    inputSchema: object;
    search(response: Record<string, unknown>, input: unknown): SearchSummary;
    bound?(result: Record<string, unknown>): Record<string, unknown>;
  }[];
  call(
    name: string,
    args: unknown,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>>;
  recordCatalogResolution(
    answer: z.infer<typeof catalogAnswerSchema>,
  ): Record<string, unknown>;
  recordObservations(
    rows: z.infer<typeof dependencyGraphEvidenceDocument>["observations"],
    receiptId: string,
    prefix: FieldPath,
    textBlock: number | null,
  ): Record<string, unknown>;
}

/** The model supplies selectors; service identities and sampled frames are read from original replies. */
export function createDependencyGraphEvidenceTools(
  graph: DependencyEvidenceGraph,
  getRecord?: (id: string) => DependencyEvidenceRecord | undefined,
  signal?: AbortSignal,
) {
  const tools = graph.tools
    .filter((tool) => tool.name !== resolveServices)
    .map((tool) => ({
      ...tool,
      run: (input: unknown) => graph.call(tool.name, input, signal),
    }));
  function serviceSearch(response: Record<string, unknown>): SearchSummary {
    const result = asRecord(response["service_resolution"]);
    return {
      source: "Service catalog resolution",
      completeness:
        result?.["pending"] || result?.["unresolved"] || result?.["truncated"]
          ? "partial"
          : "unknown",
    };
  }
  const local = {
    search: serviceSearch,
    name: resolveServices,
    description:
      "Pass project alone to find local configuration lines that mention its literal path. Use a path below the checkout root, such as apps/mail. For a root project, use its build file (for example, package.json) instead of '.'.",
    inputSchema: z.toJSONSchema(projectInput),
    run: (input: unknown) =>
      graph.call(resolveServices, projectInput.parse(input), signal),
  };
  if (!getRecord) return [...tools, local];

  function record(id: string) {
    const found = getRecord?.(id);
    if (!found || found.sha256 !== id)
      throw new Error("Unknown evidence receipt.");
    return found;
  }
  const catalogSchema = z.toJSONSchema(serviceInput);
  return [
    ...tools,
    {
      name: resolveServices,
      search: serviceSearch,
      description:
        "After querying a catalog, pass path and lookups to link the file to services in the cited replies. Include project if you queried a verified consuming project. Without explicit coverage, observed services are retained and the question stays open. " +
        local.description,
      inputSchema: {
        type: "object",
        properties: catalogSchema.properties,
        anyOf: [local.inputSchema, catalogSchema],
      },
      async run(input: unknown) {
        if (isRecord(input) && !("path" in input || "lookups" in input))
          return local.run(input);
        const args = serviceInput.parse(input);
        const file = safeRelativePath(args.path, "Service question");
        const project =
          args.project === undefined
            ? undefined
            : safeRelativePath(args.project, "Service project", true);
        const services = new Map<string, Service>();
        const selections: DependencyReceiptSelection[] = [];
        const sources = new Set<string>();
        let complete = true;
        for (const lookup of args.lookups) {
          const rec = record(lookup.receiptId);
          const target = catalogTarget(rec.arguments, lookup.target);
          if (
            typeof target !== "string" ||
            (target !== file && target !== project)
          )
            throw new Error(
              "Catalog arguments must identify the file or its project.",
            );
          const selection = {
            receiptId: rec.sha256,
            textBlock: lookup.textBlock,
            record: lookup.records,
          };
          const payload = readReceiptPayload(rec.result, lookup.textBlock);
          const coverage = asRecord(asRecord(payload)?.["coverage"]);
          let partial = hasMoreResults(rec.result) || hasMoreResults(coverage);
          // A continuation may sit beside the selected rows inside a nested page.
          let rows = payload;
          for (const key of lookup.records) {
            partial ||= hasMoreResults(rows);
            rows = requireEvidenceField(rows, [key]);
          }
          if (!Array.isArray(rows))
            throw new Error("Expected a service result array.");
          const source = rec.server + "/" + rec.tool;
          sources.add(source);
          selections.push(selection);
          if (coverage?.["complete"] === true && !partial)
            selections.push({ ...selection, record: ["coverage", "complete"] });
          else complete = false;
          for (const [index, row] of rows.entries()) {
            const name = requireEvidenceField(row, lookup.name),
              id = requireEvidenceField(row, lookup.id);
            if (
              typeof name !== "string" ||
              !name.trim() ||
              !(
                (typeof id === "string" && id.trim()) ||
                (typeof id === "number" && Number.isSafeInteger(id))
              )
            )
              throw new Error(
                "Expected a nonempty service name and stable service ID.",
              );
            const scope = rec.server + ":" + String(id);
            const service = services.get(scope) ?? {
              name,
              scope,
              source: source + "#" + String(id),
              receiptSelections: [],
            };
            if (service.name !== name)
              throw new Error(
                "Conflicting names for the same catalog service ID.",
              );
            service.receiptSelections.push({
              receiptId: rec.sha256,
              textBlock: lookup.textBlock,
              record: [...lookup.records, index],
            });
            services.set(scope, service);
          }
        }
        signal?.throwIfAborted();
        return graph.recordCatalogResolution({
          path: file,
          complete,
          ...(project !== undefined && { project }),
          services: [...services.values()],
          source: [...sources].join(", "),
          receiptSelections: selections,
        });
      },
    },
    {
      name: "ingest-graph-evidence",
      search: () => ({ source: "Dependency evidence graph" }),
      description:
        "Load an original MCP reply or previously read linked JSON resource containing codex-security-graph-evidence/v1 with root_first sampled witnesses. Returns counts. Use query-graph for bounded witness details; a sample alone does not establish caller access or deployment coverage.",
      inputSchema: z.toJSONSchema(resourceInput, { io: "input" }),
      run(input: unknown) {
        const args = resourceInput.parse(input),
          rec = record(args.receiptId);
        const observations = dependencyGraphEvidenceDocument.parse(
          requireEvidenceField(
            readReceiptPayload(rec.result, args.textBlock),
            args.document,
          ),
        ).observations;
        return graph.recordObservations(
          observations,
          rec.sha256,
          [...args.document, "observations"],
          args.textBlock,
        );
      },
    },
  ];
}
