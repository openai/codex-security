import type { prepareClaimReview } from "./analyzers/repository/claims.js";
import type { ExploitabilityVulnerabilityDraft } from "./report/schema.js";
import { nonempty as text } from "./schemas.js";
import { z } from "zod";
import { dependencyScopeChanged } from "./source-identity.js";
import { contractHelper } from "../bundled-plugin.js";
import type { DependencyAttemptStore } from "./attempt-store.js";
import { dependencyRecordHash } from "./record-hash.js";
import {
  dependencyReceiptSelectionSchema,
  selectedReceiptValue,
  requireEvidenceField,
  recordSourceNote,
  queryDependencySourceNotes,
} from "./evidence.js";
import type { FrozenDependencyAdvisory } from "./advisory.js";
import { versionTools } from "./version-tools.js";
import type { DependencySearch } from "./reachability.js";
import type { JsonObject } from "../config.js";
import { isRecord } from "../record.js";
import { errorMessage } from "../errors.js";
import {
  investigationServer,
  isCommandEvidence,
  dependencyEvidenceRecordSchema,
  type DependencyEvidenceRecord,
  evidencePageSize,
} from "./evidence-sources.js";
import type { LinkedDependencyEvidence } from "./linked-resources.js";
import { createDependencySourceWorkTools } from "./analyzers/repository/source-worklist.js";
import { createDependencySourceTools } from "./analyzers/repository/source-evidence.js";
import {
  createDependencyGraphEvidenceTools,
  type DependencyEvidenceGraph,
  type GraphChange,
} from "./graph-evidence.js";
import {
  claimFinding,
  queryClaimsSchema,
  submitPremisesSchema,
  type createPremiseQueue,
} from "./analyzers/repository/review-queue.js";

type Definition = { name: string; description: string; inputSchema: object };
export type Tool = Definition & {
  writes?: boolean;
  run(input: unknown): unknown;
};
interface Graph extends DependencyEvidenceGraph {
  close(): Promise<void> | void;
}
type Bridge = {
  url: string;
  close(): Promise<void>;
};
export interface InvestigationHelpers {
  createDependencyGraphSession(
    repository: string,
    catalog: boolean,
    options: {
      productionDiscovery: boolean;
      fullTraceReply: boolean;
      traceScopeChanged?: (
        paths: string[],
        signal?: AbortSignal,
      ) => Promise<boolean>;
      excludedSourcePaths?: readonly string[];
      journal?: <R>(
        apply: (entry: GraphChange) => R,
        entry?: GraphChange,
      ) => R | undefined;
    },
  ): Promise<Graph>;
  startDependencyToolServer(
    tools: Definition[],
    call: (name: string, args: unknown) => Promise<unknown>,
  ): Promise<Bridge>;
}

export async function openInvestigationGraph(
  { repository, revision }: { repository: string; revision: string },
  catalog: boolean,
  options: Parameters<InvestigationHelpers["createDependencyGraphSession"]>[2],
) {
  const helper = await contractHelper();
  return helper.createDependencyGraphSession(repository, catalog, {
    ...options,
    traceScopeChanged: (paths, signal) =>
      dependencyScopeChanged(repository, revision, paths, signal),
  });
}

export function createInvestigationNotes(options: {
  store: DependencyAttemptStore;
  repository: string;
  revision: string;
  signal?: AbortSignal;
}) {
  return {
    query: (raw: unknown) => queryDependencySourceNotes(options.store, raw),
    update: (raw: unknown) => recordSourceNote(options, raw),
  };
}

export interface InvestigationTools {
  definitions: Definition[];
  call(name: string, args: unknown): Promise<unknown>;
}
export function toolRegistry(
  tools: Tool[],
  signal?: AbortSignal,
  assertWritable?: () => void,
): InvestigationTools {
  const byName = new Map(tools.map((tool) => [tool.name, tool]));
  return {
    definitions: tools.map(({ name, description, inputSchema }) => ({
      name,
      description,
      inputSchema,
    })),
    async call(name, args) {
      signal?.throwIfAborted();
      const tool = byName.get(name);
      if (!tool) throw new Error("Unknown investigation tool: " + name);
      if (tool.writes) assertWritable?.();
      return tool.run(args);
    },
  };
}
export type InvestigationToolFactory = () => Promise<InvestigationTools>;
export async function startInvestigationTools(
  factory: InvestigationToolFactory,
) {
  const [bundle, tools] = await Promise.all([contractHelper(), factory()]);
  return bundle.startDependencyToolServer(tools.definitions, tools.call);
}

export { investigationServer };
const pageRequest = z.strictObject({
  id: text,
  path: dependencyReceiptSelectionSchema.shape.record.optional(),
  offset: z.int().nonnegative().optional(),
});
const readEvidence = pageRequest
  .extend({
    id: text.optional(),
    server: text.optional(),
    tool: text.optional(),
    selection: dependencyReceiptSelectionSchema
      .omit({ receiptId: true })
      .optional(),
  })
  .refine(
    ({ id, server, tool, selection, path }) =>
      id ? !server && !tool : !selection && !path,
    "Use server or tool to filter the receipt list. Supply an id to use selection or path.",
  );

const receiptData = dependencyEvidenceRecordSchema.omit({ sha256: true });

// Snapshot the same JSON an MCP client can receive before validating and hashing.
function localReceipt(
  tool: string,
  args: unknown,
  result: Record<string, unknown>,
): DependencyEvidenceRecord {
  const raw = { server: investigationServer, tool, arguments: args, result };
  const data = receiptData.parse(JSON.parse(JSON.stringify(raw)));
  return { ...data, sha256: dependencyRecordHash(data) };
}

// turn/start accepts at most 1 Mi characters of user text. Page a snapshot
// scoped to that request so concurrent claim revisions cannot change its input.
const maxPromptChars = 1_048_576;
type PromptInput = Record<string, unknown> & {
  approvedClaims?: ReturnType<typeof prepareClaimReview>["approvedClaims"];
  analyses?: Pick<
    ExploitabilityVulnerabilityDraft["analyses"][number],
    "coverage"
  >[];
};

export function dependencyAgentPrompt(
  instructions: string[],
  input: PromptInput,
): { prompt: string; packet?: DependencyEvidenceRecord } {
  const prefix = instructions.join("\n\n") + "\n\n";
  return pagedDependencyPrompt(
    input,
    (data, guidance) =>
      prefix +
      (guidance &&
        guidance + "Cite the original evidence keys inside the packet.\n\n") +
      JSON.stringify(data),
  );
}

// Measure the rendered request, including the output schema and any review proposal.
export function pagedDependencyPrompt(
  input: PromptInput,
  format: (data: Record<string, unknown>, guidance: string) => string,
): { prompt: string; packet?: DependencyEvidenceRecord } {
  const original = format(input, "");
  if (original.length <= maxPromptChars) return { prompt: original };
  const packet = localReceipt("agent_input", {}, input);
  const guidance =
    "The JSON below indexes a larger input. Use read-evidence with id " +
    packet.sha256 +
    " and path to inspect full entries by field name and zero-based array index. " +
    "Follow next as offset for further pages. Read the original entries for the decision under review. " +
    "The index preserves array order.\n\n";
  const preview = { ...packet.result };
  // A coverage reviewer needs each prior conclusion and its location up
  // front. Its full proof, entire source excerpts and decisions are pageable.
  const approved = input.approvedClaims;
  if (approved) {
    preview["approvedClaims"] = approved.map(
      ({ payload, decision, ...ref }) => {
        const finding = claimFinding(payload);
        const disposition =
          payload.kind === "disposition" ? payload.disposition : undefined;
        const premise = payload.kind === "premise" ? payload : undefined;
        return {
          ...ref,
          kind: payload.kind,
          dispositionKind: disposition?.kind,
          scope: premise?.scope ?? finding?.scope,
          location: finding?.location,
          locations: disposition?.locations,
          verdict: payload.kind === "use" ? payload.use.verdict : undefined,
          conclusion: premise?.statement ?? finding?.reason,
          sources: (premise?.sources ?? finding?.evidence ?? []).map(
            ({ path, startLine, endLine }) => ({
              path,
              startLine,
              endLine,
            }),
          ),
          evidenceKeys: decision?.evidenceKeys,
        };
      },
    );
  }
  const page = (value: unknown) => ({
    paged: true,
    ...(Array.isArray(value) && { length: value.length }),
  });
  const render = () => format(preview, guidance);
  let prompt = render();
  // Keep the unresolved count and the path to the callers in the reviewer's index.
  const analyses = input.analyses;
  if (prompt.length > maxPromptChars && analyses) {
    preview["analyses"] = analyses.map((analysis) => {
      const dispositions = analysis.coverage?.dispositions;
      if (!dispositions?.length) return analysis;
      return {
        ...analysis,
        coverage: {
          ...analysis.coverage,
          dispositions: {
            ...page(dispositions),
            unresolved: dispositions.filter((d) => d.kind === "unresolved")
              .length,
          },
        },
      };
    });
    prompt = render();
  }
  if (prompt.length > maxPromptChars) {
    const fields = Object.keys(preview).map((key) => ({
      key,
      length: JSON.stringify(preview[key]).length,
    }));
    for (const { key } of fields.sort((a, b) => b.length - a.length)) {
      preview[key] = page(preview[key]);
      prompt = render();
      if (prompt.length <= maxPromptChars) break;
    }
  }
  return { prompt, packet };
}

// Final synthesis and review have no investigation ledger. Expose only the
// immutable input for this turn, using the same paths and offsets as other readers.
export function packetReader(
  packet: DependencyEvidenceRecord,
  signal: AbortSignal,
): InvestigationToolFactory {
  const name = "read-evidence";
  return async () => ({
    definitions: [
      {
        name,
        description:
          "Read the original input by id and optional path. Pass next as offset to continue.",
        inputSchema: z.toJSONSchema(pageRequest),
      },
    ],
    async call(tool, raw) {
      signal.throwIfAborted();
      if (tool !== name) throw new Error("Unknown investigation tool: " + tool);
      const args = pageRequest.parse(raw);
      if (args.id !== packet.sha256)
        throw new Error("Unknown evidence ID: " + args.id);
      return evidencePage(packet, args);
    },
  });
}

/** Keep long original resource responses on the host; return only the requested witness page. */
export function evidencePage(
  record: DependencyEvidenceRecord,
  args: z.infer<typeof readEvidence>,
) {
  const payload: unknown = args.selection
    ? selectedReceiptValue(record, args.selection)
    : record.result;
  const value = requireEvidenceField(payload, args.path ?? []);
  const serialized = JSON.stringify(value),
    offset = args.offset ?? 0;
  return {
    ...receiptMetadata(record),
    ...(args.selection && { selection: args.selection }),
    path: args.path ?? [],
    offset,
    text: serialized.slice(offset, offset + evidencePageSize),
    next:
      offset + evidencePageSize < serialized.length
        ? offset + evidencePageSize
        : null,
  };
}
// A result can be paged repeatedly across several review turns.
const payloadHashes = new WeakMap<DependencyEvidenceRecord, string>();
function receiptMetadata(record: DependencyEvidenceRecord) {
  let originalPayloadSha256 = payloadHashes.get(record);
  if (originalPayloadSha256 === undefined) {
    originalPayloadSha256 = dependencyRecordHash(record.result);
    payloadHashes.set(record, originalPayloadSha256);
  }
  const linked = record as Partial<LinkedDependencyEvidence>;
  return {
    id: record.sha256,
    originalPayloadSha256,
    server: record.server,
    tool: record.tool,
    ...(isCommandEvidence(record) && {
      commandPreview: record.result.command.slice(0, 160),
    }),
    ...(linked.linkedFrom && {
      linkedFrom: linked.linkedFrom,
      contentSha256: linked.contentSha256,
    }),
  };
}
function boundedEvidence(record: DependencyEvidenceRecord) {
  const meta = receiptMetadata(record);
  if (meta.linkedFrom) return meta;
  if (JSON.stringify(record).length <= evidencePageSize) return record;
  return {
    server: record.server,
    tool: record.tool,
    sha256: record.sha256,
    originalPayloadSha256: meta.originalPayloadSha256,
    preview: evidencePage(record, { id: record.sha256 }),
    instructions:
      "Use read-evidence for the original selected value and subsequent pages.",
  };
}

/** Initial context is bounded across the entire evidence set. Both roles can page the full ledger. */
export function evidencePreviews(
  records: Iterable<DependencyEvidenceRecord>,
  fits: (value: unknown) => boolean,
) {
  const previews = [];
  for (const record of records) {
    const preview = boundedEvidence(record);
    if (!fits(preview)) break;
    previews.push(preview);
  }
  return previews;
}

function scopeFields(input: unknown) {
  if (!isRecord(input)) return [];
  return Object.entries(input).flatMap(([k, v]) => {
    if (
      typeof v === "string" ||
      typeof v === "number" ||
      typeof v === "boolean"
    )
      return [k + "=" + v];
    if (!Array.isArray(v)) return [];
    const values =
      k === "rules" ? v.filter(isRecord).map((rule) => rule["id"]) : v;
    return values.every((value) => typeof value === "string")
      ? [k + "=" + JSON.stringify(values)]
      : [];
  });
}
export type SearchSummary = {
  source: string;
  scope?: string[];
  details?: string[];
  evidenceReferences?: string[];
  result?: DependencySearch["result"];
  completeness?: DependencySearch["completeness"];
};

export type SearchTool = Definition & {
  run(
    input: unknown,
  ): Record<string, unknown> | Promise<Record<string, unknown>>;
  search(result: Record<string, unknown>, input: unknown): SearchSummary;
  bound?(result: Record<string, unknown>): Record<string, unknown>;
};

type RememberReceipt = (...args: Parameters<typeof localReceipt>) => string;

export function auditTools(
  tools: SearchTool[],
  onSearch: (search: DependencySearch) => void,
  remember?: RememberReceipt,
): Tool[] {
  return tools.map((tool) => ({
    ...tool,
    writes: true,
    async run(input) {
      const startedAt = new Date().toISOString();
      let response: Record<string, unknown>;
      const record = (summary: SearchSummary) =>
        onSearch({
          tool: tool.name,
          startedAt,
          finishedAt: new Date().toISOString(),
          details: [],
          result: "returned",
          completeness: "unknown",
          evidenceReferences: [],
          ...summary,
          scope: [...scopeFields(input), ...(summary.scope ?? [])],
        });
      try {
        response = await tool.run(input);
      } catch (error) {
        record({
          ...tool.search({}, input),
          result: "unknown",
          completeness: "error",
          details: [errorMessage(error)],
        });
        throw error;
      }
      const summary = tool.search(response, input);
      if (remember)
        (summary.evidenceReferences ??= []).push(
          remember(tool.name, input, { structuredContent: response }),
        );
      record(summary);
      return tool.bound ? tool.bound(response) : response;
    },
  }));
}

export function createInvestigationSession(options: {
  repository: string;
  store: DependencyAttemptStore;
  revision: string;
  advisoryDetails?: FrozenDependencyAdvisory[];
  signal: AbortSignal;
  productionDiscovery: boolean;
  excludedSourcePaths?: readonly string[];
  submitAssessments: Tool;
  evidenceSources: boolean;
  queue: ReturnType<typeof createPremiseQueue>;
  records: ReadonlyMap<string, DependencyEvidenceRecord>;
  failureRecords?: ReadonlyMap<string, DependencyEvidenceRecord>;
  record: (r: DependencyEvidenceRecord) => void;
  onSearch: (value: DependencySearch) => void;
  assertWritable: () => void;
}) {
  const { queue, records } = options;
  const sourceWork = createDependencySourceWorkTools();
  let graph: Promise<Graph> | undefined;
  function openGraph() {
    return (graph ??= openInvestigationGraph(options, options.evidenceSources, {
      productionDiscovery: options.productionDiscovery,
      fullTraceReply: true,
      excludedSourcePaths: options.excludedSourcePaths,
    }));
  }
  const sourceNotes = createInvestigationNotes(options);
  const remember: RememberReceipt = (tool, args, result) => {
    const record = localReceipt(tool, args, result);
    options.record(record);
    return record.sha256;
  };
  function resolveRecord(id: string) {
    const record = records.get(id) ?? options.failureRecords?.get(id);
    if (!record) throw new Error("Unknown evidence ID: " + id);
    return record;
  }
  const readers = (
    readOnly: boolean,
    packet?: DependencyEvidenceRecord,
  ): Tool[] => [
    {
      name: "read-evidence",
      description:
        'List captured receipts, optionally filtering by server or tool. To list native command receipts with command previews, specify {tool:"command_execution"}. Pass {id} to read the original response or {id,path:["content",0,"text"]} to read its first text block. For JSON, selection.record starts inside structuredContent (textBlock:null) or a parsed JSON text block (textBlock:index). Use next as the offset for the next page. originalPayloadSha256 identifies the complete response.',
      inputSchema: z.toJSONSchema(readEvidence),
      run(raw) {
        const args = readEvidence.parse(raw);
        if (args.id)
          return evidencePage(
            args.id === packet?.sha256 ? packet : resolveRecord(args.id),
            args,
          );
        const { server, tool, offset = 0 } = args;
        const page: ReturnType<typeof receiptMetadata>[] = [];
        const pageLength = 40;
        let count = 0;
        for (const ledger of [records, options.failureRecords]) {
          if (!ledger) continue;
          for (const r of ledger.values()) {
            if ((server && r.server !== server) || (tool && r.tool !== tool))
              continue;
            if (!tool && isCommandEvidence(r)) continue;
            if (count++ < offset) continue;
            if (page.length === pageLength)
              return { receipts: page, next: offset + pageLength };
            page.push(receiptMetadata(r));
          }
        }
        return { receipts: page, next: null };
      },
    },
    {
      name: "query-claims",
      description:
        "Find queued uses, candidate dispositions and premises with their exact references, evidence and review state. Check existing uses before assigning an assessment ID. Investigators can set wait=true for outstanding reviews. Reviewers always see the current state immediately.",
      inputSchema: z.toJSONSchema(queryClaimsSchema),
      run: (raw) => queue.query(raw, !readOnly),
    },
  ];
  const sourceTools = createDependencySourceTools({
    store: options.store,
    repository: options.repository,
    signal: options.signal,
    fetcher: fetch,
    recordExcerpt(excerpt: JsonObject) {
      return remember(
        "read-source",
        {
          sourceId: excerpt["sourceId"] ?? null,
          startLine: excerpt["startLine"] ?? null,
          endLine: excerpt["endLine"] ?? null,
        },
        { structuredContent: excerpt },
      );
    },
  });
  return {
    sourceWorkCoverage: sourceWork.coverage,
    async tools(
      readOnly: boolean,
      packet?: DependencyEvidenceRecord,
    ): Promise<InvestigationTools> {
      const tools = readers(readOnly, packet);
      for (const { name, description, schema, run } of versionTools) {
        tools.push({
          name,
          description,
          inputSchema: z.toJSONSchema(schema),
          run: (raw) => run(raw, options.advisoryDetails ?? []),
        });
      }
      if (!readOnly) {
        const g = await openGraph();
        const externalRecord = (id: string) => {
          const r = records.get(id);
          return r && r.server !== investigationServer ? r : undefined;
        };
        const graphTools = createDependencyGraphEvidenceTools(
          g,
          options.evidenceSources ? externalRecord : undefined,
          options.signal,
        );
        tools.push(
          { ...options.submitAssessments, writes: true },
          {
            name: "record-claims",
            writes: true,
            description:
              "Submit a batch of source- or receipt-backed premises for independent review while investigation continues. Investigators share the ledger. Use returned revision and hash when applying an approved premise to a use.",
            inputSchema: z.toJSONSchema(submitPremisesSchema),
            run: (raw) => queue.submit(raw),
          },
          ...auditTools(sourceTools, options.onSearch),
          ...auditTools(graphTools, options.onSearch, remember),
        );
      }
      const exposed = sourceWork.withGraphTools(tools, readOnly, sourceNotes);
      return toolRegistry(
        exposed,
        options.signal,
        readOnly ? undefined : options.assertWritable,
      );
    },
    async close() {
      if (graph) {
        const g = await graph.catch(() => undefined);
        await g?.close();
      }
    },
  };
}
