import { text, filePath, fail, digest } from "../../schemas.js";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { z } from "zod";
import type { DependencyEvidenceRecord } from "../../evidence-sources.js";
import type { JsonValue } from "../../../config.js";
import {
  dependencyRecordHash,
  type DependencyAttemptStore,
} from "../../attempt-store.js";
import {
  dependencyGraphEvidenceFormat,
  sampledGraphMetadata,
} from "../../graph-evidence.js";
import { readReceiptPayload, evidenceJsonValue } from "../../evidence.js";
import {
  stacksSchema,
  stackCaptureSchema,
  type StackCapture,
} from "./packet.js";
import { CodexSecurityError } from "../../../errors.js";
import { readRegularInputFileBytes } from "../../../prompt-files.js";
import { asRecord, canonicalJson, isRecord } from "../../../record.js";

export const runtimeEvidenceInputSchema = z
  .strictObject({
    kind: z
      .literal("runtime")
      .optional()
      .describe("Optional for replaying earlier runtime receipts."),
    server: text.refine(
      (name) => name !== "stack-packet",
      "A runtime receipt cannot use a host capture server name.",
    ),
    tool: text,
    arguments: evidenceJsonValue.optional(),
    scope: evidenceJsonValue.optional(),
    result: evidenceJsonValue.optional(),
    resource: z.strictObject({ path: filePath, sha256: digest }).optional(),
  })
  .refine(
    (
      input,
    ): input is typeof input &
      (
        | { result: JsonValue; resource?: undefined }
        | { result?: undefined; resource: NonNullable<typeof input.resource> }
      ) => (input.result !== undefined) !== (input.resource !== undefined),
    "Provide exactly one runtime result or resource.",
  );

interface RuntimeReceiptRecord {
  server: string;
  tool: string;
  arguments?: JsonValue;
  scope?: JsonValue;
  result: JsonValue;
  resourceSha256?: string;
}

interface PreparedRuntimeEvidence {
  sha256: string;
  record: RuntimeReceiptRecord;
}

/** Capture the supplied original before opening the short state transaction. */
export async function prepareRuntimeEvidence(
  raw: unknown,
  repository: string,
  signal?: AbortSignal,
): Promise<PreparedRuntimeEvidence> {
  const input = runtimeEvidenceInputSchema.parse(raw);
  signal?.throwIfAborted();
  let result: JsonValue;
  if (input.resource) {
    const bytes = await readRegularInputFileBytes(
      resolve(input.resource.path),
      repository,
    );
    signal?.throwIfAborted();
    if (
      createHash("sha256").update(bytes).digest("hex") !== input.resource.sha256
    )
      throw new CodexSecurityError(
        "Runtime resource SHA-256 does not match its original bytes.",
      );
    let rawResult: unknown;
    try {
      rawResult = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      );
    } catch (error) {
      throw new CodexSecurityError(
        `Runtime resource is not UTF-8 JSON: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    result = evidenceJsonValue.parse(rawResult);
  } else {
    result = input.result;
  }
  const record: RuntimeReceiptRecord = {
    server: input.server,
    tool: input.tool,
    ...(input.arguments !== undefined && { arguments: input.arguments }),
    ...(input.scope !== undefined && { scope: input.scope }),
    result,
    ...(input.resource && { resourceSha256: input.resource.sha256 }),
  };
  const sha256 = dependencyRecordHash(record);
  return { sha256, record };
}

export function structuredRuntimeResult(raw: unknown) {
  return isRecord(raw) &&
    ("structuredContent" in raw ||
      "structured_content" in raw ||
      "content" in raw ||
      "contents" in raw)
    ? raw
    : { structuredContent: raw };
}

function structuredResult(result: unknown) {
  if (!isRecord(result)) return result;
  const payload = readReceiptPayload(result, null);
  return payload === undefined ? result : payload;
}

function stringValue(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function arrayOrEmpty(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function graphFrame(value: unknown) {
  if (
    !isRecord(value) ||
    value["kind"] !== "function" ||
    !isRecord(value["attributes"])
  )
    fail("Graph observation contains an invalid function frame.");
  const attributes = value["attributes"];
  const name =
    typeof attributes["name"] === "string" ? attributes["name"] : value["name"];
  const type = attributes["language"];
  if (
    typeof name !== "string" ||
    typeof type !== "string" ||
    (value["name"] !== undefined && value["name"] !== name)
  )
    fail(
      "Graph observation frame name or language is missing or inconsistent.",
    );
  const line = attributes["line"];
  const offset = attributes["offset"];
  // Some profilers return empty strings for missing metadata. Keep the line
  // supplied by the profiler and leave display-only location parsing to reports.
  return {
    name,
    type,
    location: stringValue(attributes["location"]),
    binary: stringValue(attributes["binary"]),
    buildId: stringValue(attributes["build_id"]),
    buildHash: stringValue(attributes["build_hash"]),
    ...(Number.isSafeInteger(line) && Number(line) > 0 && { line }),
    ...(offset !== "" && offset !== null && offset !== undefined && { offset }),
  };
}

function graphWorkload(scope: Record<string, unknown>) {
  const labels: Record<string, string> = {};
  // Only publish workload fields. Other scope keys can contain private query
  // identifiers or provider metadata that belongs in the original receipt.
  for (const key of [
    "environment",
    "cluster",
    "service",
    "container",
    "image_name",
    "image_tag",
    "image_digest",
  ]) {
    const value = stringValue(scope[key]);
    if (value) labels[key] = value;
  }
  const image = asRecord(scope["observed_image"]);
  for (const key of ["name", "tag"]) {
    const field = "image_" + key;
    const observed = image?.[key];
    if (typeof observed !== "string") continue;
    if (typeof scope[field] === "string" && scope[field] !== observed)
      fail(`Graph workload ${field} conflicts with its observed image.`);
    if (observed) labels[field] = observed;
  }
  return Object.keys(labels).length ? labels : undefined;
}

// The graph service has its own wire protocol. It records a search and root-first
// frames. A matched selector identifies a search hit, never a package copy.
function graphCapture(
  value: Record<string, unknown>,
  original: Record<string, unknown>,
): StackCapture {
  const metadata = asRecord(value["metadata"]);
  const scope = asRecord(metadata?.["scope"]);
  if (
    value["frame_order"] !== "root_first" ||
    !Array.isArray(value["observations"]) ||
    !metadata ||
    !scope
  )
    fail("Graph evidence requires root-first observations and a query scope.");
  const id =
    stringValue(metadata["clickhouse_query_id"]) ??
    stringValue(metadata["request_id"]);
  const start = stringValue(scope["start"]);
  const end = stringValue(scope["end"]);
  if (!id || !start || !end)
    fail("Graph evidence requires an original query ID and sampling window.");
  const request: Record<string, unknown> = asRecord(scope["query"]) ?? {
    sinks: scope["frames"],
  };
  sampledGraphMetadata.parse(metadata);
  const rules = arrayOrEmpty(request["rules"]);
  if (
    !(rules.length ? rules : [request]).some(
      (rule) => arrayOrEmpty(asRecord(rule)?.["sinks"]).length > 0,
    )
  )
    fail("Graph evidence does not identify the queried sink selectors.");
  const window = { start, end };
  const labels = graphWorkload(scope);
  const tags = scope["image_tags"];
  if (
    tags !== undefined &&
    (!Array.isArray(tags) || !tags.every((tag) => typeof tag === "string"))
  )
    fail("Graph workload has an invalid image tag selection.");
  const stacks = value["observations"].map((raw) => {
    if (
      !isRecord(raw) ||
      raw["kind"] !== "sampled_stack" ||
      !stringValue(raw["id"]) ||
      !isRecord(raw["scope"]) ||
      !Array.isArray(raw["frames"])
    )
      fail("Graph evidence contains an invalid sampled stack.");
    const rowScope = raw["scope"];
    if (canonicalJson(rowScope["window"]) !== canonicalJson(window))
      fail("Graph observation window differs from the query window.");
    const matches = asRecord(rowScope["matches"]);
    if (
      matches &&
      (matches["matched"] !== true || matches["frame_order"] !== "root_first")
    )
      fail("Graph observation does not describe a root-first query match.");
    const labels = graphWorkload(rowScope);
    return {
      frames: raw["frames"].map(graphFrame).reverse(),
      ...(labels && { labels }),
    };
  });
  const complete = asRecord(metadata["coverage"])?.["result_complete"];
  const truncated = asRecord(metadata["limits"])?.["truncated"];
  // The graph and its MCP envelope may each have another page. Neither a
  // page-local complete flag nor an empty page establishes a complete search.
  const cursors = [original["nextCursor"], value["nextCursor"]];
  const more = cursors.some((c) => typeof c === "string" && c.length > 0);
  const valid = cursors.every((c) => c == null || typeof c === "string");
  const coverage =
    more || complete === false || truncated === true
      ? "partial"
      : valid &&
          complete === true &&
          truncated === false &&
          (stacks.length || metadata["status"] === "empty_matches")
        ? "complete"
        : "unknown";
  return stackCaptureSchema.parse({
    origin: "Graph query " + id,
    query: {
      selectors: {
        query: request,
        ...(labels && { labels }),
        ...(tags !== undefined && { image_tags: tags }),
      },
      window,
      coverage,
    },
    stacks,
  });
}

export function readRuntimeStackCaptures(
  store: DependencyAttemptStore,
  receiptId: string,
): StackCapture[] {
  const receipt = store.get<DependencyEvidenceRecord>("evidence", receiptId);
  if (!receipt) fail("Unknown receipt " + receiptId);
  const original = receipt.result;
  const value = structuredResult(original);
  if (
    isRecord(original) &&
    isRecord(value) &&
    value["format"] === dependencyGraphEvidenceFormat
  )
    return [graphCapture(value, original)];
  return stacksSchema.parse(value).captures;
}
