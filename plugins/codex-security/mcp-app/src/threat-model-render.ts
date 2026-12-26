import { isRecord } from "./record.js";
import { nonblank, pathText, text } from "./threat-model-format.js";
import { threatModelSchemas } from "./threat-model-schema.js";
import * as z from "zod/v4";

export const sections = [
  ["Assets", "assets"],
  ["Trust Boundaries", "trustBoundaries"],
  ["Attacker Capabilities", "attackerCapabilities"],
  ["Security Objectives", "securityObjectives"],
  ["Assumptions", "assumptions"],
] as const;
export const missingModelSummary =
  "No explicit canonical threat-model summary was recorded.";
const shapes = threatModelSchemas(z.array(z.string().min(1)));

const fields = [
  ["source", "Source"],
  ["scanId", "Scan"],
  ["target", "Target"],
  ["baseRevision", "Diff base"],
  ["revision", "Revision"],
  ["snapshotDigest", "Snapshot"],
  ["status", "Result status"],
] as const;
export interface ThreatModelRenderInput {
  threatModel: unknown;
  provenance?: Partial<Record<(typeof fields)[number][0], string>> & {
    provisional?: boolean;
    scanScope?: {
      includePaths: readonly string[];
      excludePaths?: readonly string[];
      summary?: string;
    };
  };
}

export function markdownContent(
  model: Record<string, unknown>,
): string | undefined {
  return model.format === "markdown"
    ? shapes.markdown.shape.content.safeParse(model.content).data
    : undefined;
}

// Match report_projection._escape_block_marker, including padded legacy fields.
const blockMarker =
  /^[ \t\r\n]*(?:#{1,6}|\+|>|-(?: ?-)*|\*(?: ?\*)*|_(?: ?_){2,}|~{3,}|`{3,}|[0-9]{1,9}[.)])[ \t\r\n]*$/u;
export function escapeMarker(value: string): string {
  return blockMarker.test(value)
    ? value.replace(/[^0-9 \t\r\n]/u, "\\$&")
    : value;
}

function body(model: Record<string, unknown>, legacyMarkers: boolean): string {
  const markdown = markdownContent(model);
  const structured = shapes.structured.safeParse(model);
  if (markdown !== undefined) {
    // Structured models permit legacy metadata as extension fields.
    if (!structured.success) validateMarkdownMetadata(model);
    return markdown;
  }
  if (!structured.success) {
    const [key, index] = structured.error.issues[0]!.path;
    if (key === "summary")
      throw new Error(
        model.format === "markdown"
          ? "threatModel.content: expected non-empty Markdown"
          : "threatModel.summary: expected a non-empty string",
      );
    throw new Error(
      index === undefined
        ? `threatModel.${String(key)}: expected an array`
        : `threatModel.${String(key)}[${String(index)}]: expected a non-empty string`,
    );
  }
  const field = (value: string) =>
    legacyMarkers ? value : escapeMarker(value);
  const { summary } = structured.data;
  const result = [nonblank(summary) ? field(summary) : missingModelSummary];
  for (const [heading, key] of sections) {
    const values = structured.data[key];
    if (values?.length)
      result.push(
        `## ${heading}`,
        values
          .map((value) => "- " + field(value).replaceAll("\n", "\n  "))
          .join("\n"),
      );
  }
  return "# Threat Model\n\n" + result.join("\n\n");
}

function validateMarkdownMetadata(model: Record<string, unknown>): void {
  // Keep the retained renderer's field order and diagnostics while sharing the
  // authored-tool schema.
  if (!shapes.markdown.shape.origin.safeParse(model.origin).success)
    throw new Error("threatModel.origin: unsupported value");
  if (!("scope" in model)) return;
  const scope = model.scope;
  if (!isRecord(scope) || !("includePaths" in scope))
    throw new Error("threatModel.scope: expected an object with includePaths");
  const parsed = shapes.scope.safeParse(scope);
  if (!parsed.success) {
    const key = parsed.error.issues[0]!.path[0];
    throw new Error(
      key === "summary"
        ? "threatModel.scope.summary: expected a non-empty string"
        : `threatModel.scope.${String(key)}: expected an array of non-empty strings`,
    );
  }
}

function isPathList(value: unknown): value is string[] {
  return (
    Array.isArray(value) && value.every((path) => typeof path === "string")
  );
}

function scopeLines(
  scope: unknown,
  label: string,
  field: (value: unknown) => string,
): string[] {
  if (!isRecord(scope) || !isPathList(scope.includePaths))
    return [`- ${label}: not recorded`];
  const { includePaths, excludePaths } = scope;
  const paths = (items: string[]) =>
    items.map((value) => pathText(value)).join(", ") || "none";
  const lines = [`- ${label}: ${paths(includePaths)}`];
  if (isPathList(excludePaths) && excludePaths.length)
    lines.push(`- ${label} exclusions: ${paths(excludePaths)}`);
  if (typeof scope.summary === "string" && scope.summary)
    lines.push(`- ${label} description: ${field(scope.summary)}`);
  return lines;
}

export function renderThreatModel(
  input: ThreatModelRenderInput,
  urlPattern?: RegExp,
  legacyMarkers = false,
): string {
  const field = (value: unknown) => text(value, "not recorded", urlPattern);
  const model = input.threatModel;
  if (!isRecord(model)) throw new Error("threatModel: expected an object");
  const provenance = input.provenance ?? {};
  const rendered = body(model, legacyMarkers);
  const footer = ["---", "", "## Saved Model Context", ""];
  for (const [key, label] of fields) {
    const value = provenance[key];
    if (value) footer.push(`- ${label}: ${field(value)}`);
  }
  footer.push(`- Model origin: ${field(model.origin)}`);
  footer.push(...scopeLines(model.scope, "Model scope", field));
  if (isRecord(provenance.scanScope))
    footer.push(...scopeLines(provenance.scanScope, "Scan scope", field));
  if (provenance.provisional)
    footer.push(
      "",
      "This is a provisional model saved before successful completion.",
    );
  const result =
    rendered +
    (rendered.endsWith("\n") ? "\n" : "\n\n") +
    footer.join("\n") +
    "\n";
  if (!result.isWellFormed()) {
    throw new Error(
      "Threat-model Markdown contains an unpaired Unicode surrogate",
    );
  }
  return result;
}
