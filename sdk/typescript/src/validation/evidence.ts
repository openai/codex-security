import { z } from "zod";
import type { JsonValue } from "../config.js";
import { filePath } from "./schemas.js";
import type { DependencyAttemptStore } from "./attempt-store.js";
import { dependencyRecordHash } from "./record-hash.js";
import type { DependencyEvidenceRecord } from "./evidence-sources.js";
import {
  dependencyGitCommitSchema,
  readDependencySourceCitation,
} from "./source-identity.js";
import { CodexSecurityError } from "../errors.js";
import type {
  LedgerEntry,
  BoundReceiptSelection,
  SourceNote,
} from "./analyzers/repository/claim-schemas.js";
export type { BoundReceiptSelection } from "./analyzers/repository/claim-schemas.js";

// z.json() validates all JSON types, but its parsed records drop the literal
// "__proto__" key. Keep the original JSON when recording immutable evidence.
export const evidenceJsonValue: z.ZodType<JsonValue> = z
  .unknown()
  .refine(z.json().validate, "Expected a JSON value.");

export const dependencyReceiptSelectionSchema = z.strictObject({
  receiptId: z.string().min(1),
  textBlock: z.int().nonnegative().nullable(),
  record: z.array(z.union([z.string(), z.int().nonnegative()])),
});
export type DependencyReceiptSelection = z.infer<
  typeof dependencyReceiptSelectionSchema
>;
// A string always names an object field. A number always indexes an array.
// Own fields include a literal "__proto__" but exclude inherited properties.
function field(value: unknown, key: string | number): unknown {
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value) !== (typeof key === "number")) return;
  if (Object.hasOwn(value, key)) return Reflect.get(value, key);
}

export function evidenceField(
  value: unknown,
  path: readonly (string | number)[],
): unknown {
  for (const key of path) {
    value = field(value, key);
    if (value === undefined) return;
  }
  return value;
}

export function requireEvidenceField(
  value: unknown,
  path: readonly (string | number)[],
) {
  const selected = evidenceField(value, path);
  if (selected === undefined)
    throw new Error("Selector does not exist in the original record.");
  return selected;
}

// A null selector names structured data, even when the actual value is JSON null.
// Tool blocks are typed. Resource reads carry untyped text in a separate array.
export function readReceiptPayload(
  result: Record<string, unknown>,
  textBlock: number | null,
): unknown {
  if (textBlock === null) {
    const structured = field(result, "structuredContent");
    return structured === undefined
      ? field(result, "structured_content")
      : structured;
  }
  const content = field(result, "content");
  const tool = Array.isArray(content);
  const block = field(tool ? content : field(result, "contents"), textBlock);
  const text = field(block, "text");
  if (typeof text !== "string" || (tool && field(block, "type") !== "text"))
    throw new Error("Expected a JSON text block in the cited receipt.");
  return JSON.parse(text);
}

/** Check a resource quote against the requested URI, even in a multi-part reply. */
export function assertResourceQuote(
  record: DependencyEvidenceRecord,
  quote: string,
) {
  const { arguments: args, result, server } = record;
  const imported = field(args, "provenance") === "caller_imported";
  const uri = field(imported ? field(args, "arguments") : args, "uri");
  if (typeof uri !== "string") return;
  function matches(reply: unknown) {
    const contents = field(reply, "contents");
    const origin = field(reply, "server");
    const returned = field(reply, "uri");
    return (
      (origin === undefined || origin === server) &&
      (returned === undefined || returned === uri) &&
      Array.isArray(contents) &&
      contents.some((entry: unknown) => {
        const text = field(entry, "text");
        return (
          field(entry, "uri") === uri &&
          typeof text === "string" &&
          text.includes(quote)
        );
      })
    );
  }
  if (matches(result)) return;
  // Native Codex wraps resource replies in JSON text blocks.
  const blocks = result["content"];
  if (Array.isArray(blocks)) {
    for (const index of blocks.keys()) {
      try {
        if (matches(readReceiptPayload(result, index))) return;
      } catch {
        // Non-JSON blocks cannot identify the requested resource.
      }
    }
  }
  throw new CodexSecurityError(
    "Cite text returned for the requested resource.",
  );
}

export function selectedReceiptValue(
  original: DependencyEvidenceRecord,
  { textBlock, record }: Omit<DependencyReceiptSelection, "receiptId">,
) {
  return requireEvidenceField(
    readReceiptPayload(original.result, textBlock),
    record,
  );
}

/** Reuse a digest only while the host holds a stable receipt snapshot. */
export function receiptBindings() {
  const hashes = new WeakMap<DependencyEvidenceRecord, string>();
  function payloadDigest(original: DependencyEvidenceRecord) {
    let digest = hashes.get(original);
    if (digest === undefined) {
      digest = dependencyRecordHash(original.result);
      hashes.set(original, digest);
    }
    return digest;
  }

  function bind(
    original: DependencyEvidenceRecord,
    selection: BoundReceiptSelection["selection"],
  ): BoundReceiptSelection {
    const { server, tool, sha256: receiptId } = original;
    const parent = "linkedFrom" in original && original.linkedFrom;
    const origin = {
      tool,
      arguments: original.arguments,
      ...(typeof parent === "string" && parent && { parentReceiptId: parent }),
    };
    const originalPayloadSha256 = payloadDigest(original);
    const key = dependencyRecordHash({
      server,
      origin,
      payloadSha256: originalPayloadSha256,
      selection,
    });
    return {
      key,
      receiptId,
      server,
      origin,
      originalPayloadSha256,
      selection,
    };
  }
  return { payloadDigest, bind };
}

/** Bind a pointer to the captured response and origin, independently of its neighbors. */
export function bindReceiptSelections(
  selected: readonly DependencyReceiptSelection[],
  get: (id: string) => DependencyEvidenceRecord | undefined,
) {
  const { bind } = receiptBindings();
  const bindings = new Map<string, BoundReceiptSelection>();
  for (const { receiptId, ...selection } of selected) {
    const original = get(receiptId);
    if (!original || original.sha256 !== receiptId)
      throw new Error("Unknown receipt selection: " + receiptId);
    selectedReceiptValue(original, selection);
    const row = bind(original, selection);
    bindings.set(row.key, row);
  }
  return [...bindings.values()];
}

export const selectedReceiptKey = (row: BoundReceiptSelection) =>
  "receipt:" + row.key;
export function selectedReceiptReference({
  receiptId,
  originalPayloadSha256,
  selection,
}: BoundReceiptSelection) {
  return {
    kind: "receipt" as const,
    receiptId,
    originalPayloadSha256,
    selection,
  };
}

export const dependencyCitationRangeSchema = z.strictObject({
  path: filePath,
  commit: dependencyGitCommitSchema.optional(),
  startLine: z.int().positive(),
  endLine: z.int().positive(),
});
export const dependencySourceNoteSchema = z.strictObject({
  question: z.string().trim().min(1),
  scope: z.string().trim().min(1),
  claim: z.string().trim().min(1),
  evidence: z.array(dependencyCitationRangeSchema).min(1),
});
export const dependencySourceNoteQuerySchema = z.strictObject({
  id: z.string().trim().min(1).optional(),
  search: z.string().trim().min(1).optional(),
});

export async function recordSourceNote(
  options: {
    store: DependencyAttemptStore;
    repository: string;
    revision: string;
    signal?: AbortSignal;
  },
  raw: unknown,
) {
  const { store, repository, revision, signal } = options;
  const { question, scope, claim, evidence } =
    dependencySourceNoteSchema.parse(raw);
  const sources = new Map<string, SourceNote["sources"][number]>();
  const warnings: string[] = [];
  for (const range of evidence) {
    if (range.commit && range.commit !== revision)
      throw new CodexSecurityError(
        "Source note commit differs from the investigation target.",
      );
    const citation = await readDependencySourceCitation(
      repository,
      revision,
      range,
      signal,
    );
    const { path, startLine, endLine } = citation;
    if (endLine !== range.endLine)
      warnings.push(
        "Source note range " +
          path +
          ":" +
          startLine +
          "-" +
          range.endLine +
          " ended at line " +
          endLine +
          ". Use the captured ranges.",
      );
    sources.set(JSON.stringify([path, startLine, endLine]), citation);
  }
  signal?.throwIfAborted();
  const value: SourceNote = {
    kind: "note",
    question,
    scope,
    statement: claim,
    sources: [...sources.values()],
  };
  const id = "note:" + dependencyRecordHash(value);
  store.write(signal, () => store.recordClaim(id, value));
  return {
    note: {
      id,
      ...(warnings.length && {
        warnings,
        ranges: value.sources.map(({ path, commit, startLine, endLine }) => ({
          path,
          commit,
          startLine,
          endLine,
        })),
      }),
    },
  };
}

export function queryDependencySourceNotes(
  store: DependencyAttemptStore,
  raw: unknown,
) {
  const { id, search } = dependencySourceNoteQuerySchema.parse(raw);
  const notes = store
    .claims(id === undefined ? undefined : [id])
    .filter(
      (row): row is LedgerEntry & { value: SourceNote } =>
        row.value.kind === "note" &&
        (search === undefined || JSON.stringify(row.value).includes(search)),
    );
  if (id !== undefined) return { note: notes[0] ?? null };
  return {
    notes: notes.map(({ id, value: { question, scope, statement } }) => ({
      id,
      question,
      scope,
      statement,
    })),
  };
}
