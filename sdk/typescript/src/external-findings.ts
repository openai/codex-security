import { isNativeError, isNumberObject } from "node:util/types";
import { z } from "zod";
import { isRecord } from "./record.js";
import { CodexSecurityError } from "./errors.js";
import type { LocalExternalImportOptions } from "./external-findings-import.js";
import {
  checkEmittedJsonNumber,
  checkReportNumber,
  requireCloudEvidenceDepth,
  requireJsonNumber,
  type ExternalImportTarget,
} from "./external-import-contract.js";
import type { SnykIssuesFindings } from "./snyk-rest-findings.js";
import type { ExternalFindingEvidence } from "./external-import-models.js";

/** A provider occurrence and its evidence, independent of a Codex assessment. */
export interface ExternalFinding {
  source_finding_id: string;
  evidence: ExternalFindingEvidence;
}

/** Repository provenance retained by a reader outside the published evidence. */
export interface ExternalSourceRepository {
  url: string;
  platform?: "github" | "gitlab";
}

export function snapshotSourceRepositories(
  references: readonly ExternalSourceRepository[] = [],
): ExternalSourceRepository[] {
  return references.map(({ url, platform }) => ({ url, platform }));
}

const invalidCount =
  "Every source record must be accounted for by a finding or exclusion.";
const invalidPosition =
  "An excluded position must be unique and within the reported record count.";
const excludedRecord = z.object({
  position: z.int({ error: invalidPosition }),
  source_finding_id: z.string().nullable(),
  reason: z.string(),
});
const sourceRecords = z.object({
  read: z.int({ error: invalidCount }),
  report: z
    .unknown()
    .refine(isRecord, "Report metadata must be an object.")
    .optional(),
  findings: z.array(z.object({ source_finding_id: z.string() })),
  excluded: z.array(excludedRecord),
});

export interface ExternalFindings {
  read: number;
  /** Reader-retained run metadata, including diagnostics for empty reports. */
  report?: Record<string, unknown>;
  findings: ExternalFinding[];
  excluded: z.infer<typeof excludedRecord>[];
}

// A reader can group nonadjacent input rows into one finding.
export const scannerSourcePositions = new WeakMap<
  readonly unknown[],
  ReadonlyMap<string, readonly number[]>
>();

/** Reader totals retained by both local import and Cloud publication results. */
export interface ExternalImportSummary extends Pick<
  ExternalFindings,
  "read" | "excluded"
> {
  ready: number;
  report?: ExternalFindings["report"];
}

export function requireIdentity(
  value: unknown,
  field: string,
): asserts value is string {
  if (typeof value !== "string" || !value.trim() || value.includes("\0"))
    throw new CodexSecurityError(
      `${field} must be nonempty and contain no NUL characters.`,
    );
  if (!value.isWellFormed())
    throw new CodexSecurityError(`${field} must contain valid Unicode.`);
}

/** Assign the remaining positions around exclusions and grouped findings. */
export function sourcePositionCounter(
  excluded: ExternalFindings["excluded"],
  grouped?: ReadonlyMap<string, readonly number[]>,
) {
  const skipped = new Set(excluded.map(({ position }) => position));
  for (const rows of grouped?.values() ?? [])
    for (const row of rows) skipped.add(row);
  let position = 0;
  return () => {
    do {
      position++;
    } while (skipped.has(position));
    return position;
  };
}

export function validateSourceEnvelope(input: ExternalFindings) {
  // Check the snapshot in place. Keep reader metadata and native diagnostics,
  // and let the import contract validate each finding's evidence.
  const checked = sourceRecords.safeParse(input);
  if (!checked.success)
    throw new CodexSecurityError(z.prettifyError(checked.error));
}

export function validateSourceRecords(
  {
    read,
    findings,
    excluded,
  }: Pick<ExternalFindings, "read" | "excluded"> & {
    findings: readonly unknown[];
  },
  mode: "reader" | "custom",
) {
  // A reader can group traces or return a subset of the records it read.
  const selected = findings.length + excluded.length;
  if (mode === "reader" ? read < selected : read !== selected)
    throw new CodexSecurityError(invalidCount);
  const positions = new Set<number>();
  for (const { position, source_finding_id, reason } of excluded) {
    if (position < 1 || position > read || positions.has(position))
      throw new CodexSecurityError(invalidPosition);
    positions.add(position);
    if (mode === "custom") {
      requireIdentity(reason, "Exclusion reason");
      if (source_finding_id !== null)
        requireIdentity(source_finding_id, "Excluded source finding id");
    }
  }
}

export const sourceSummarySchema = sourceRecords.omit({ findings: true });

function hasNoExternalRecords(input: ExternalFindings): boolean {
  return input.read === 0 && !input.findings.length && !input.excluded.length;
}

/** Classify a reader selection before deciding whether to store, publish, or report it. */
export function externalImportDisposition(
  input: ExternalFindings,
): "ready" | "empty" | "excluded" | "failed" {
  if (input.findings.length) return "ready";
  const errors = input.report?.["errors"];
  if (Array.isArray(errors) && errors.length) return "failed";
  if (hasNoExternalRecords(input)) return "empty";
  return input.read === input.excluded.length ? "excluded" : "failed";
}

/**
 * A publication has no usable findings, or a local reader selection failed.
 * Inspect `selection` for exclusions and scanner diagnostics.
 */
export class NoPublishableFindingsError extends CodexSecurityError {
  readonly summary: string;

  constructor(public readonly selection: ExternalFindings) {
    const diagnostics = reportForJson(selection.report)?.["errors"];
    const summary =
      externalImportDisposition(selection) === "empty"
        ? "No supported findings are ready to publish: the report is empty."
        : `No supported findings are ready to publish (${selection.read} read, ${selection.excluded.length} excluded).${Array.isArray(diagnostics) && diagnostics.length ? ` Scanner diagnostics: ${JSON.stringify(diagnostics)}` : ""}`;
    const reasons = selection.excluded.map(
      (item) => `Item ${item.position}: ${item.reason}`,
    );
    super([summary, ...reasons].join(" "));
    this.summary = summary;
  }
}

export function reportForJson(report: ExternalFindings["report"]) {
  const errors = report?.["errors"];
  if (!Array.isArray(errors)) return report;
  const json = JSON.stringify(errors, (_key, entry: unknown) =>
    entry instanceof Error ? { ...entry, message: entry.message } : entry,
  );
  return { ...report, errors: JSON.parse(json) as unknown[] };
}

const isScannerError = Error.isError ?? isNativeError;
const nativeErrorStackGetter = Object.getOwnPropertyDescriptor(
  new Error(),
  "stack",
)?.get;

function cloneScannerDiagnostic(source: Error): Error {
  const message = Object.getOwnPropertyDescriptor(source, "message");
  const stack = Object.getOwnPropertyDescriptor(source, "stack");
  const value: unknown = message?.value;
  const text = typeof value === "string" ? value : undefined;
  try {
    if (
      (!message || Object.hasOwn(message, "value")) &&
      (!stack?.get || stack.get === nativeErrorStackGetter)
    )
      return structuredClone(source);
    // Keep the native error type and data-valued cause without running a
    // caller-supplied message or stack getter while restoring diagnostics.
    const cause = Object.getOwnPropertyDescriptor(source, "cause");
    const clean = new Error(text, { cause: cause?.value });
    const name: unknown = Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(source),
      "name",
    )?.value;
    if (typeof name === "string") clean.name = name;
    if (!message?.get && nativeErrorStackGetter) {
      const nativeStack: unknown = nativeErrorStackGetter.call(source);
      if (typeof nativeStack === "string") clean.stack = nativeStack;
    }
    return structuredClone(clean);
  } catch {
    // A noncloneable cause does not prevent JSON export.
    return new Error(text);
  }
}

/** @internal Capture fresh input once, so preview, limits and storage use the same JSON. */
export function snapshotNormalizedFindings(
  input: ExternalFindings,
  checkEvidenceNumber?: (value: number) => void,
  target?: ExternalImportTarget,
  provider?: string,
): ExternalFindings & Partial<SnykIssuesFindings>;
/** @internal */
export function snapshotNormalizedFindings(
  input: Pick<ExternalFindings, "report">,
): Pick<ExternalFindings, "report">;
export function snapshotNormalizedFindings(
  input: Partial<ExternalFindings>,
  checkEvidenceNumber = (value: number) => requireJsonNumber(value, "Evidence"),
  target: ExternalImportTarget = "local",
  provider?: string,
): Partial<ExternalFindings> {
  const fields = new Map<string, unknown>();
  const errors: { path: string[]; error: Error }[] = [];
  let root: unknown;

  function captureField(field: string, observed: unknown): string | undefined {
    const parents: { key: string; value: object }[] = [];
    // The outer traversal already called this field's toJSON with its real key.
    // Returning that value from the wrapper keeps JSON from calling it twice.
    return JSON.stringify(
      { toJSON: () => observed },
      function (this: object, key, value: unknown) {
        while (parents.length && parents.at(-1)!.value !== this) parents.pop();
        const evidence = field === "findings" && parents[2]?.key === "evidence";
        if (evidence && target === "cloud")
          requireCloudEvidenceDepth(parents.length - 2, this, value);
        if (isNumberObject(value)) value = +value;
        if (field === "report") checkReportNumber(value);
        if (evidence) checkEmittedJsonNumber(value, checkEvidenceNumber);
        if (value !== null && typeof value === "object") {
          if (value === root) {
            const path = [field, ...parents.slice(1).map((p) => p.key)];
            if (parents.length) path.push(key);
            throw new TypeError(
              `Converting circular structure to JSON at ${JSON.stringify(path)}`,
            );
          }
          if (
            field === "report" &&
            parents[1]?.key === "errors" &&
            Array.isArray(parents[1].value) &&
            isScannerError(value)
          ) {
            errors.push({
              path: [field, ...parents.slice(1).map((p) => p.key), key],
              error: value,
            });
          }
          parents.push({ key, value });
        }
        return value;
      },
    );
  }

  // Capture each member in native property order. A report and a findings
  // payload can each fit in a string while their combined JSON does not.
  const envelope = JSON.stringify(
    input,
    function (this: object, field, value: unknown) {
      if (this !== root) {
        root = value;
        return value;
      }
      const positions =
        field === "findings" && Array.isArray(value)
          ? scannerSourcePositions.get(value)
          : undefined;
      const json = captureField(field, value);
      if (json === undefined) return undefined;
      const copy = JSON.parse(json);
      fields.set(field, copy);
      if (positions) scannerSourcePositions.set(copy, positions);
      return null;
    },
  );
  const result = JSON.parse(envelope) as Record<string, unknown>;
  for (const [key, value] of fields) result[key] = value;
  for (const { path, error: source } of errors) {
    const key = path.pop()!;
    let parent: Record<string, unknown> = result;
    for (const field of path) parent = parent[field] as Record<string, unknown>;
    const error = cloneScannerDiagnostic(source);
    Object.defineProperties(
      error,
      Object.getOwnPropertyDescriptors(parent[key] as object),
    );
    parent[key] = error;
  }
  // Reader scope can live on a getter. Do not evaluate enumerable getters twice.
  if (provider !== undefined) {
    const keys = ["sourceFormat", "semgrepPlatformScope", "snykRestContext"];
    if (provider === "semgrep" || provider === "snyk")
      keys.push("sourceRepositoryUrl", "sourceRepositoryPlatform");
    for (const key of keys)
      if (
        !(key in result) &&
        key in input &&
        !Object.prototype.propertyIsEnumerable.call(input, key)
      )
        result[key] = structuredClone(Reflect.get(input, key) as unknown);
  }
  return result;
}

export function importSummary(input: ExternalFindings) {
  const { read, report, excluded, findings } = input;
  return {
    read,
    ...(report === undefined ? {} : snapshotNormalizedFindings({ report })),
    excluded: structuredClone(excluded),
    ready: findings.length,
  };
}

/** @internal Clone owned values without serializing the evidence again in every preview view. */
export function cloneImportPreview<T extends ExternalFindings>(
  input: T,
): Omit<T, "report"> & Pick<ExternalFindings, "report"> {
  if (input.report === undefined) return structuredClone(input);
  return {
    ...structuredClone({ ...input, report: undefined }),
    ...snapshotNormalizedFindings({ report: input.report }),
  };
}

type ImportOptions<P extends string> = Omit<
  LocalExternalImportOptions,
  "provider"
> & { provider: P };
type ReaderOptions<P extends string> = ImportOptions<P> &
  (
    | {
        provider: "trivy";
        sourceRepositoryUrl?: never;
        inspectorProjectMap?: never;
      }
    | { provider: "inspector"; trivyScanRoot?: never }
    | {
        provider: Exclude<P, "trivy" | "inspector">;
        trivyScanRoot?: never;
        inspectorProjectMap?: never;
      }
  );

/** Capture the caller's import settings before reading an export or resolving its destination. */
export function snapshotImportOptions<P extends string>(
  options: ImportOptions<P>,
): ReaderOptions<P>;
export function snapshotImportOptions({
  repository,
  provider,
  sourceKey,
  sourceRepositoryUrl,
  trivyScanRoot,
  inspectorProjectMap,
}: ImportOptions<string>) {
  if (provider === "trivy" && sourceRepositoryUrl !== undefined)
    throw new CodexSecurityError(
      "Trivy reads repository provenance from the report; do not supply --source-repository-url.",
    );
  if (trivyScanRoot !== undefined && provider !== "trivy")
    throw new CodexSecurityError(
      "--trivy-scan-root applies only to --provider trivy.",
    );
  if (inspectorProjectMap !== undefined && provider !== "inspector")
    throw new CodexSecurityError(
      "An Inspector project map requires the inspector provider.",
    );
  const source = { repository, provider, sourceKey };
  if (provider === "trivy") return { ...source, trivyScanRoot };
  if (provider === "inspector" && inspectorProjectMap)
    return {
      ...source,
      sourceRepositoryUrl,
      inspectorProjectMap: new Map(inspectorProjectMap),
    };
  return { ...source, sourceRepositoryUrl };
}
