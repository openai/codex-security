import { isDeepStrictEqual } from "node:util";
import {
  validateExternalEvidenceJson,
  validateExternalReport,
  type ExternalImportTarget,
} from "./external-import-contract.js";
import { canonicalJson, isRecord } from "./record.js";
import type { ExternalFinding, ExternalFindings } from "./external-findings.js";
import {
  messageText,
  nativeResultPath,
  parseNativeJsonResult,
  projectNativeJsonResult,
  sourceRepositoryUrl,
} from "./native-json-findings.js";
import {
  array,
  exclusionReason,
  scannerJsonReader,
  record,
  requiredText,
  stableId,
} from "./scanner-import.js";

export interface OpenGrepImportOptions {
  /** Source repository declared by the caller, independent of the destination. */
  sourceRepositoryUrl: string;
}

// Occurrences are sorted by ID and can retain traces from nonadjacent input rows.
const sourcePositions = new WeakMap<
  ExternalFindings["findings"],
  ReadonlyMap<string, readonly number[]>
>();

export function getOpenGrepSourcePositions(findings: unknown) {
  return Array.isArray(findings) ? sourcePositions.get(findings) : undefined;
}

/** Import native scanner evidence without assigning a Codex assessment. */
export function normalizeOpenGrepFindings(
  input: unknown,
  options: OpenGrepImportOptions,
  target: ExternalImportTarget = "cloud",
): ExternalFindings {
  const document = record(input, "OpenGrep report");
  const repositoryUrl = sourceRepositoryUrl(
    options?.sourceRepositoryUrl,
    "OpenGrep",
  );
  const version = requiredText(document["version"], "OpenGrep version");
  const { results, ...report } = document;
  const values = array(results, "OpenGrep results");
  const errors = array(report["errors"], "OpenGrep errors");
  validateExternalReport(report);
  return projectOpenGrepResults(
    values,
    repositoryUrl,
    version,
    errors.length,
    target,
    report,
  );
}

/** Reproject a retained native occurrence without changing SDK- or agent-authored evidence. */
export function projectStoredOpenGrepFinding(
  finding: ExternalFinding,
): ExternalFindings | undefined {
  const { evidence } = finding;
  const native = evidence.source_data;
  const traces = native?.["results"];
  const context = native?.["report"];
  const version = isRecord(context) && context["version"];
  const count = native?.["scan_error_count"];
  const repositoryUrl = evidence.details?.repository?.url;
  if (
    evidence.details?.scanner_origin !== "OpenGrep" ||
    !repositoryUrl ||
    !Array.isArray(traces) ||
    typeof version !== "string" ||
    typeof count !== "number" ||
    !Number.isSafeInteger(count) ||
    count < 0
  )
    return undefined;
  const project = (target: ExternalImportTarget) =>
    projectOpenGrepResults(traces, repositoryUrl, version, count, target);
  const local = project("local");
  if (
    local.findings.length !== 1 ||
    local.excluded.length ||
    !isDeepStrictEqual(local.findings[0], finding)
  )
    return undefined;
  return project("cloud");
}

function projectOpenGrepResults(
  values: unknown[],
  repositoryUrl: string,
  version: string,
  scanErrorCount: number,
  target: ExternalImportTarget,
  report?: ExternalFindings["report"],
): ExternalFindings {
  const sourceDataFor = (results: unknown[]) => ({
    report: { version },
    scan_error_count: scanErrorCount,
    results,
  });
  const output: ExternalFindings = {
    read: values.length,
    findings: [],
    excluded: [],
    ...(report && { report: structuredClone(report) }),
  };
  type Trace = {
    position: number;
    parsed: ReturnType<typeof parseNativeJsonResult>;
    rawBytes: number;
  };
  function exclude(position: number, id: string | null, error: unknown) {
    output.excluded.push({
      position,
      source_finding_id: id,
      reason: exclusionReason(error),
    });
  }
  const measureSource = (source: unknown, extraBytes = 0) =>
    validateExternalEvidenceJson({ source_data: source }, target, extraBytes);
  const empty = measureSource({ results: [] });
  function orderTraces(observations: Trace[], id: string): Trace[] {
    if (observations.length === 1) return observations;
    const rows = [];
    for (const trace of observations) {
      try {
        const { result } = trace.parsed;
        trace.rawBytes = measureSource({ results: [result] }) - empty;
        rows.push({ trace, key: canonicalJson(result) });
      } catch (error) {
        exclude(trace.position, id, error);
      }
    }
    return rows
      .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
      .map(({ trace }) => trace);
  }
  function projectTrace(trace: Trace, rawBytes?: number) {
    return projectNativeJsonResult(trace.parsed, {
      origin: "OpenGrep",
      repositoryUrl,
      severity: () => "unknown",
      additionalCloudBytes: rawBytes ?? 0,
      sourceData: (result) =>
        sourceDataFor(rawBytes === undefined ? [result] : []),
      target,
    });
  }
  function projectGroup(traces: Trace[]) {
    if (traces.length === 1) return projectTrace(traces[0]!).evidence;
    const sourceData = sourceDataFor(traces.map(({ parsed }) => parsed.result));
    // Each private result was validated at this depth when ordering the
    // group. Only the commas add bytes to their combined wire size.
    const rawBytes = traces.reduce(
      (sum, trace) => sum + trace.rawBytes,
      traces.length - 1,
    );
    measureSource(sourceDataFor([]), rawBytes);
    let firstError: unknown;
    for (const trace of traces) {
      try {
        const { evidence } = projectTrace(trace, rawBytes);
        evidence.source_data = sourceData;
        return evidence;
      } catch (error) {
        firstError ??= error;
      }
    }
    throw firstError;
  }
  function retainPublishableTraces(traces: Trace[], id: string) {
    const failures = new Map<Trace, string>();
    const withTrace = (trace: Trace, bytes: number) =>
      measureSource({ results: [] }, bytes + trace.rawBytes - empty);
    let smallestProjectionBytes = Infinity;
    let retainedBytes = -1;
    for (const trace of traces) {
      try {
        const { bytes } = projectTrace(trace, 0);
        retainedBytes += withTrace(trace, bytes) - bytes + 1;
        smallestProjectionBytes = Math.min(smallestProjectionBytes, bytes);
      } catch (error) {
        failures.set(trace, exclusionReason(error));
      }
    }
    // Reserve every standalone trace, then admit raw-only siblings in canonical
    // order while at least one candidate can represent the retained group.
    let groupBytes = smallestProjectionBytes + retainedBytes;
    return traces.filter((trace) => {
      let reason = failures.get(trace);
      if (reason === undefined) return true;
      if (smallestProjectionBytes < Infinity) {
        try {
          groupBytes = withTrace(trace, groupBytes + 1);
          return true;
        } catch (error) {
          const overflow = exclusionReason(error);
          if (reason !== overflow)
            reason = `${overflow} This trace also fails standalone validation. ${reason}`;
        }
      }
      exclude(trace.position, id, reason);
      return false;
    });
  }
  const groups = new Map<string, Trace[]>();
  for (const [index, value] of values.entries()) {
    let id: string | null = null;
    try {
      const parsed = parseNativeJsonResult(
        structuredClone(value),
        "OpenGrep",
        nativeResultPath,
      );
      // Native fingerprint counters change when another analysis pass adds matches.
      // A source move creates a new occurrence; this is not cross-revision matching.
      id = stableId("opengrep-location", [
        parsed.rule,
        parsed.path ?? parsed.rawPath,
        parsed.line,
        parsed.column,
        parsed.endLine,
        parsed.endColumn,
      ]);
      messageText(parsed.extra["message"], "OpenGrep");
      const group = groups.get(id) ?? [];
      group.push({ position: index + 1, parsed, rawBytes: 0 });
      groups.set(id, group);
    } catch (error) {
      exclude(index + 1, id, error);
    }
  }
  const positions = new Map<string, number[]>();
  for (const [id, observations] of [...groups].sort(([left], [right]) =>
    left < right ? -1 : left > right ? 1 : 0,
  )) {
    const ordered = orderTraces(observations, id);
    let traces = ordered;
    if (!traces.length) continue;
    try {
      let evidence;
      try {
        evidence = projectGroup(traces);
      } catch (error) {
        if (traces.length === 1) throw error;
        traces = retainPublishableTraces(ordered, id);
        if (!traces.length) continue;
        if (traces.length === ordered.length) throw error;
        evidence = projectGroup(traces);
      }
      output.findings.push({ source_finding_id: id, evidence });
      positions.set(
        id,
        traces.map(({ position }) => position),
      );
    } catch (error) {
      for (const { position } of traces) exclude(position, id, error);
    }
  }
  output.excluded.sort((left, right) => left.position - right.position);
  sourcePositions.set(output.findings, positions);
  return output;
}

export const readOpenGrepFindings = scannerJsonReader(
  normalizeOpenGrepFindings,
);
