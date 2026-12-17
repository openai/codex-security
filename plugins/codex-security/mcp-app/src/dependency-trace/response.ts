import { boundGraphResponse, MAX_ITEMS } from "./graph.ts";
import { executionSummary, scopeSummary } from "./rule-config.ts";
import type { DiscoveryOmission } from "./discovery-scope.ts";
import type {
  TraceEntity,
  TraceResult,
  TraceStep,
  TextMatch,
  NativeMatch,
} from "./types.ts";

function entityKey({ kind, name, scope }: TraceEntity) {
  return [kind, name, scope];
}

type TraceResponse = ReturnType<typeof traceResponse>;
type TraceSummary = Omit<TraceResponse, "coverage" | "ruleExecutions"> & {
  coverage: Omit<TraceResponse["coverage"], "discovery_omissions"> & {
    discovery_omitted_file_count?: number;
  };
  ruleExecutions?: ReturnType<typeof executionSummary>[];
  trace_omitted?: number;
  textMatches_omitted?: number;
  truncated?: true;
};

// Keep the graph and the CLI candidate registry independent of the model view.
export function traceSummary({
  coverage,
  ruleExecutions,
  ...result
}: TraceResponse) {
  const { discovery_omissions, ...summary } = coverage;
  const view: TraceSummary = {
    ...result,
    coverage: {
      ...summary,
      ...(discovery_omissions && {
        discovery_omitted_file_count: discovery_omissions.length,
      }),
    },
    ...(ruleExecutions && {
      ruleExecutions: ruleExecutions.map(executionSummary),
    }),
  };
  if (view.trace.length > MAX_ITEMS) {
    view.trace_omitted = view.trace.length - MAX_ITEMS;
    view.trace = view.trace.slice(0, MAX_ITEMS);
    view.truncated = true;
  }
  if (view.textMatches.length > MAX_ITEMS) {
    view.textMatches_omitted = view.textMatches.length - MAX_ITEMS;
    view.textMatches = view.textMatches.slice(0, MAX_ITEMS);
    view.truncated = true;
  }
  return view;
}

export function boundTraceResponse(result: TraceResponse) {
  return boundGraphResponse(traceSummary(result));
}

export function traceResponse(result: TraceResult) {
  const steps = new Map<
    string,
    {
      step: TraceStep;
      sources: Map<
        string,
        { lines: Set<number>; matches: Map<string, NativeMatch> }
      >;
    }
  >();
  const textMatches = new Map<
    string,
    Omit<TextMatch, "line"> & { lines: Set<number> }
  >();
  const searched = new Set<string>();
  const omissions = new Map<string, DiscoveryOmission>();
  const partial = [];
  const batches = result.scopes.filter(
    ({ scope }) => scope.kind === "source_batch",
  );
  for (const {
    scope,
    evidence,
    textMatches: hits,
    complete,
    reason,
    hops,
    omissions: omitted,
  } of result.scopes) {
    for (const entry of omitted ?? []) omissions.set(entry.path, entry);
    if (
      complete &&
      (scope.kind === "search" || scope.kind === "manifests") &&
      scope.path !== undefined
    )
      searched.add(scope.path);
    if (!complete)
      partial.push({
        ...scopeSummary(scope),
        hops,
        reason: reason ?? "Lookup did not finish.",
      });
    for (const { step, source, line, match } of evidence) {
      const key = JSON.stringify([
        entityKey(step.from),
        step.relation,
        step.to && entityKey(step.to),
        step.calleeText,
        step.sourceText,
      ]);
      let entry = steps.get(key);
      if (!entry) {
        entry = { step: { ...step }, sources: new Map() };
        steps.set(key, entry);
      } else {
        // A grouped call can span rules. Each native match retains its own IDs.
        if (step.ruleExecutionId !== entry.step.ruleExecutionId)
          delete entry.step.ruleExecutionId;
        if (step.nativeRuleId !== entry.step.nativeRuleId)
          delete entry.step.nativeRuleId;
      }
      let cited = entry.sources.get(source);
      if (!cited) {
        cited = { lines: new Set(), matches: new Map() };
        entry.sources.set(source, cited);
      }
      if (line !== undefined) cited.lines.add(line);
      if (match) cited.matches.set(JSON.stringify(match), match);
    }
    for (const { source, text, line, ruleExecutionId, nativeRuleId } of hits ??
      []) {
      const provenance = {
        ...(ruleExecutionId === undefined ? {} : { ruleExecutionId }),
        ...(nativeRuleId === undefined ? {} : { nativeRuleId }),
      };
      const key = JSON.stringify([
        source,
        text,
        ...(ruleExecutionId === undefined
          ? []
          : [ruleExecutionId, nativeRuleId]),
      ]);
      let match = textMatches.get(key);
      if (!match) {
        match = { source, text, lines: new Set(), ...provenance };
        textMatches.set(key, match);
      }
      if (line !== undefined) match.lines.add(line);
    }
  }
  const trace = Array.from(steps.values(), ({ step, sources }) => ({
    ...step,
    evidence: Array.from(sources, ([source, { lines, matches }]) => ({
      source,
      ...(lines.size > 0 && { lines: [...lines].sort((a, b) => a - b) }),
      ...(matches.size > 0 && { matches: [...matches.values()] }),
    })),
  }));
  const executions = new Map(
    result.scopes.flatMap(({ ruleExecution }) =>
      ruleExecution ? [[ruleExecution.id, ruleExecution] as const] : [],
    ),
  );
  return {
    ...(executions.size > 0 && { ruleExecutions: [...executions.values()] }),
    trace,
    textMatches: Array.from(
      textMatches.values(),
      ({ source, text, lines, ...provenance }) => ({
        source,
        text,
        ...provenance,
        lines: [...lines].sort((a, b) => a - b),
      }),
    ),
    coverage: {
      complete: result.complete,
      limits: result.limits,
      searched_paths: [...searched].sort(),
      ...(omissions.size && {
        discovery_omissions: [...omissions.values()].sort((a, b) =>
          a.path.localeCompare(b.path),
        ),
      }),
      partial,
      ...(batches.length > 0 && {
        source_batches: {
          scheduled: batches.length,
          completed: batches.filter(({ complete }) => complete).length,
          files: batches.reduce(
            (total, { scope }) => total + scope.files!.length,
            0,
          ),
        },
      }),
      frontier: result.frontier.map(scopeSummary),
    },
  };
}

export const traceHistory =
  "The graph retains earlier trace matches even when files change.";

// Summarize the original trace before applying the model-facing response bound.
export function traceSearch(
  response: Partial<ReturnType<typeof traceResponse>>,
  input: unknown,
) {
  const {
    coverage,
    trace = [],
    textMatches = [],
    ruleExecutions = [],
  } = response;
  const details = [...(coverage?.limits ?? [])];
  for (const row of coverage?.partial ?? [])
    details.push("Incomplete: " + JSON.stringify(row));
  for (const row of coverage?.frontier ?? [])
    details.push("Not visited: " + JSON.stringify(row));
  for (const row of coverage?.discovery_omissions ?? [])
    details.push("Source search omission: " + JSON.stringify(row));
  if (
    typeof input === "object" &&
    input &&
    "source_only" in input &&
    input.source_only
  )
    details.push(
      "Service and runtime checks were skipped in this source-only trace.",
    );
  details.push(
    `The working tree at search time yielded ${trace.length} structural trace entries and ${textMatches.length} text match groups.`,
    traceHistory,
  );
  return {
    source: "Checkout trace graph",
    scope: [
      "Checkout search scope",
      ...(coverage?.searched_paths ?? []).map((path) => "searched=" + path),
    ],
    result:
      trace.length + textMatches.length
        ? "matches"
        : coverage?.complete
          ? "no_match"
          : "unknown",
    completeness: coverage?.complete ? "complete" : "partial",
    details,
    evidenceReferences: ruleExecutions.map((r) => r.id),
  } as const;
}
