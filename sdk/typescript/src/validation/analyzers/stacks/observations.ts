import { dependencyRecordHash } from "../../record-hash.js";
import {
  dependencyGraphEvidenceFormat,
  type DependencyEvidenceGraph,
} from "../../graph-evidence.js";
import type {
  Capture,
  IndexedObservation,
  StackObservation,
} from "./packet.js";

export function stackRepositoryPath(path: string) {
  // Only map the main Bazel runfiles tree. A dependency or an unrelated checkout
  // can have the same file name, so never match arbitrary path suffixes.
  return path
    .replaceAll("\\", "/")
    .replace(/^(?:.*\/)?[^/]+\.runfiles\/_main\//u, "");
}

// Some producers embed the line in location instead of supplying frame.line.
export function frameLocation(location?: string, line?: number) {
  const path = location?.replace(/^(?:\.\/)+/u, "");
  const match = path && /^(.*):([1-9][0-9]*)$/u.exec(path);
  if (!match) return { path, line };
  const parsed = Number(match[2]);
  // A colon can also be part of a literal Git path.
  if (!Number.isSafeInteger(parsed) || (line !== undefined && line !== parsed))
    return { path, line };
  return { path: match[1], line: parsed };
}

export function firstPinnedCaller(
  stack: StackObservation,
  rawIndex: number,
  revision: string,
) {
  for (let i = rawIndex + 1; i < stack.frames.length; i++) {
    const frame = stack.frames[i]!;
    if (frame.sourceRevision !== revision) continue;
    const { path: location, line } = frameLocation(frame.location, frame.line);
    if (!location || !line) continue;
    const path = stackRepositoryPath(location);
    if (path && !/^(?:[A-Za-z]:)?\//u.test(path)) return { path, line };
  }
}

type MatchedSink = IndexedObservation["sinkMatches"][number] & {
  caller?: NonNullable<ReturnType<typeof firstPinnedCaller>>;
};

type ObservationSummary = Pick<
  IndexedObservation,
  "id" | "captureIndex" | "stackIndex" | "status"
> & {
  receiptId: string;
  origin: IndexedObservation["origin"];
  capturedFrameCount: number | undefined;
  labels: StackObservation["labels"];
  query: IndexedObservation["query"];
  observedAt: StackObservation["observedAt"];
  sinkMatches: MatchedSink[];
  leads: MatchedSink[];
};

export function summarizeObservation(
  { item, receiptId }: Capture,
  revision?: string,
): ObservationSummary {
  const { stack } = item;
  function withCallers(matches: IndexedObservation["sinkMatches"]) {
    if (!revision || !stack) return matches;
    return matches.map((match) => {
      const caller = firstPinnedCaller(stack, match.rawIndex, revision);
      return caller ? { ...match, caller } : match;
    });
  }
  return {
    id: item.id,
    receiptId,
    captureIndex: item.captureIndex,
    stackIndex: item.stackIndex,
    origin: item.origin,
    capturedFrameCount: item.stack?.frames.length,
    labels: item.stack?.labels,
    status: item.status,
    query: item.query,
    observedAt: item.stack?.observedAt,
    sinkMatches: withCallers(item.sinkMatches),
    leads: withCallers(item.leads),
  };
}

export function captureRecord(
  { item, receiptId }: Capture,
  sourceReceiptId?: string,
) {
  return {
    sha256: receiptId,
    server: "stack-packet",
    tool: "capture",
    arguments: { id: item.id, ...(sourceReceiptId && { sourceReceiptId }) },
    result: { structuredContent: item },
  };
}

export function captureGraph(captures: ReadonlyMap<string, Capture>) {
  // Keep the original leaf-first receipt and its hash intact. Graph selectors
  // address a read-only root-first view, never an assessment's evidence.
  function* graphViews(selected?: string) {
    for (const { item, receiptId } of captures.values()) {
      if (!item.stack) continue;
      const sha256 = dependencyRecordHash([
        receiptId,
        dependencyGraphEvidenceFormat,
      ]);
      if (selected && selected !== sha256) continue;
      const observation = {
        id: item.id,
        kind: "sampled_stack" as const,
        scope: item.stack.labels ?? {},
        frames: item.stack.frames
          .map(({ name }, rawIndex) => ({
            kind: "symbol",
            name,
            rawIndex,
          }))
          .reverse(),
      };
      yield {
        sha256,
        server: "stack-packet",
        tool: "graph-view",
        arguments: { receiptId },
        result: {
          structuredContent: {
            format: dependencyGraphEvidenceFormat,
            frame_order: "root_first",
            observations: [observation],
          },
        },
      };
    }
  }
  return {
    view: (id: string) => graphViews(id).next().value,
    seedGraph(g: Pick<DependencyEvidenceGraph, "recordObservations">) {
      for (const view of graphViews())
        g.recordObservations(
          view.result.structuredContent.observations,
          view.sha256,
          ["observations"],
          null,
        );
    },
  };
}
