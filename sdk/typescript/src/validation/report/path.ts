import * as model from "./model.js";

import {
  frameLocation,
  stackRepositoryPath,
} from "../analyzers/stacks/observations.js";
import type { DependencyTarget as Target } from "../source-identity.js";
export type PathFrame = {
  role: "source" | "call" | "sink" | "lead" | "call_site" | "gap";
  label: string;
  rawIndex?: number;
  path?: string;
  line?: number;
  argument?: string;
  code?: { excerpt: model.Excerpt; lineText: string };
  unavailable?: string;
  omittedBefore?: number;
};
export type PathInspector = {
  basis: "captured" | "source";
  frames: PathFrame[];
  notes: string[];
  initialIndex: number;
  destination?: PathFrame;
  caller?: { site: model.Site; cite: model.Citation; frame?: PathFrame };
};

function lineAt(cite: model.Citation, line: number) {
  if (cite.text === undefined) return;
  const lineText = cite.text.split("\n")[line - cite.startLine];
  if (lineText !== undefined) return { excerpt: cite, lineText };
}

function capturedPath(
  finding: Extract<model.Finding, { kind: "use" }>,
  a: model.ReportObservation,
  target: Target | undefined,
): PathInspector {
  const matches = new Set(a.sinkMatches.map((m) => m.rawIndex));
  const leads = new Set(a.leads.map((m) => m.rawIndex));
  const sink = finding.item.proof?.sink;
  const selected = a.frames.filter(
    ({ frame, rawIndex }) =>
      sink &&
      frame.name === sink.function &&
      // Unknown assessments may cite a frame without verifying its package.
      (finding.item.verdict !== "unknown" ||
        matches.has(rawIndex) ||
        frame.package?.name === finding.item.component) &&
      (!frame.package?.version ||
        !finding.item.version ||
        frame.package.version === finding.item.version),
  );
  const sinkIndex =
    selected.length === 1
      ? selected[0]!.rawIndex
      : matches.size === 1
        ? [...matches][0]
        : undefined;
  if (sinkIndex !== undefined) {
    matches.add(sinkIndex);
    leads.delete(sinkIndex);
  }
  const byPath = Map.groupBy(
    finding.item.evidence.filter((c) => c.text !== undefined),
    (c) => c.path,
  );
  function capturedCode(
    sourceRevision?: string,
    path?: string,
    line?: number,
  ): Pick<PathFrame, "code" | "unavailable"> {
    if (!path || line === undefined)
      return {
        unavailable: "No source file and line recorded for this frame.",
      };
    const sources = (byPath.get(stackRepositoryPath(path)) ?? []).filter(
      (c) => c.startLine <= line && line <= c.endLine,
    );
    if (!sources.length)
      return { unavailable: "No saved source excerpt covers this frame." };
    if (!sourceRevision || !target)
      return { unavailable: "No source revision recorded for this frame." };
    if (sourceRevision !== target.sha)
      return {
        unavailable: "This frame was captured at a different revision.",
      };
    const matches = sources.filter((c) => c.commit === target.sha);
    if (!matches.length)
      return { unavailable: "No saved source matches the captured revision." };
    const code = lineAt(matches[0]!, line);
    if (
      !code ||
      matches.some(
        (cite, i) => i > 0 && lineAt(cite, line)?.lineText !== code.lineText,
      )
    )
      return { unavailable: "Saved excerpts disagree or omit this line." };
    return { code };
  }
  // Show callers first, keeping gaps between the capture's original indices.
  const ordered = a.frames.toSorted((a, b) => b.rawIndex - a.rawIndex);
  const frames = ordered.map(({ frame, rawIndex }, i): PathFrame => {
    const { path, line } = frameLocation(frame.location, frame.line);
    return {
      role: matches.has(rawIndex)
        ? "sink"
        : leads.has(rawIndex)
          ? "lead"
          : "call",
      rawIndex,
      label: frame.name,
      path,
      line,
      ...capturedCode(frame.sourceRevision, path, line),
      omittedBefore:
        (ordered[i - 1]?.rawIndex ?? a.capturedFrameCount ?? rawIndex + 1) -
        rawIndex -
        1,
    };
  });
  const notes: string[] = [];
  let caller: PathInspector["caller"];
  const site = sink?.callSite;
  const cite = site && model.matchTraceFrame(finding, "sink", site);
  if (site && cite && !("gap" in cite)) {
    const candidates = frames.filter(
      ({ code, line }) =>
        code?.excerpt.path === site.path &&
        line === site.line &&
        code.excerpt.commit === cite.commit,
    );
    const frame = candidates.length === 1 ? candidates[0] : undefined;
    if (frame?.role === "call") frame.role = "call_site";
    if (candidates.length > 1)
      notes.push(
        "Several frames match the reviewed call site. The source is shown separately.",
      );
    caller = { site, cite, frame };
  }
  const destination = matches.size
    ? frames.find((f) => f.rawIndex === sinkIndex)
    : caller?.frame;
  if (matches.size && !destination)
    notes.push("The assessment does not identify a single sink frame.");
  const leaf = ordered.at(-1)?.rawIndex ?? 0;
  if (leaf)
    notes.push(
      `${leaf} ${leaf === 1 ? "frame" : "frames"} omitted at the leaf.`,
    );
  const retained = new Set(frames.map((f) => f.rawIndex));
  for (const { sinkId, rawIndex } of [...a.sinkMatches, ...a.leads])
    if (!retained.has(rawIndex))
      notes.push(`Frame #${rawIndex} for ${sinkId} is absent.`);
  if (leads.size)
    notes.push("A function name alone does not identify the package that ran.");
  if (!frames.length)
    notes.push(
      a.capturedFrameCount
        ? `All ${a.capturedFrameCount} frames omitted.`
        : "No saved frames.",
    );
  return {
    ...inspector("captured", frames, notes),
    destination,
    caller,
  };
}
type SourceFrame = PathFrame &
  (
    | { role: "gap" }
    | { role: "source" | "call" | "call_site"; path: string; line: number }
  );
const gap = (label: string): SourceFrame => ({ role: "gap", label });

export function sourceFrames(finding: model.Finding): SourceFrame[] {
  const trail = finding.item.trace ?? [];
  const sink =
    finding.kind === "coverage" ? undefined : finding.item.proof?.sink;
  function frame(
    kind: model.StepKind,
    label: string,
    site: model.Site,
    argument?: string,
  ): SourceFrame {
    const cite = model.matchTraceFrame(finding, kind, site);
    if ("gap" in cite) return gap(cite.gap);
    const { path, line } = site;
    const code = lineAt(cite, line);
    return {
      role:
        kind === "sink" ? "call_site" : kind === "handoff" ? "call" : "source",
      label,
      path,
      line,
      argument,
      code,
      unavailable: code
        ? undefined
        : "The report cites this line but contains no matching excerpt.",
    };
  }
  const frames = trail.map((step) =>
    step.kind === "gap"
      ? gap(step.label)
      : frame(step.kind, step.label, step.site, step.argument),
  );
  if (sink)
    frames.push(frame("sink", sink.function, sink.callSite, sink.argument));
  return frames;
}

function sourcePath(finding: model.Finding): PathInspector {
  const frames = sourceFrames(finding);
  const notes: string[] = [];
  const trail = finding.item.trace ?? [];
  if (finding.kind !== "coverage" && finding.item.proof?.sink) {
    if (!trail.length) notes.push("Upstream callers not recorded.");
    else if (trail[0]?.kind === "handoff")
      notes.push("Input source unverified.");
  } else if (finding.kind === "coverage" && finding.item.handoff) {
    notes.push("Last verified: " + finding.item.handoff.verified);
    frames.push(gap(finding.item.handoff.missing));
  } else if (trail.length) {
    notes.push("No cited sink recorded.");
  }
  return {
    ...inspector("source", frames, notes),
    destination: frames.find((f) => f.role === "call_site"),
  };
}

function inspector(
  basis: PathInspector["basis"],
  frames: PathFrame[],
  notes: string[],
): PathInspector {
  const selected =
    frames.find((f) => f.role === "source" && f.code) ??
    frames.find((f) => f.role === "call_site" && f.code) ??
    frames.find((f) => f.code) ??
    frames.find((f) => f.role !== "gap");
  return {
    basis,
    frames,
    notes,
    initialIndex: selected ? frames.indexOf(selected) : -1,
  };
}

// Project only steps cited for this finding. Service associations, endpoints,
// location labels and code quotations are not a captured call stack.
export function inspectPath(
  finding: model.Finding,
  target?: Target,
): PathInspector {
  return finding.kind === "use" && finding.capture?.status === "observed"
    ? capturedPath(finding, finding.capture, target)
    : sourcePath(finding);
}
