import { compareTimestamps } from "../../../timestamps.js";
import type { BoundReceiptSelection } from "../../evidence.js";
import { matchesPackage } from "../../package.js";
import { comparePythonVersions } from "../../python-version.js";
import { fail } from "../../schemas.js";
import { containsLine } from "../../source-identity.js";
import type { VerifiedUse } from "../repository/claims.js";
import { firstPinnedCaller } from "./observations.js";
import {
  selectedFrameIndex,
  type Capture,
  type StackObservation,
  type StackPacket,
} from "./packet.js";
import {
  affectedSinkVersion,
  matchesSink,
  type ResolvedSink,
} from "./sinks.js";

type CapturedUse = Pick<
  VerifiedUse,
  "revision" | "evidence" | "proof" | "version" | "verdict" | "place"
> & { pkg: ResolvedSink["pkg"]; versionVerified: boolean };

function matchesFrameVersion(
  { pkg, version }: CapturedUse,
  frame: StackObservation["frames"][number],
  index: Capture["index"],
) {
  const observed = frame.package?.version;
  if (!observed || !version || observed === version) return true;
  if (
    pkg.ecosystem !== "PyPI" ||
    comparePythonVersions(observed, version) !== 0
  )
    return false;

  // An explicit scheme can distinguish spellings that PEP 440 treats as equal.
  const { sinks, advisoryDetails } = index.packet.sinks;
  if (sinks) {
    for (const { definition, pkg: target } of index.sinks.values()) {
      if (
        definition.function === frame.name &&
        matchesPackage(pkg, target) &&
        definition.versionScheme.toLowerCase() !== "pep440"
      )
        return false;
    }
  }
  return !advisoryDetails?.some(({ affected }) =>
    affected.some(
      (entry) =>
        entry.package &&
        matchesPackage(pkg, entry.package) &&
        entry.ranges?.some(({ type }) => type === "SEMVER"),
    ),
  );
}

function frameErrors(
  use: CapturedUse,
  stack: StackObservation,
  i: number,
  index: Capture["index"],
) {
  const frame = stack.frames[i]!;
  const { sink } = use.proof;
  const errors: string[] = [];
  if (sink && sink.function !== frame.name)
    errors.push(
      `proof.sink.function must match ${frame.name} (got ${sink.function})`,
    );
  if (frame.package && !matchesPackage(use.pkg, frame.package))
    errors.push(
      `component must match ${frame.package.name} (got ${use.pkg.name})`,
    );
  if (!matchesFrameVersion(use, frame, index))
    errors.push(
      `version must match ${frame.package?.version} (got ${use.version})`,
    );

  // A shared sink is not evidence for a different caller.
  const caller = firstPinnedCaller(stack, i, use.revision);
  if (!caller) return errors;
  const { path, line } = caller;
  const atCallSite =
    sink?.callSite.path === path && sink.callSite.line === line;
  const cited = use.evidence.some(
    (ref) =>
      ref.commit === use.revision &&
      containsLine(ref, path, line) &&
      (atCallSite ||
        ref.supports.includes("affected_use") ||
        ref.supports.includes("exclusion")),
  );
  if (!cited)
    errors.push(
      `cite ${path}:${line} at ${use.revision} in this use's evidence for affected_use, exclusion, or the matching proof.sink.callSite`,
    );
  return errors;
}

function sinkError(
  use: CapturedUse,
  sink: ResolvedSink | undefined,
  version: string | null,
  catalog: StackPacket["sinks"],
  singleOccurrence: boolean,
) {
  if (!sink) return "no matching catalog entry";
  const { pkg, proof, verdict } = use;
  if (
    pkg.ecosystem &&
    sink.pkg.ecosystem &&
    pkg.ecosystem !== sink.pkg.ecosystem
  )
    return `expected ecosystem ${sink.pkg.ecosystem}, got ${pkg.ecosystem}`;
  if (!matchesSink(sink, pkg.name, proof.sink?.function))
    return `expected ${sink.pkg.name} / ${sink.definition.function}, got ${pkg.name} / ${proof.sink?.function ?? "(unspecified)"}`;

  if (version && affectedSinkVersion(sink, version, catalog) === false)
    return verdict === "ruled_out"
      ? undefined
      : `version ${version} is outside the affected range`;
  if (verdict === "potentially_exploitable") return;
  if (verdict === "ruled_out" && !singleOccurrence)
    return "multiple sink occurrences. An exclusion for one cannot rule out the others.";

  const required = sink.definition.preconditions.map((label) => ({
    label,
    status:
      proof.conditions.find((c) => c.label === label)?.status ?? "missing",
  }));
  if (verdict === "ruled_out" && required.some((c) => c.status === "ruled_out"))
    return;
  if (verdict === "exploitable" && required.every((c) => c.status === "met"))
    return;
  const states = required
    .map((c) => `${JSON.stringify(c.label)} (${c.status})`)
    .join(", ");
  const missing =
    verdict === "ruled_out"
      ? `version ${version ?? "(unknown)"} is not confirmed unaffected and no required condition is ruled out`
      : "each required condition must be met";
  return `${missing}. Required proof.conditions: ${states || "none listed"}`;
}

// Dispositions cite the capture. Uses also cite a frame and its pinned caller.
// Only matching frames can confirm or contradict a version-based exclusion.
export function verifyAttribution(
  { item, receiptId, index }: Capture,
  selections: BoundReceiptSelection[],
  use?: CapturedUse,
) {
  const { id, stack } = item;
  if (
    selections.some(
      (s) => s.server === "stack-packet" && s.receiptId !== receiptId,
    )
  )
    fail("Cite only this observation's capture on assessment " + id);
  const selected = selections.filter((s) => s.receiptId === receiptId);
  if (!selected.length) fail("Cite the original receipt for observation " + id);
  if (!use) return;
  if (!stack) fail("The observation does not cover this use: " + id);
  const indices = new Set(
    selected
      .map((s) => selectedFrameIndex(s.selection.record))
      .filter((i) => i !== undefined),
  );
  if (!indices.size) fail("Select an original frame for observation " + id);

  const { labels, observedAt } = stack;
  const unresolved = use.verdict === "unknown";
  for (const [field, captured] of [
    ["workload", labels?.["workload"] ?? labels?.["service"]],
    ["environment", labels?.["environment"]],
  ] as const) {
    if (unresolved && captured === undefined) continue;
    const requested = use.place?.[field];
    if (requested && requested !== captured)
      fail(`The ${field} differs from the captured observation: ${id}`);
  }
  if (unresolved) return;

  const { selectors, window } = item.query ?? {};
  for (const [label, value] of Object.entries(selectors?.labels ?? {})) {
    if (labels?.[label] !== value)
      fail(`Observation ${id} does not match the query label ${label}.`);
  }
  if (
    window &&
    observedAt &&
    (compareTimestamps(observedAt, window.start) < 0 ||
      compareTimestamps(observedAt, window.end) > 0)
  )
    fail(`Observation ${id} falls outside the query window.`);

  const mismatches = new Map<number, string>();
  for (const i of indices) {
    const errors = frameErrors(use, stack, i, index);
    if (errors.length) mismatches.set(i, `Frame ${i}: ${errors.join(". ")}`);
  }
  if (mismatches.size === indices.size)
    fail(
      `The selected frame does not match this use: ${id}. ${[...mismatches.values()].join(". ")}`,
    );
  if (!index.sinks.size) {
    if (use.verdict !== "ruled_out") return;
    // The requested sinks take precedence over the proposed attribution.
    // Without a filter, check repeated calls even if the proof omits the sink.
    const operations = new Set(
      index.packet.endpointScope?.sinks ??
        [...indices]
          .filter((i) => !mismatches.has(i))
          .map((i) => stack.frames[i]!.name),
    );
    let found = false;
    for (const [i, frame] of stack.frames.entries()) {
      if (!operations.has(frame.name)) continue;
      if (frame.package && !matchesPackage(use.pkg, frame.package)) continue;
      if (
        !indices.has(i) ||
        mismatches.has(i) ||
        (!frame.package?.version && !use.versionVerified)
      )
        return false;
      found = true;
    }
    return found;
  }

  const matches = [...item.sinkMatches, ...item.leads];
  if (!matches.length) fail(`No matching sink or lead for observation ${id}.`);
  const singleOccurrence = new Set(matches.map((m) => m.rawIndex)).size === 1;
  const fallback =
    use.verdict === "ruled_out" && !use.versionVerified ? null : use.version;
  const errors: string[] = [];
  for (const { sinkId, rawIndex } of matches) {
    const sink = index.sinks.get(sinkId);
    const version = stack.frames[rawIndex]!.package?.version ?? fallback;
    const issue = !indices.has(rawIndex)
      ? "cite the matching frame and its caller"
      : (mismatches.get(rawIndex) ??
        sinkError(use, sink, version, index.packet.sinks, singleOccurrence));
    // A positive finding needs one match. An exclusion must cover every match.
    if (!issue && use.verdict !== "ruled_out") return;
    if (issue) errors.push(`Sink ${sinkId}, frame ${rawIndex}: ${issue}`);
  }
  if (errors.length) fail(`Observation ${id}. ${errors.join(". ")}`);
  return (
    use.versionVerified ||
    matches.every(({ rawIndex }) => stack.frames[rawIndex]!.package?.version)
  );
}
