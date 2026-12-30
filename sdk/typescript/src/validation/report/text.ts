import { parseJson } from "../../value.js";
import { isRecord } from "../../record.js";
import * as model from "./model.js";
import { searchCoverage } from "../analyzers/stacks/packet.js";
import { inspectPath, sourceFrames } from "./path.js";
import {
  dependencyVerdictLabels,
  type DependencySearch,
} from "../reachability.js";
import { formatSecurityPolicyText } from "../../security-policy.js";

// Saved report text can contain Markdown or HTML. Keep it in the paragraph
// where it was cited, without turning a source string into a link or block.
const prose = (value: string) =>
  value
    .replace(/\s+/gu, " ")
    .trim()
    .replace(/`[^`]+`|[\\\[\]<>*`~]/gu, (part) =>
      part.length === 1 ? "\\" + part : code(part.slice(1, -1)),
    )
    // Do not alter autolink targets. A mailbox can start just after inline code,
    // and a URL can contain escapes or whole code spans.
    .replace(
      /`[^`]+`|(?::\/\/|www\.|(?<=^|[\s`])[^\s`]+@)(?:\\.|[^\s`]|`[^\s`]+`)*|\\.|[\p{L}\p{N}]_+(?=[\p{L}\p{N}])|_/giu,
      (token) => (token === "_" ? "\\_" : token),
    )
    .replace(/^([#>+-]+)(?=\s)/u, "\\$1");
function code(value: string) {
  if (!value) return '`""`';
  const line = value.replace(/[\r\n]+/gu, " ");
  let fence = "`";
  for (const match of line.matchAll(/`+/gu)) {
    if (match[0].length >= fence.length)
      fence = "`".repeat(match[0].length + 1);
  }
  // CommonMark strips one space at both ends of a nonblank code span.
  const padded =
    line.startsWith(" ") && line.endsWith(" ") && /[^ ]/u.test(line);
  const pad = padded || line.startsWith("`") || line.endsWith("`") ? " " : "";
  return fence + pad + line + pad + fence;
}
const join = (
  pieces: (string | null | undefined | false)[],
  delimiter = " · ",
) => pieces.filter(Boolean).join(delimiter);
const blocks = (...pieces: (string | null | undefined | false)[]) =>
  join(pieces, "\n\n");
function list(items: string[], label?: string) {
  if (!items.length) return "";
  return blocks(
    label && "**" + label + "**",
    items.map((item) => "- " + item).join("\n"),
  );
}
function captureEvidence(a: NonNullable<model.Finding["capture"]>) {
  const context = model
    .captureFields(a)
    .flatMap(([label, value]) => (value ? [label + " " + code(value)] : []));
  for (const [key, value] of Object.entries(a.labels ?? {}))
    context.push("Label " + code(key + "=" + value));
  for (const [key, value] of model.searchSelectors(a))
    context.push("Selector " + code(key + "=" + value));
  const limits: string[] = [];
  if (a.status === "no_match")
    limits.push("The search returned no matching stack.");
  if (a.status === "no_coverage")
    limits.push("The capture cannot establish search coverage.");
  const coverage = searchCoverage(a.query);
  if (coverage && coverage !== "complete")
    limits.push(
      coverage === "partial"
        ? "The search returned only part of its results."
        : "Search completeness unknown.",
    );
  const bindings = a.frames.flatMap(({ rawIndex, frame }) => {
    const pkg = frame.package;
    if (!pkg && !frame.sourceRevision) return [];
    return [
      join([
        "frame " + rawIndex,
        pkg && code(join([pkg.name, pkg.version], " ")),
        pkg?.provenance && prose(pkg.provenance),
        frame.sourceRevision && "source " + code(frame.sourceRevision),
      ]),
    ];
  });
  return blocks(
    limits.join(" "),
    list(bindings, "Package evidence"),
    list(context, "Capture details"),
  );
}
function questions(f: model.Finding) {
  return [...new Set(f.item.place?.unresolvedQuestions ?? [])]
    .filter((q) => q !== f.item.reason)
    .map(prose);
}
function conditions(f: model.Finding) {
  if (f.kind === "coverage") return;
  return list(
    (f.item.proof?.conditions ?? []).map((c) => {
      const refs = c.citations
        .map((s) => code(s.path + ":" + s.line))
        .join(", ");
      const label =
        "**" + model.conditionLabels[c.status] + "** — " + prose(c.label);
      return (
        label + "\n  " + prose(c.explanation) + (refs ? "\n  " + refs : "")
      );
    }),
    "Advisory conditions",
  );
}
function workload(f: model.Finding) {
  const place = f.item.place;
  const facts: string[] = [];
  if (place?.deploymentDetail) facts.push(prose(place.deploymentDetail));
  if (place?.revision) facts.push("Revision " + code(place.revision));
  if (place?.observationWindow)
    facts.push("Observed window: " + prose(place.observationWindow));
  if (place?.artifact) facts.push("Artifact " + code(place.artifact));
  if (place?.dependencySelection) facts.push(prose(place.dependencySelection));
  if (place?.patch) facts.push(prose(place.patch));
  for (const o of f.item.observations)
    facts.push(prose(o.server) + ": " + prose(o.record));
  return list(facts, "Instance and checks");
}
function source(f: model.Finding) {
  const refs = f.item.evidence.map((c) =>
    join([code(model.rangeLabel(c)), c.commit && code(c.commit)]),
  );
  for (const ref of f.item.decidingEvidence ?? []) {
    if (ref.kind === "receipt") refs.push("Receipt " + code(ref.receiptId));
  }
  const claims = [f.item.conclusionClaim, ...(f.item.supportingClaims ?? [])];
  for (const ref of claims)
    if (ref) refs.push("Claim " + code(ref.id + "@" + ref.revision));
  return list([...new Set(refs)], "References");
}
function snippet(path: string, line: string) {
  const language = /\.([a-z0-9]+)$/iu.exec(path)?.[1]?.toLowerCase() ?? "";
  const fence = line.startsWith("```") ? "~~~" : "```";
  return fence + language + "\n" + line + "\n" + fence;
}
function trace(f: model.Finding) {
  const titles = { source: "Input", call: "Call", call_site: "Sink call" };
  const steps = sourceFrames(f).map((frame) => {
    if (frame.role === "gap") return "Missing link: " + prose(frame.label);
    const { label, path, line, argument } = frame;
    const text = frame.code?.lineText.trim();
    const symbol = /^[\w.$:#]+(?:\(\))?$/u.test(label)
      ? code(label)
      : prose(label);
    const heading = join([
      `**${titles[frame.role]}** ${symbol}`,
      code(path + ":" + line),
      argument && text?.includes(argument) && "follow " + code(argument),
    ]);
    return blocks(heading, text && snippet(path, text));
  });
  if (steps.length < 2) return steps[0] ?? "";
  const numbered = steps.map((step, i) => {
    const marker = i + 1 + ". ";
    return (
      marker + step.replace(/\n(?=[^\n])/gu, "\n" + " ".repeat(marker.length))
    );
  });
  return blocks("**Call path**", ...numbered);
}
function callPath(f: model.Finding, target?: model.Report["target"]) {
  if (f.kind !== "use" || f.capture?.status !== "observed") return trace(f);
  const { frames, notes, caller } = inspectPath(f, target);
  const roles = {
    source: "source",
    sink: "matched sink",
    lead: "name-only lead",
    call_site: "call site",
    call: "",
    gap: "",
  };
  const steps: string[] = [];
  const reviewed = caller?.frame?.code?.lineText.trim()
    ? caller.frame
    : undefined;
  for (const frame of frames) {
    const { omittedBefore, line } = frame;
    const excerpt = frame.code?.excerpt;
    if (omittedBefore)
      steps.push(`… ${model.quantity(omittedBefore, "frame")} omitted`);
    const path = excerpt?.path ?? frame.path;
    const location = path
      ? join([path, line?.toString()], ":")
      : line && "line " + line;
    const text = frame.code?.lineText.trim();
    const sink = frame === reviewed ? f.item.proof?.sink : undefined;
    const role = roles[frame.role];
    const label = join([
      code(frame.label),
      location ? code(location) : undefined,
      join([role, "frame " + frame.rawIndex], ", "),
      sink && sink.function !== frame.label && "calls " + code(sink.function),
      sink?.argument &&
        text?.includes(sink.argument) &&
        "follow " + code(sink.argument),
    ]);
    const step = blocks(label, excerpt && text && snippet(excerpt.path, text));
    steps.push(step.replace(/\n(?=[^\n])/gu, "\n  "));
  }
  const source = reviewed && !f.item.trace?.length ? "" : trace(f);
  return blocks(
    "**Captured stack** · caller first",
    list(steps),
    notes.map(prose).join(" "),
    frames.length > 0 &&
      !frames.some((frame) => frame.code) &&
      "No source excerpts could be matched to the captured frames.",
    source && blocks("**Source review**", source),
  );
}
function title(f: model.Finding, path?: string) {
  const status = model.findingLabels[model.findingState(f)];
  const site = f.anchor;
  if (!site) return prose(f.label) + " — " + status;
  const prefix = site.kind === "reference" ? "Reference " : "";
  return prefix + code((path ?? site.path) + ":" + site.line) + " — " + status;
}
function contextLabel(f: model.Finding) {
  if (f.capture)
    return join([
      model.captureContext(f.capture),
      f.capture.status.replaceAll("_", " "),
    ]);
  const p = f.item.place;
  return join([
    f.item.services?.map((s) => s.name).join(", "),
    ...model.placeScope(f),
    p && "deployment " + p.deploymentBasis.replaceAll("_", " "),
  ]);
}
function renderFinding(
  f: model.Finding,
  heading: string,
  target?: model.Report["target"],
) {
  const dependency =
    f.kind !== "coverage" &&
    f.item.component &&
    code(join([f.item.component, f.item.version], " "));
  const handoff = f.kind === "coverage" && f.item.handoff;
  const context = prose(contextLabel(f));
  const [firstQuestion, ...others] = questions(f);
  // Prefer the explicit deciding conditions to a long explanation for open
  // stacks. Never invent a shorter verdict by truncating the agent's prose.
  const explainInDetails =
    f.capture &&
    f.kind === "use" &&
    f.item.verdict === "unknown" &&
    f.item.proof?.conditions?.some((check) => check.status === "unknown") &&
    !!firstQuestion;
  const evidence = blocks(
    explainInDetails && prose(f.item.reason),
    list(others, "Other open questions"),
    f.reviewReason && "**Independent review** — " + prose(f.reviewReason),
    f.capture && captureEvidence(f.capture),
    workload(f),
    source(f),
  );
  const decision = blocks(
    heading + " " + title(f),
    join([
      f.analyzer === "stacks" ? "Stacks analyzer" : "Repository analyzer",
      f.anchor && (f.capture ? code(f.label) : prose(f.label)),
      context,
      dependency,
    ]),
    !explainInDetails && prose(f.item.reason),
    handoff &&
      blocks(
        "Last verified step: " + prose(handoff.verified),
        "Missing step: " + prose(handoff.missing),
      ),
    firstQuestion && "**What would decide this** — " + firstQuestion,
    callPath(f, target),
    conditions(f),
  );
  const identity = f.anchor
    ? code(f.anchor.path + ":" + f.anchor.line)
    : prose(f.label);
  return {
    finding: f,
    scope: context,
    decision,
    evidence:
      evidence && blocks(heading + "# " + join([identity, context]), evidence),
  };
}
type ScopedFinding = { finding: model.Finding; scope: string };

function commonScope(rows: ScopedFinding[]) {
  const first = rows[0]?.scope;
  return rows.every(({ scope }) => scope === first) ? first : undefined;
}

function decisionIndex(results: ScopedFinding[]) {
  if (results.length <= 1) return;
  // Use the short file name unless two different files share it.
  const basename = (path: string) => path.split(/[\\/]/u).at(-1)!;
  const paths = new Set(
    results.flatMap(({ finding: f }) => (f.anchor ? [f.anchor.path] : [])),
  );
  const files = Map.groupBy(paths, basename);
  const common = commonScope(results);
  const rows = results.map(({ finding: f, scope }) => {
    const name = f.anchor && basename(f.anchor.path);
    const path = name && files.get(name)!.length === 1 ? name : f.anchor?.path;
    return { label: join([title(f, path), !common && scope]), finding: f };
  });
  const groups = Map.groupBy(rows, (row) => row.label);
  return blocks(
    join(["**Results**", common]),
    list(
      rows.map(({ label, finding: f }) => {
        if (groups.get(label)!.length === 1) return label;
        return join([label, f.capture ? code(f.capture.id) : prose(f.label)]);
      }),
    ),
  );
}
function searchRecord(search: DependencySearch) {
  return join([
    `${code(search.source)} / ${code(search.tool)}`,
    search.scope.length > 0 && "Scope: " + search.scope.map(code).join(", "),
    ...model
      .searchMetadata(search)
      .map(([label, value]) => value && label + ": " + value),
    ...search.details.map(code),
    search.evidenceReferences.length > 0 &&
      "References: " + search.evidenceReferences.map(code).join(", "),
  ]);
}

function sectionBody(section: model.Section, heading: string) {
  if (section.firstParty)
    return blocks(
      list(section.firstParty.coverage.map(prose), "Coverage"),
      list(
        section.firstParty.evidence.map(
          (cite) => code(model.rangeLabel(cite)) + " — " + prose(cite.reason),
        ),
        "Evidence",
      ),
    );
  const { incomplete } = section;
  const blocked =
    incomplete &&
    blocks(
      `**${incomplete.heading}** — ${prose(incomplete.reason)}`,
      ...section.analyses
        .flatMap(model.blockMetadata)
        .map(([label, value]) => `${label}: ${prose(value)}`),
    );
  if (
    incomplete &&
    (incomplete.status === "pending" ||
      (!section.prepared.findings.length &&
        !section.observations.length &&
        !section.analyses.some((a) => a.coverage)))
  )
    return blocked;
  const { findings, dismissed } = section.prepared;
  const { observations, analyses } = section;
  const { reviewed, unresolved, outcomes } = model.counts(findings);
  const { observed, limits: notes } = model.captureCounts(observations);
  const totals = join([
    reviewed,
    unresolved,
    observations.length > 0 && observed,
  ]);
  const details = model.sectionAdvisories(section);
  const advisory = details.map((a) =>
    blocks(
      a.summary && prose(a.summary),
      a.overview && a.overview !== a.summary && prose(a.overview),
    ),
  );
  const results = findings.map((f) =>
    renderFinding(f, heading, section.target),
  );
  const evidence = results.map((result) => result.evidence).filter(Boolean);
  const subsection = (title: string, items: string[]) =>
    items.length > 0 && blocks(heading + " " + title, list(items));
  return blocks(
    blocked,
    ...advisory,
    list(model.advisoryFunctions(details).map(code), "Vulnerable functions"),
    totals,
    join(outcomes),
    notes.length > 0 && "Capture limits · " + join(notes),
    observations.length > 0 &&
      "Each stack shows one call path. An exclusion applies only to the captured frames. Stack counts cannot establish call counts or who controlled the input.",
    list(
      [...new Set(analyses.flatMap((a) => a.coverage?.assumptions ?? []))].map(
        prose,
      ),
      "Scope",
    ),
    decisionIndex(results),
    ...results.map((result) => result.decision),
    evidence.length > 0 && heading + " Evidence",
    ...evidence,
    subsection(
      "Dismissed candidates",
      dismissed.map((f) =>
        blocks(
          prose(f.label) + " — " + prose(f.item.reason),
          f.capture && captureEvidence(f.capture),
          f.reviewReason && prose(f.reviewReason),
        ),
      ),
    ),
    ...analyses.map(({ analyzer, coverage }) =>
      subsection(
        `Search coverage records (${analyzer})`,
        (coverage?.searches ?? []).map(searchRecord),
      ),
    ),
    subsection(
      "Report limitations",
      analyses.flatMap((a) => a.coverage?.limitations ?? []).map(prose),
    ),
    subsection(
      "Advisory references",
      details.map((a) => code(a.url)),
    ),
  );
}

function markdownTarget(target: model.Report["target"]) {
  return target
    ? `Repository ${code(target.repository)} · Analyzed commit ${code(target.sha)}`
    : "Checkout not recorded";
}

export function renderDependencyReportMarkdown(value: unknown): string {
  const report = model.prepareDependencyReport(value);
  const sections = report.sections.map((section) => {
    const hasHeading =
      report.sections.length !== 1 || section.title !== report.title;
    const result = section.result;
    return blocks(
      hasHeading && "## " + prose(section.title),
      result &&
        blocks(
          `**Overall result — ${dependencyVerdictLabels[result.verdict]}**`,
          prose(result.reason),
          list(result.questions.map(prose), "Open questions"),
          (result.review.status === "approved"
            ? "Independently reviewed"
            : "Not independently reviewed") +
            (result.review.reason ? " — " + prose(result.review.reason) : ""),
        ),
      section.analyses &&
        section.analyses.length > 0 &&
        join(
          section.analyses.map(
            (a) =>
              `${a.analyzer === "repository" ? "Repository" : "Stacks"} analyzer: ${a.status}${a.reason ? " — " + prose(a.reason) : ""}`,
          ),
        ),
      sectionBody(section, hasHeading ? "###" : "##"),
    );
  });
  const text = blocks(
    "# " + prose(report.title),
    markdownTarget(report.target),
    report.description && prose(report.description),
    sections.length
      ? sections.join("\n\n")
      : report.status === "blocked"
        ? "**Investigation blocked** — " +
          prose(report.reason ?? "No vulnerability could be assessed.")
        : "No vulnerabilities recorded.",
  );
  return formatSecurityPolicyText(text, true).trimEnd() + "\n";
}

function summaryScope(finding: model.Finding): string {
  if (finding.capture) return model.captureContext(finding.capture);
  return join([...model.placeScope(finding), finding.item.place?.artifact]);
}

/** Keep stdout scannable at the terminal. The Markdown and JSON retain the full evidence. */
export function renderDependencyReportSummary(value: unknown): string {
  return summarizeDependencyReport(
    model.prepareDependencyReport(value, "summary"),
  );
}

export function summarizeDependencyReport(report: model.Report): string {
  const lines = [
    report.sections.length
      ? report.title
      : report.status === "blocked"
        ? report.title +
          ": investigation blocked · " +
          (report.reason ?? "No vulnerability could be assessed.")
        : report.subjectKind === "findings"
          ? "No first-party findings supplied."
          : report.title + ": no published advisories found.",
  ];
  if (report.target)
    lines.push(
      `Repository ${report.target.repository} · Analyzed commit ${report.target.sha}`,
    );
  for (const section of report.sections) {
    if (section.title !== report.title) lines.push("", section.title);
    if (section.incomplete?.status === "pending") {
      lines.push(
        "Not investigated · Investigation stopped before this vulnerability.",
      );
      continue;
    }
    for (const search of model.outstandingSources(section.analyses)) {
      const { source, tool, completeness, details } = search;
      const stage = tool === "MCP startup" ? " at startup" : "";
      lines.push(
        join(["  Evidence source", source, completeness + stage, ...details]),
      );
    }
    if (section.incomplete) {
      lines.push("Investigation blocked · " + section.incomplete.reason);
      if (!section.prepared.findings.length) {
        appendSummaryGaps(lines, section.analyses);
        continue;
      }
    }
    if (section.result)
      lines.push(
        `Overall result · ${dependencyVerdictLabels[section.result.verdict]} · ${section.result.reason}`,
      );
    if (section.firstParty) {
      const { coverage, evidence, result } = section.firstParty;
      lines.push(
        "Not independently reviewed",
        ...coverage.map((scope) => "Coverage · " + scope),
        ...evidence.map((cite) => model.rangeLabel(cite) + " · " + cite.reason),
        ...result.questions.map((q) => "Open question · " + q),
      );
      continue;
    }
    const findings = section.prepared.findings;
    const { reviewed, unresolved, outcomes } = model.counts(findings);
    lines.push(join([reviewed, ...outcomes, unresolved]));
    if (section.observations.length) {
      const { observed, limits } = model.captureCounts(section.observations);
      lines.push("Returned stacks: " + observed);
      if (section.result?.verdict === "ruled_out")
        lines.push("This exclusion applies only to the captured frames.");
      if (limits.length) lines.push("Capture limits: " + limits.join(" · "));
    }
    const rows = findings.map((finding) => ({
      finding,
      scope: summaryScope(finding),
    }));
    const common = commonScope(rows);
    if (common) lines.push("Scope: " + common);
    for (const [index, { finding: f, scope }] of rows.entries()) {
      const outcome = model.findingLabels[model.findingState(f)];
      const component =
        f.kind !== "coverage" && f.item.component
          ? f.item.component + "@" + (f.item.version ?? "unknown")
          : undefined;
      const site = f.anchor && f.anchor.path + ":" + f.anchor.line;
      const label = f.label;
      lines.push(
        "",
        `${index + 1}. ${join([outcome, label, component, f.capture?.id])}`,
      );
      if (site && site !== label)
        lines.push(
          "   " + (f.anchor?.kind === "call" ? "Call: " : "Reference: ") + site,
        );
      if (!common && scope) lines.push("   Scope: " + scope);
      const question =
        (f.kind === "coverage" ? f.item.handoff?.missing : undefined) ??
        f.item.place?.unresolvedQuestions[0];
      const unresolved =
        f.kind === "coverage" ||
        f.item.verdict === "unknown" ||
        f.item.verdict === "potentially_exploitable";
      if (unresolved && question && question !== f.item.reason)
        lines.push("   Next: " + question);
      else lines.push("   " + f.item.reason);
    }
    appendSummaryGaps(lines, section.analyses);
  }
  return lines.map((line) => formatSecurityPolicyText(line)).join("\n");
}

// Trace counts and graph history describe the search, even when it has no gaps.
function isTraceContext(detail: string) {
  return (
    detail ===
      "The graph retains earlier trace matches even when files change." ||
    /^(?:The working tree at search time yielded )?\d+ structural trace entries and \d+ text match groups\.$/u.test(
      detail,
    )
  );
}

// Group recorded scopes from traceSearch, retaining distinct failure reasons.
function traceGapLabel(detail: string) {
  if (detail.startsWith("Not visited: "))
    return "recorded unvisited trace scopes";
  if (detail.startsWith("Source search omission: "))
    return "source search omissions";
  const prefix = "Incomplete: ";
  if (!detail.startsWith(prefix)) return;
  const row = parseJson(() => detail.slice(prefix.length));
  const reason = isRecord(row) && row["reason"];
  if (typeof reason === "string" && reason.trim())
    return "incomplete trace scopes · " + reason.trim();
}

function appendSummaryGaps(
  lines: string[],
  analyses: model.Section["analyses"],
) {
  const limits = new Set(
    analyses
      .flatMap((a) => a.coverage?.limitations ?? [])
      .map((d) => d.trim())
      .filter(Boolean),
  );
  const reasons = new Map<string, { sources: Set<string>; trace: boolean }>();
  function add(detail: string, source = "", trace = false) {
    if (limits.has(detail)) return;
    const row = reasons.get(detail) ?? { sources: new Set<string>(), trace };
    row.sources.add(source);
    // Preserve a literal reason if another tool also reported it.
    row.trace &&= trace;
    reasons.set(detail, row);
  }
  // Sessions with captures store checkout searches under the stacks analyzer.
  for (const analysis of analyses) {
    for (const search of analysis.coverage?.searches ?? []) {
      if (search.completeness !== "partial") continue;
      const trace =
        search.tool === "trace-code" ||
        search.tool === "trace_codex_security_code";
      const source = search.source.trim();
      const details = search.details
        .map((d) => d.trim())
        .filter((d) => d && !(trace && isTraceContext(d)));
      if (!details.length)
        add(join([source, search.tool.trim()], " / ") || "No reason recorded");
      for (const detail of details) {
        // Normalize the old trace prefix only for trace records.
        if (limits.has(detail)) continue;
        add(
          trace
            ? detail.replace(
                /^Broad discovery omission: /u,
                "Source search omission: ",
              )
            : detail,
          source,
          trace,
        );
      }
    }
  }
  const groups = Map.groupBy(
    reasons,
    ([detail, row]) => row.trace && traceGapLabel(detail),
  );
  for (const [label, rows] of groups) {
    if (!label || rows.length === 1) continue;
    const summary = `${rows.length} ${label}`;
    for (const [detail, { sources }] of rows) {
      reasons.delete(detail);
      for (const source of sources) add(summary, source);
    }
  }
  for (const gap of limits) lines.push("  Gap: " + gap);
  for (const [detail, { sources }] of reasons)
    lines.push(
      join([
        "  Partial repository search",
        [...sources].filter(Boolean).join(", "),
        detail,
      ]),
    );
}
