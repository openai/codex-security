import * as model from "./model.js";
import type { PremiseRef } from "../analyzers/repository/review-queue.js";

const escapes: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
  "\r": "&#13;",
};
export const esc = (text: string) =>
  text.replace(/[&<>"'\r]/gu, (character) => escapes[character]!);

/** Match an explicitly reported expression once, in the original text before escaping. */
function argumentRange(line: string, expression: string) {
  const start = line.indexOf(expression);
  if (start < 0 || start !== line.lastIndexOf(expression)) return;
  const end = start + expression.length;
  const word = /[$\p{ID_Continue}]/u;
  if (word.test(line[start - 1] ?? "") && word.test(expression[0]!)) return;
  if (word.test(line[end] ?? "") && word.test(expression.at(-1)!)) return;
  return { start, end };
}

export function renderDependencyCode(
  text: string,
  firstLine: number,
  active?: number,
  argument?: string,
  related?: ReadonlySet<number>,
): string {
  const rows = text.split("\n").map((line, i) => {
    const n = firstLine + i;
    const range = n === active && argument && argumentRange(line, argument);
    const content = range
      ? esc(line.slice(0, range.start)) +
        `<mark>${esc(line.slice(range.start, range.end))}</mark>` +
        esc(line.slice(range.end))
      : esc(line);
    const highlight =
      n === active
        ? " data-highlighted"
        : related?.has(n)
          ? ' data-related title="Another step in this path"'
          : "";
    return `<span class="code-row" data-line="${n}"${highlight}><span aria-hidden="true">${n} </span>${content}</span>`;
  });
  return `<pre><code>${rows.join("\n")}</code></pre>`;
}

export const code = (value: string) => `<code>${esc(value)}</code>`;
export function safeLink(value: string, label = value) {
  const url = URL.parse(value);
  if (
    url &&
    (url.username ||
      url.password ||
      [...url.searchParams.keys()].some((key) =>
        /^(?:access_token|token|api[_-]?key|authorization|credential|sig|signature)$/iu.test(
          key,
        ),
      ))
  )
    return "<code>Link omitted (credentials in URL)</code>";
  return url && (url.protocol === "https:" || url.protocol === "http:")
    ? `<a href="${esc(url.href)}" rel="noreferrer">${esc(label)}</a>`
    : code(label);
}
export function prose(text: string) {
  return esc(text).replace(
    /`([^`\n]+)`|\*\*([^*\n]+)\*\*/gu,
    (_, inline, strong) =>
      inline ? `<code>${inline}</code>` : `<strong>${strong}</strong>`,
  );
}
const deploymentLabels = {
  observed: "Observed running",
  configured: "Configured",
  assumed_not_deployed: "Assumed not deployed in the stated scope",
  unknown: "Deployment unverified",
} as const;
const factLabels: Record<string, string> = {
  affected_copy: "Selected dependency copy",
  affected_use: "Applicable operation",
  running: "Running revision",
  access: "Caller access",
};
type Field = [string, string | null | undefined];
function facts(rows: Field[]) {
  const body = rows
    .map(([key, value]) =>
      value ? `<dt>${esc(key)}</dt><dd>${esc(value)}</dd>` : "",
    )
    .join("");
  return body ? `<dl>${body}</dl>` : "";
}
export const group = (label: string, html: string) =>
  html ? `<h4>${esc(label)}</h4>${html}` : "";
export function list(entries: string[], idPrefix?: string) {
  if (!entries.length) return "";
  const rows = entries.map((value, i) => {
    const id = idPrefix ? ` id="${idPrefix}-${i + 1}"` : "";
    return `<li${id}>${value}</li>`;
  });
  return `<ul>${rows.join("")}</ul>`;
}
export const para = (value?: string | null) =>
  value ? `<p>${prose(value)}</p>` : "";
function serviceRows(finding: model.Finding) {
  if (finding.unconfirmedServices)
    return para(
      "The proposed service mapping was not confirmed by this item’s evidence.",
    );
  const services = finding.item.services;
  if (!services?.length) return "";
  const positions = new Map(
    finding.receipts.map((r, i) => [model.receiptReferenceKey(r), i]),
  );
  const refLink = (ref: model.DependencyReviewReference) => {
    const at =
      ref.kind === "source"
        ? finding.item.evidence.findIndex((cite) =>
            model.containsSource(cite, ref),
          )
        : (positions.get(model.receiptReferenceKey(ref)) ?? -1);
    const label = ref.kind === "source" ? model.rangeLabel(ref) : ref.receiptId;
    return at < 0
      ? code(label)
      : `<a href="#${finding.id}-${ref.kind}-${at + 1}">${code(label)}</a>`;
  };
  return list(
    services.map(
      (s) =>
        `<strong>${esc(s.name)}</strong> · ${code(s.id)} · ${esc(s.source)} · ${s.evidence.map(refLink).join(" · ")}`,
    ),
  );
}
function originalEvidence(f: model.Finding) {
  const supports = (keys: string[]) =>
    para(keys.map((k) => factLabels[k] ?? k).join(" · "));
  const sources = f.item.evidence.map((cite) => {
    const excerpt =
      cite.text === undefined
        ? ""
        : renderDependencyCode(cite.text, cite.startLine);
    return `${code(model.rangeLabel(cite))}${cite.commit ? " · " + code(cite.commit) : ""}${supports(cite.supports)}${excerpt}`;
  });
  const receipts = f.receipts.map((r) => {
    const fields = facts([
      ["Server", r.server],
      ["Tool", r.tool],
      ["Outcome", r.outcome],
      ["SHA-256", r.originalPayloadSha256],
      ["Selected record", JSON.stringify(r.selection)],
    ]);
    return code(r.receiptId) + fields;
  });
  const observations = list(
    f.item.observations.map(
      (o) =>
        `<strong>${esc(o.server)}</strong>${para(o.record)}${supports(o.supports)}`,
    ),
  );
  return (
    group("Source references", list(sources, f.id + "-source")) +
    group("Original receipts", list(receipts, f.id + "-receipt")) +
    group("Observations", observations)
  );
}
function target(f: model.Finding) {
  const p = f.item.place;
  const use = f.kind === "coverage" ? undefined : f.item;
  const fields = facts([
    ["Component", use?.component],
    ["Version", use?.version],
    ["Place type", p?.kind.replaceAll("_", " ")],
    ["Deployment", p ? deploymentLabels[p.deploymentBasis] : use?.deployment],
    ["Basis", p?.deploymentDetail],
    ["Workload", p?.workload],
    ["Environment", p?.environment],
    ["Variant", p?.variant],
    ["Role", p?.role],
    ["Source revision", p?.revision],
    ["Artifact", p?.artifact],
    ["Platform", p?.platform],
    ["Observation window", p?.observationWindow],
    ["Selected copy", p?.dependencySelection],
    ["Patch or backport", p?.patch],
    ["Tags", model.tagsFor(f).join(" · ")],
  ]);
  return group("Target and dependency", fields);
}
function claimLabel(ref: PremiseRef) {
  return `${code(ref.id)} · r${ref.revision} · ${code(ref.hash)}`;
}
function checkClaims(f: model.Finding) {
  const entries = (f.claimDecisions ?? []).map(
    ({ ref, reason }) =>
      (reason === undefined ? "Missing claim: " : "") +
      claimLabel(ref) +
      para(reason),
  );
  return group("Claim decisions", list(entries));
}
function captureRecords(o: model.ReportObservation) {
  // Captured binaries, offsets, matches and full paths are kept out of the
  // walkthrough, but remain available for reproducing a captured frame.
  const sinks = Map.groupBy(o.sinkMatches, (m) => m.rawIndex);
  const leads = Map.groupBy(o.leads, (m) => m.rawIndex);
  const names = (matches: model.ReportObservation["sinkMatches"] = []) =>
    matches.map((m) => m.sinkId).join(", ");
  const entries = o.frames
    .toSorted((a, b) => b.rawIndex - a.rawIndex)
    .map(({ rawIndex, frame }) => {
      const info = facts([
        ["Location", frame.location],
        ["Line", frame.line?.toString()],
        ["Package", frame.package?.name],
        ["Version", frame.package?.version],
        ["Package provenance", frame.package?.provenance],
        ["Source revision", frame.sourceRevision],
        ["Type", frame.type],
        ["Binary", frame.binary],
        ["Artifact digest", frame.imageDigest],
        ["Build ID", frame.buildId],
        ["Build hash", frame.buildHash],
        ["Offset", frame.offset?.toString()],
        ["Matched sinks", names(sinks.get(rawIndex))],
        ["Name-only leads", names(leads.get(rawIndex))],
      ]);
      return `<strong>#${rawIndex} ${esc(frame.name)}</strong>${info}`;
    });
  return `<details><summary>Capture details</summary>
    ${facts(model.captureFields(o))}
    ${group("Labels", facts(Object.entries(o.labels ?? {})))}
    ${group("Search selectors", facts(model.searchSelectors(o)))}
    ${group("Captured frame metadata", list(entries))}</details>`;
}

export function decision({ item }: model.Finding) {
  const questions = item.place?.unresolvedQuestions ?? [];
  return (
    para(item.reason) +
    group("What would decide this", list(questions.map(prose)))
  );
}

export function findingAudit(f: model.Finding) {
  const handoff = f.kind === "coverage" && f.item.handoff;
  const progress =
    handoff &&
    facts([
      ["Last verified", handoff.verified],
      ["Missing link", handoff.missing],
    ]);
  return `<details><summary>Reasoning and evidence</summary>
    ${group("Independent review", para(f.reviewReason))}
    ${progress ? group("Handoff", progress) : ""}
    ${target(f)}
    ${group("Service associations", serviceRows(f))}
    ${f.capture ? captureRecords(f.capture) : ""}
    ${originalEvidence(f)}
    ${checkClaims(f)}</details>`;
}

export function sectionAudit({
  analyses,
  observations,
  prepared,
}: model.Section) {
  if (!prepared) return "";
  const warning = observations.length
    ? para(
        "Each stack records one call path. An exclusion applies only to the captured frames. Missing stacks cannot rule out execution.",
      )
    : "";
  const records = analyses.map((analysis) => {
    const { analyzer, coverage, audit } = analysis;
    const fields = facts([
      ["Input digest", audit?.inputDigest],
      ...model.blockMetadata(analysis),
    ]);
    if (!coverage) return fields;
    const affected = Map.groupBy(
      prepared.findings.filter((f) => f.analyzer === analyzer),
      (f) => f.item.reason,
    );
    const reasons = Map.groupBy(
      new Set(coverage.limitations),
      (value) => value.split(" Unresolved source locations:")[0]!,
    );
    const limits = [...reasons].map(([reason, values]) => {
      const links = affected
        .get(reason)
        ?.map((f) => `<a href="#${f.id}">${esc(f.label)}</a>`);
      return (
        prose(reason) +
        values
          .map((value) => para(value.slice(reason.length).trim()))
          .join("") +
        (links ? `<p>Affected: ${links.join(", ")}</p>` : "")
      );
    });
    const searches = coverage.searches.map(
      (s) =>
        `<strong>${esc(s.source)} / ${esc(s.tool)}</strong>` +
        facts([
          ["Scope", s.scope.join(", ")],
          ...model.searchMetadata(s),
          ["Details", s.details.join("; ")],
          ["References", s.evidenceReferences.join(" · ")],
        ]),
    );
    return `<h4>${analyzer === "repository" ? "Repository" : "Stacks"} analyzer</h4>
      ${fields}${group("Assumptions", list(coverage.assumptions.map(prose)))}
      ${group("Report limitations", list(limits) || para("Check each finding for missing evidence. No other limitations were recorded."))}
      ${searches.length ? `<details><summary>Search records</summary>${list(searches)}</details>` : para("No saved search records.")}`;
  });
  const ignored = prepared.dismissed.map((f) => {
    const c = f.kind === "coverage" ? f.item.classification : undefined;
    return `<details id="${f.id}"><summary>${esc(f.label)} · ${f.analyzer}</summary>
      ${decision(f)}${para(c?.replaceAll("_", " "))}${findingAudit(f)}</details>`;
  });
  return (
    warning + records.join("") + group("Dismissed candidates", list(ignored))
  );
}
