import Prism from "prismjs";
import loadLanguages from "prismjs/components/index.js";
import * as model from "./model.js";
import type { PremiseRef } from "../analyzers/repository/review-queue.js";

// Only these bundled grammars can be loaded. File paths never select a module.
const languages = {
  javascript: "js mjs cjs jsx",
  typescript: "ts mts cts tsx",
  python: "py pyi",
  go: "go",
  rust: "rs",
  cpp: "c h cc hh cpp hpp cxx hxx",
  java: "java",
  csharp: "cs",
  swift: "swift",
  kotlin: "kt kts",
  json: "json jsonc",
  yaml: "yaml yml",
  bash: "sh bash zsh ksh fish bashrc zshrc profile",
};
loadLanguages(Object.keys(languages));
const grammarByExtension = new Map(
  Object.entries(languages).flatMap(([name, extensions]) =>
    extensions.split(" ").map((ext) => [ext, Prism.languages[name]] as const),
  ),
);
const tokenStyles = new Map([
  ["comment", "comment"],
  ["keyword", "keyword"],
  ["string", "string"],
  ["template-string", "string"],
  ["char", "string"],
  ["number", "number"],
  ["boolean", "literal"],
  ["null", "literal"],
  ["property", "property"],
  ["key", "property"],
]);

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
function argumentRange(line: string | undefined, expression: string) {
  if (!line || !expression) return;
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
  path: string,
  firstLine: number,
  highlightedLines?: ReadonlySet<number>,
  argument?: { line: number; expression: string },
  follow = false,
  relatedLines?: ReadonlySet<number>,
): string {
  const extension = /\.([a-z\d]+)$/iu.exec(path)?.[1]?.toLowerCase() ?? "";
  const grammar = grammarByExtension.get(extension);
  const lines = [""];
  const argumentLine = argument && argument.line - firstLine;
  const range =
    argument && argumentLine !== undefined
      ? argumentRange(text.split("\n")[argumentLine], argument.expression)
      : undefined;
  let column = 0;
  function append(value: string, token?: string) {
    for (const [index, part] of value.split("\n").entries()) {
      if (index) {
        lines.push("");
        column = 0;
      }
      if (!part) continue;
      const row = lines.length - 1;
      const styled = (s: string) =>
        s && token ? `<span class="tok-${token}">${esc(s)}</span>` : esc(s);
      if (
        range &&
        row === argumentLine &&
        column < range.end &&
        column + part.length > range.start
      ) {
        const from = Math.max(range.start - column, 0);
        const to = Math.min(range.end - column, part.length);
        lines[row] += styled(part.slice(0, from));
        if (column + from === range.start)
          lines[row] += '<mark class="trace-argument">';
        lines[row] += styled(part.slice(from, to));
        if (column + to === range.end) lines[row] += "</mark>";
        lines[row] += styled(part.slice(to));
      } else {
        lines[row] += styled(part);
      }
      column += part.length;
    }
  }

  // Use token lengths and fixed CSS classes. Only escaped original text enters the report.
  let offset = 0;
  for (const token of grammar ? Prism.tokenize(text, grammar) : [text]) {
    const end = offset + token.length;
    append(
      text.slice(offset, end),
      typeof token === "string" ? undefined : tokenStyles.get(token.type),
    );
    offset = end;
  }
  const rows = lines
    .map((line, index) => {
      const number = firstLine + index;
      const highlighted = highlightedLines?.has(number);
      return `<span class="code-row" data-line="${number}"${highlighted ? " data-highlighted" : relatedLines?.has(number) ? ' data-related title="Another step in this path"' : ""}><span class="code-number" aria-hidden="true">${number}</span><span class="code-text">${line}</span>${follow && highlighted ? '<button type="button" data-follow data-js hidden aria-label="Next recorded frame" title="Next recorded frame">→</button>' : ""}</span>`;
    })
    .join("");
  return `<pre class="code-listing"><code>${rows}</code></pre>`;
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
  return text
    .split(/(`[^`\n]+`|\*\*[^*\n]+\*\*)/u)
    .map((part) =>
      part.startsWith("`") && part.endsWith("`")
        ? code(part.slice(1, -1))
        : part.startsWith("**") && part.endsWith("**")
          ? `<strong>${esc(part.slice(2, -2))}</strong>`
          : esc(part),
    )
    .join("");
}
const deploymentLabels = {
  observed: "Observed running",
  configured: "Configured",
  assumed_not_deployed: "Assumed not deployed in the stated scope",
  unknown: "Deployment unverified",
} as const;
const placeLabels = {
  service: "Service",
  job: "Job",
  configured_build: "Configured build",
  artifact: "Artifact",
  library_caller: "Library caller",
  unknown: "Place type unverified",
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
  return body ? `<dl class="facts">${body}</dl>` : "";
}
const group = (label: string, html: string) =>
  html ? `<h4>${esc(label)}</h4>${html}` : "";
const audit = (label: string, html: string) =>
  html
    ? `<details class="audit"><summary>${esc(label)}</summary><div class="audit-body">${html}</div></details>`
    : "";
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
  const services = finding.item.services;
  if (!services?.length) return "";
  let positions: Map<string, number> | undefined;
  const refLink = (ref: model.DependencyReviewReference) => {
    let at: number;
    if (ref.kind === "source") {
      at = finding.item.evidence.findIndex((cite) =>
        model.containsSource(cite, ref),
      );
    } else {
      positions ??= new Map(
        finding.receipts.map((r, i) => [model.receiptReferenceKey(r), i]),
      );
      at = positions.get(model.receiptReferenceKey(ref)) ?? -1;
    }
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
    const text = cite.text;
    return `${code(model.rangeLabel(cite))}${cite.commit ? " · " + code(cite.commit) : ""}${supports(cite.supports)}${text !== undefined ? `<details><summary>Source excerpt</summary>${renderDependencyCode(text, cite.path, cite.startLine)}</details>` : ""}`;
  });
  const receipts = f.receipts.map((r) => {
    const fields = facts([
      ["Server", r.server],
      ["Tool", r.tool],
      ["Outcome", r.outcome],
      ["SHA-256", r.originalPayloadSha256],
      [
        "Selected record",
        r.selection ? JSON.stringify(r.selection) : undefined,
      ],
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
    ["Target", p ? placeLabels[p.kind] : undefined],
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
  return (
    group("Target and dependency", fields) +
    group(
      "Service associations",
      f.unconfirmedServices
        ? para(
            "The proposed service mapping was not confirmed by this item’s evidence.",
          )
        : serviceRows(f),
    )
  );
}
function questions(f: model.Finding) {
  return group(
    "What would decide this",
    list((f.item.place?.unresolvedQuestions ?? []).map(prose)),
  );
}

function claimLabel(ref: PremiseRef) {
  return `${code(ref.id)} · r${ref.revision} · ${code(ref.hash)}`;
}
function checkClaims(f: model.Finding) {
  if (!f.claimDecisions) {
    const refs = [...(f.item.supportingClaims ?? [])];
    if (f.item.conclusionClaim) refs.unshift(f.item.conclusionClaim);
    return group("Claim references", list(refs.map(claimLabel)));
  }
  const entries = f.claimDecisions.map(
    ({ ref, reason }) =>
      (reason === undefined ? "Missing claim: " : "") +
      claimLabel(ref) +
      para(reason),
  );
  return group("Claim decisions", list(entries));
}
function captureRecords(a: model.ReportObservation) {
  const records = facts(model.captureFields(a));
  const labels = facts(Object.entries(a.labels ?? {}));
  const selectors = facts(model.searchSelectors(a));
  return `<details><summary>Capture details</summary>
    ${records}${group("Labels", labels)}${group("Search selectors", selectors)}
    </details>`;
}

function frameRecords(o: model.ReportObservation) {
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
  return entries.length
    ? `<details><summary>Captured frame metadata</summary>${list(entries)}</details>`
    : "";
}
export function findingAudit(finding: model.Finding) {
  const { item, capture } = finding;
  const handoff =
    finding.kind === "coverage" ? finding.item.handoff : undefined;
  const parts = [
    group("Full assessment", para(item.reason)),
    group("Independent review", para(finding.reviewReason)),
    questions(finding),
    handoff &&
      group(
        "Handoff",
        facts([
          ["Last verified", handoff.verified],
          ["Missing link", handoff.missing],
        ]),
      ),
    target(finding),
    capture && captureRecords(capture) + frameRecords(capture),
    originalEvidence(finding),
    checkClaims(finding),
  ];
  return audit("Reasoning and evidence", parts.join(""));
}
function limitations(
  repo: model.ExploitabilityAnalysis,
  findings: model.Finding[],
) {
  const grouped = new Map<string, Set<string>>();
  for (const value of repo.coverage?.limitations ?? []) {
    const split = value.indexOf(" Unresolved source locations:");
    const reason = split < 0 ? value : value.slice(0, split);
    const refs = grouped.get(reason) ?? new Set<string>();
    if (split !== -1) refs.add(value.slice(split).trim());
    grouped.set(reason, refs);
  }
  const byReason = Map.groupBy(findings, (f) => f.item.reason);
  const rows = [...grouped].map(([reason, refs]) => {
    const affected = (byReason.get(reason) ?? []).map(
      (f) => `<a href="#${f.id}">${esc(f.item.location ?? f.label)}</a>`,
    );
    return (
      prose(reason) +
      (affected.length ? `<p>Affected: ${affected.join(", ")}</p>` : "") +
      [...refs].map(para).join("")
    );
  });
  return (
    list(rows) ||
    para(
      "Check each finding for missing evidence. No other limitations were recorded.",
    )
  );
}
function searchRecords(
  repo: model.ExploitabilityAnalysis,
  dismissed: model.Finding[],
) {
  const searches = (repo.coverage?.searches ?? []).map(
    (s) =>
      `<strong>${esc(s.source)} / ${esc(s.tool)}</strong>` +
      facts([
        ["Scope", s.scope.join(", ")],
        ...model.searchMetadata(s),
        ["Details", s.details.join("; ")],
        ["References", s.evidenceReferences.join(" · ")],
      ]),
  );
  const ignored = dismissed.map((f) => {
    const c = f.kind === "coverage" ? f.item.classification : undefined;
    return `<details id="${f.id}"><summary>${esc(f.item.location ?? f.label)}</summary>${para(f.item.reason)}${para(c?.replaceAll("_", " "))}${findingAudit(f)}</details>`;
  });
  return (
    group("Assumptions", list((repo.coverage?.assumptions ?? []).map(prose))) +
    group(
      "Search records",
      list(searches) || para("No saved search records."),
    ) +
    group("Dismissed candidates", list(ignored))
  );
}
export function sectionAudit({
  analyses,
  observations,
  prepared,
}: model.Section) {
  if (!prepared) return "";
  const { findings, dismissed } = prepared;
  let limits = "",
    scope = "";
  if (observations.length) {
    const capture = model.captureCounts(observations);
    limits =
      para(
        "Each stack records one call path. An exclusion applies only to the captured frames. Missing stacks cannot rule out execution.",
      ) + list(capture.limits.map(prose));
    scope = facts([["Returned stacks", capture.observed]]);
  }
  for (const analysis of analyses) {
    scope += facts(model.blockMetadata(analysis));
    if (!analysis.coverage) continue;
    limits += limitations(
      analysis,
      findings.filter((f) => f.analyzer === analysis.analyzer),
    );
    scope +=
      facts([["Input digest", analysis.audit?.inputDigest]]) +
      searchRecords(
        analysis,
        dismissed.filter((f) => f.analyzer === analysis.analyzer),
      );
  }
  return (
    audit("Report limitations", limits) +
    audit("Investigation scope and search coverage", scope)
  );
}
