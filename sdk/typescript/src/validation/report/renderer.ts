import { createHash } from "node:crypto";
import {
  advisoryFunctions,
  captureContext,
  counts,
  captureCounts,
  conditionLabels,
  findingLabels,
  findingState,
  prepareDependencyReport,
  placeScope,
  rangeLabel,
  sectionAdvisories,
  verdictOrder,
  type Advisory,
  type Finding,
  type Report,
  type Section,
} from "./model.js";
import { inspectPath, type PathFrame, type PathInspector } from "./path.js";
import {
  code,
  esc,
  findingAudit,
  para,
  prose,
  renderDependencyCode,
  safeLink,
  sectionAudit,
} from "./audit.js";
import { reportInteractions, reportStyles } from "./ui.js";

type State = keyof typeof labels;
type Entry = {
  id: string;
  state: State;
  file: string;
  name: string;
  scope: string;
  location?: string;
  finding?: Finding;
  path?: PathInspector;
};
type Group = { section: Section; sites: Entry[][] };

const labels = {
  ...findingLabels,
  blocked: "Blocked",
  pending: "Not started",
  empty: "No findings",
};

function status(state: State): string {
  return `<span class="status" data-verdict="${state}">${labels[state]}</span>`;
}
function basename(path: string): string {
  return path.split(/[\\/]/u).at(-1) || path;
}
function join(values: (string | undefined | null | false)[]) {
  return [...new Set(values.filter(Boolean))].join(" · ");
}
function scope(f: Finding) {
  if (f.capture) return join([f.capture.id, captureContext(f.capture)]);
  return join([
    ...(f.item.services ?? []).map((s) => s.name),
    ...placeScope(f),
  ]);
}
function label(f: Finding, path: PathInspector): string {
  if (f.kind === "use" && f.capture) {
    return (
      path.frames.find((frame) => frame.role === "call_site")?.label ??
      f.item.proof?.sink?.function ??
      path.destination?.label ??
      path.frames.find((frame) => frame.role === "lead")?.label ??
      path.frames.at(-1)?.label ??
      "Captured call"
    );
  }
  if (f.kind === "coverage") return f.item.location ?? labels.unresolved;
  return f.item.location || f.item.proof?.sink?.function || f.item.component;
}

function sites(section: Section, index: number): Entry[][] {
  if (section.firstParty) {
    const { id, title, result, evidence } = section.firstParty;
    return [
      [
        {
          id: "finding-" + index,
          state: result.verdict,
          name: title,
          file: id,
          scope: evidence[0] ? rangeLabel(evidence[0]) : "",
        },
      ],
    ];
  }
  const findings = section.prepared?.findings;
  if (!findings?.length) {
    const state = section.pending
      ? "pending"
      : section.blocked
        ? "blocked"
        : "empty";
    return [
      [
        {
          id: "empty-" + index,
          state,
          name: "",
          file: section.title,
          scope: "",
        },
      ],
    ];
  }
  const items = findings.map((finding): Entry => {
    const { anchor } = finding;
    const path = inspectPath(finding, section.target);
    const location = anchor ? anchor.path + ":" + anchor.line : undefined;
    const name = label(finding, path);
    return {
      id: finding.id,
      state: findingState(finding),
      file: location ? basename(location) : name,
      name,
      scope: scope(finding),
      location,
      finding,
      path,
    };
  });
  const fileGroups = Map.groupBy(items, (item) => item.file);
  for (const group of fileGroups.values()) {
    if (new Set(group.map((item) => item.location)).size > 1) {
      for (const item of group) if (item.location) item.file = item.location;
    }
  }
  // Each variant keeps its own verdict and URL. Only exact source locations
  // share a heading. Group order follows the highest-priority use at each site.
  return [...Map.groupBy(items, (entry) => entry.location ?? entry).values()];
}
function searchTerms(entry: Entry, section: Section) {
  const f = entry.finding;
  return [
    section.title,
    ...(section.firstParty?.evidence.map(rangeLabel) ?? []),
    entry.location,
    entry.scope,
    f?.item.location,
    ...(entry.path?.frames.map((frame) => frame.label) ?? []),
    f && f.kind !== "coverage" ? f.item.component : undefined,
  ]
    .filter(Boolean)
    .join(" ");
}
function queueGroup({ section, sites }: Group, multi: boolean) {
  const rows = sites
    .map((variants) => {
      const nested = variants.length > 1;
      const key = (v: Entry) => JSON.stringify([v.name, v.scope, v.state]);
      const repeats = Map.groupBy(variants, key);
      const links = variants
        .map((entry, i) => {
          const name = entry.name === entry.file ? "" : entry.name;
          const duplicate = repeats.get(key(entry))!.length > 1;
          const detail = join([
            entry.scope,
            duplicate ? "Assessment " + (i + 1) : undefined,
          ]);
          return `<a class="queue-item" data-entry="${entry.id}" data-verdict="${entry.state}" data-search-text="${esc(searchTerms(entry, section))}" href="#${entry.id}">
        <span class="queue-file${nested ? " sr-only" : ""}">${esc(entry.file)}</span>
        ${name ? `<span class="queue-name">${esc(name)}</span>` : ""}
        ${detail ? `<span class="queue-context">${esc(detail)}</span>` : ""}
        ${status(entry.state)}
      </a>`;
        })
        .join("");
      if (!nested) return links;
      const first = variants[0]!;
      return `<div class="site-group"><div class="site-group-title queue-file">${esc(first.file)}</div>${links}</div>`;
    })
    .join("");
  return `<div class="queue-group">${multi ? `<h3 class="queue-title">${esc(section.title)}</h3>` : ""}${rows}</div>`;
}
function rail(groups: Group[]): string {
  const items = groups.flatMap((group) => group.sites.flat());
  const otherStates = (
    ["unresolved", "blocked", "pending", "empty"] as const
  ).filter((s) => items.some((e) => e.state === s));
  const buttons = [...verdictOrder, ...otherStates]
    .map((s) => `<option value="${s}">${labels[s]}</option>`)
    .join("");
  const heading =
    items.length && items.every((e) => !e.finding)
      ? "Assessments"
      : "Call sites";
  const nav = groups
    .map((group) =>
      queueGroup(group, groups.length > 1 && !group.section.firstParty),
    )
    .join("");
  const tools =
    items.length > 1
      ? `<div class="rail-tools" data-js hidden>
      <input aria-label="Search report" type="search" data-search placeholder="Search files or functions" autocomplete="off">
      <select aria-label="Filter by verdict" data-verdict-filter><option value="">All verdicts</option>${buttons}</select>
    </div>`
      : "";
  return `<aside class="rail">
    <details class="rail-disclosure" open>
      <summary class="rail-toggle">${heading}</summary>
      <div class="rail-body">
        <div class="rail-heading"><h2>${heading}</h2><span class="count" data-count aria-label="Visible assessments" aria-live="polite">${items.length}</span></div>
        ${tools}
        <nav aria-label="${heading}">${nav}</nav>
        <p data-empty hidden>No matching assessments.</p>
      </div>
    </details>
  </aside>`;
}

function packages(details: Advisory[]) {
  const result = new Set<string>();
  const add = (name: string, fixes: string[], range?: string | null) => {
    const suffix = fixes.length
      ? " (fixed in " + fixes.map(esc).join(", ") + ")"
      : "";
    result.add(code(name) + (range ? " " + esc(range) : "") + suffix);
  };
  for (const advisory of details) {
    for (const affected of advisory.affected) {
      if (!affected.package) continue;
      const fixes = new Set<string>();
      for (const range of affected.ranges ?? []) {
        if (range.type === "GIT") continue;
        for (const event of range.events)
          if ("fixed" in event) fixes.add(event.fixed);
      }
      add(affected.package.ecosystem + ":" + affected.package.name, [...fixes]);
    }
    for (const v of advisory.vulnerabilities ?? []) {
      if (!v.package.name) continue;
      add(
        v.package.ecosystem + ":" + v.package.name,
        v.first_patched_version ? [v.first_patched_version] : [],
        v.vulnerable_version_range,
      );
    }
  }
  return [...result];
}

function advisoryDetails(details: Advisory[]) {
  const functions = advisoryFunctions(details).map(code);
  const sources = details.map(({ url, id }) => safeLink(url, id));
  const field = (name: string, values: string[]) =>
    values.length ? `<dt>${name}</dt><dd>${values.join("<br>")}</dd>` : "";
  const rows =
    field("Affected packages", packages(details)) +
    field("Vulnerable functions", functions) +
    field("Advisory sources", sources);
  const body = rows ? `<dl class="facts">${rows}</dl>` : "";
  return body
    ? `<details class="advisory-more"><summary>Advisory details</summary>${body}</details>`
    : "";
}

function checkout(target: Report["target"]) {
  if (!target) return '<p class="checkout">Checkout not recorded</p>';
  const sha = esc(target.sha);
  return `<div class="checkout"><span class="checkout-repo">Repository <code>${esc(target.repository)}</code></span><details class="checkout-commit"><summary>Analyzed commit <code title="${sha}">${sha.slice(0, 12)}</code></summary><code>${sha}</code></details></div>`;
}

function captureSummary({ observations, prepared }: Section) {
  if (!observations.length) return "";
  const findings = prepared?.findings.filter((f) => f.capture) ?? [];
  const { observed, limits } = captureCounts(observations);
  return para(join([observed, ...counts(findings).outcomes, ...limits]));
}

function advisoryHeader(report: Report, section: Section): string {
  const details = sectionAdvisories(section);
  const summary = details.find((d) => d.summary)?.summary;
  const overview =
    details.find((d) => d.overview)?.overview ?? report.description;
  const id = section.title;
  const title = summary || id;
  const eyebrow = join([
    report.subjectKind === "package" ? report.title : undefined,
    title !== id ? id : undefined,
  ]);
  return `<header class="advisory-head">
   ${eyebrow ? `<p class="eyebrow">${esc(eyebrow)}</p>` : ""}
   <h1>${prose(title)}</h1>
   ${overview && overview !== title ? `<p class="overview">${prose(overview)}</p>` : ""}
   ${advisoryDetails(details)}
   ${captureSummary(section)}
   ${section.result ? `<section class="aggregate-result"><h2>Overall result ${status(section.result.verdict)}</h2>${para(section.result.reason)}${section.result.questions.length ? `<h3>Open questions</h3><ul>${section.result.questions.map((question) => `<li>${prose(question)}</li>`).join("")}</ul>` : ""}<p>${section.result.review.status === "approved" ? "Independently reviewed" : "Not independently reviewed"}${section.result.review.reason ? " · " + prose(section.result.review.reason) : ""}</p>${section.resultFindingIds?.length ? `<p>Supporting findings: ${section.resultFindingIds.map((id, i) => `<a href="#${esc(id)}">${i + 1}</a>`).join(", ")}</p>` : ""}</section>` : ""}
   ${section.analyses?.length ? `<p>${section.analyses.map((a) => `${a.analyzer === "repository" ? "Repository" : "Stacks"} analyzer · ${esc(a.status)}${a.reason ? " · " + prose(a.reason) : ""}`).join("<br>")}</p>` : ""}
   ${section.blocked ? `<p><strong>${section.pending ? "Not started" : "Investigation blocked"}</strong> · ${prose(section.blocked.reason)}</p>` : ""}
 </header>`;
}

const roles = {
  source: "Source",
  call: "Call",
  sink: "Sink",
  lead: "Name-only lead",
  call_site: "Call site",
  gap: "Gap",
};
const line = (path: string, n?: number) =>
  path + (n !== undefined ? ":" + n : "");
// A second frame may refer to a different line in the same excerpt. Stop
// at gaps. A shared filename alone cannot establish a call path.
function relatedLines(frames: PathFrame[], index: number) {
  const active = frames[index]!;
  const code = active.code!.excerpt;
  const lines = new Set<number>();
  for (const direction of [-1, 1]) {
    for (
      let i = index + direction;
      i >= 0 && i < frames.length;
      i += direction
    ) {
      const next = frames[i]!;
      const other = next.code?.excerpt;
      if (
        frames[direction > 0 ? i : i + 1]!.omittedBefore ||
        !other ||
        other.path !== code.path ||
        other.commit !== code.commit ||
        other.startLine !== code.startLine ||
        other.text !== code.text
      )
        break;
      if (next.line !== undefined) lines.add(next.line);
    }
  }
  return lines;
}
function frameContents(path: PathInspector, index: number, id: string) {
  const frame = path.frames[index]!;
  const { line: n, argument } = frame;
  const code = frame.code?.excerpt;
  if (!code)
    return `<p class="unavailable">${esc(frame.unavailable || "No matching source excerpt in this report.")}</p>`;
  const listing = renderDependencyCode(
    code.text,
    code.path,
    code.startLine,
    n ? new Set([n]) : undefined,
    n && argument ? { line: n, expression: argument } : undefined,
    index < path.frames.findLastIndex((f) => f.role !== "gap"),
    relatedLines(path.frames, index),
  );
  const position = esc(line(code.path, n));
  const citation = `<a href="#${id}-source-${code.citationIndex + 1}">${position}</a>`;
  return `<div class="code-meta">${citation}${code.commit ? `<span title="${esc(code.commit)}">${esc(code.commit.slice(0, 10))}</span>` : ""}</div>${listing}`;
}
function frameRow(path: PathInspector, index: number, id: string) {
  const frame = path.frames[index]!;
  if (frame.role === "gap") return `<p class="gap">${prose(frame.label)}</p>`;
  const pathName = frame.code?.excerpt.path || frame.path;
  const location = pathName ? line(basename(pathName), frame.line) : "";
  const omitted = frame.omittedBefore;
  const before = omitted
    ? `<p class="gap">${omitted} ${omitted === 1 ? "frame" : "frames"} omitted from this report</p>`
    : "";
  return `${before}<details class="frame" id="${id}-frame-${index}" data-frame="${index}" data-role="${frame.role}"${index === path.initialIndex ? " open" : ""}>
   <summary${frame.rawIndex === undefined ? "" : ` id="${id}-raw-${frame.rawIndex}"`}><span class="frame-role">${roles[frame.role]}</span><span class="frame-name">${esc(frame.label)}</span><span class="frame-location" title="${esc(pathName || "")}">${esc(join([location, frame.rawIndex !== undefined && "Frame " + frame.rawIndex]))}</span></summary>
   <div class="frame-body">${frameContents(path, index, id)}</div></details>`;
}
function inspector(path: PathInspector, id: string) {
  if (!path.frames.length && !path.notes.length) return "";
  const frames = path.frames.filter((f) => f.role !== "gap");
  const description =
    path.basis === "captured" ? "Observed stack" : "Source review";
  const heading =
    frames.length === 1 && frames[0]?.role === "call_site"
      ? "Call site"
      : "Call path";
  const { destination } = path;
  const tools =
    frames.length > 1
      ? `<div class="inspector-tools" data-js hidden>
   ${destination ? '<button type="button" data-jump="' + path.frames.indexOf(destination) + '">Jump to ' + roles[destination.role].toLowerCase() + "</button>" : ""}
   <button type="button" data-prev aria-label="Previous frame" title="Previous frame">←</button>
   <span data-position aria-live="polite"></span>
   <button type="button" data-next aria-label="Next frame" title="Next frame">→</button>
   <button type="button" data-expand aria-pressed="false">Expand all</button>
   <button type="button" data-focus aria-pressed="false">Focus</button></div>`
      : "";
  return `<section class="inspector" data-inspector aria-label="${description}">
   <div class="inspector-head"><div><p class="eyebrow">${description}</p><h3>${heading}</h3></div>${tools}</div>
   ${path.frames.map((_, i) => frameRow(path, i, id)).join("")}
   ${path.notes.length ? `<p class="inspector-notes">${esc(path.notes.join(" "))}</p>` : ""}</section>`;
}
function conditions(f: Finding) {
  const conditions =
    f.kind === "coverage" ? [] : f.item.proof?.conditions || [];
  if (!conditions.length) return "";
  return `<section class="conditions"><h3>Advisory conditions</h3>
   <ul class="condition-list">${conditions
     .map((c) => {
       const refs = c.citations.map((ref) => {
         const indices = f.item.evidence.flatMap((cite, i) =>
           cite.path === ref.path &&
           cite.startLine <= ref.line &&
           ref.line <= cite.endLine
             ? [i]
             : [],
         );
         const label = esc(line(basename(ref.path), ref.line));
         if (
           !indices.length ||
           new Set(indices.map((i) => f.item.evidence[i]!.commit)).size !== 1
         )
           return label;
         return `<a href="#${f.id}-source-${indices[0]! + 1}" title="${esc(ref.path)}">${label}</a>`;
       });
       return `<li data-condition="${c.status}"><span class="condition-state">${conditionLabels[c.status]}</span><div><strong>${prose(c.label)}</strong><p>${prose(c.explanation)}</p>${refs.length ? `<p class="condition-refs">${refs.join(" · ")}</p>` : ""}</div></li>`;
     })
     .join("")}</ul></section>`;
}
function decision(f: Finding) {
  // Prefer a recorded deciding question over the full stack narrative, which remains in the evidence.
  if (f.capture && f.kind === "use" && f.item.verdict === "unknown") {
    const q = f.item.place.unresolvedQuestions[0];
    if (q) return `<strong>Open question</strong> ${prose(q)}`;
  }
  return prose(f.item.reason);
}
// Repository evidence can identify the caller even when the profile has no
// build binding for that frame. Display it independently of the captured path.
function citedCaller(path: PathInspector) {
  if (!path.caller || path.caller.frame) return "";
  const { site, cite } = path.caller;
  const excerpt = cite.text;
  if (excerpt === undefined) return "";
  return `<section class="inspector"><div class="inspector-head"><div><p class="eyebrow">Repository evidence</p><h3>Cited call site</h3></div></div>
  <div class="frame-body"><div class="code-meta">${esc(line(site.path, site.line))}</div>${renderDependencyCode(excerpt, site.path, cite.startLine, new Set([site.line]))}</div>
  <p class="inspector-notes">The capture does not link this source line to a specific frame.</p></section>`;
}
function evidencePreview(f: Finding) {
  for (const c of f.item.evidence) {
    const excerpt = c.text;
    if (excerpt === undefined) continue;
    return `<section class="inspector"><div class="inspector-head"><h3>Cited evidence</h3></div>
     <div class="frame-body"><div class="code-meta">${esc(line(c.path, c.startLine))}</div>${renderDependencyCode(excerpt, c.path, c.startLine)}</div></section>`;
  }
  return "";
}
function content(section: Section, e: Entry) {
  if (section.firstParty) {
    const { coverage, evidence } = section.firstParty;
    const list = (title: string, items: string[]) =>
      items.length
        ? `<h2>${title}</h2><ul>${items.map((item) => `<li>${item}</li>`).join("")}</ul>`
        : "";
    return (
      list("Coverage", coverage.map(prose)) +
      list(
        "Evidence",
        evidence.map(
          (cite) => code(rangeLabel(cite)) + " — " + prose(cite.reason),
        ),
      )
    );
  }
  const f = e.finding;
  if (!f) {
    if (section.pending) return "<h2>Investigation pending</h2>";
    if (section.blocked) {
      const b = section.blocked;
      return `<h2>Investigation blocked</h2>${para(b.reason)}`;
    }
    return `<h2>No findings</h2><p>${section.observations.length ? "No stacks from this capture were assessed." : "No dependency use was reviewed."}</p>`;
  }
  const path = e.path!;
  const source = path.frames.find((fr) => fr.role === "source");
  const sink = path.destination;
  const title =
    source && sink ? source.label + " → " + sink.label : e.name || e.file;
  const component =
    f.kind !== "coverage" && f.item.component
      ? f.item.component + (f.item.version ? " " + f.item.version : "")
      : "";
  const context = join([
    f.analyzer === "stacks" ? "Stacks analyzer" : "Repository analyzer",
    component,
    e.scope,
  ]);
  const deciding = f.item.place?.unresolvedQuestions[0];
  return `<header class="finding-head">
       <div class="finding-line"><h2>${esc(title)}</h2>${status(e.state)}</div>
       ${context ? `<p class="finding-scope">${esc(context)}</p>` : ""}
       <p class="decision">${decision(f)}</p>
     </header>
     ${citedCaller(path)}
     ${inspector(path, e.id) || evidencePreview(f)}
     ${conditions(f)}
     ${deciding && deciding !== f.item.reason ? `<div class="deciding-check"><h3>What would decide this</h3><p>${prose(deciding)}</p></div>` : ""}
     ${findingAudit(f)}`;
}

function renderPreparedDependencyReport(report: Report): string {
  const groups = report.sections.map((section, i) => ({
    section,
    sites: sites(section, i + 1),
  }));
  const pages = groups
    .map(({ section, sites }, i) => {
      const articles = sites
        .flat()
        .map(
          (e) =>
            `<article class="finding" data-finding id="${e.id}" data-verdict="${e.state}">${content(section, e)}</article>`,
        );
      return `<section class="advisory" data-section id="check-${i + 1}">
  ${advisoryHeader(report, section)}
  ${articles.join("")}
  ${sectionAudit(section)}</section>`;
    })
    .join("");
  const hash = createHash("sha256").update(reportInteractions).digest("base64");
  const policy = `default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${hash}'; base-uri 'none'; form-action 'none'`;
  const empty = `${advisoryHeader(report, { title: report.title, analyses: [], observations: [] })}${report.status === "blocked" ? `<p><strong>Investigation blocked</strong> · ${prose(report.reason ?? "No vulnerability could be assessed.")}</p>` : "<p>No vulnerabilities were recorded.</p>"}`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${policy}"><meta name="referrer" content="no-referrer">
<title>${esc(report.title)} · Validation report</title><style>${reportStyles}</style></head>
<body><header class="masthead"><span class="brand">Codex Security</span><span class="product">Validation report</span>${checkout(report.target)}</header>
<div class="workspace">${rail(groups)}
  <main class="reader"><p data-no-results hidden>No findings match these filters.</p>${pages || empty}</main>
</div><script>${reportInteractions}</script></body></html>\n`;
}
export function renderDependencyReport(value: unknown) {
  return renderPreparedDependencyReport(prepareDependencyReport(value));
}
