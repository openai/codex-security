import { createHash } from "node:crypto";
import * as model from "./model.js";
import { inspectPath, type PathInspector } from "./path.js";
import { containsLine } from "../source-identity.js";
import * as audit from "./audit.js";
import { code, esc, group, list, para, prose } from "./audit.js";
import { reportInteractions, reportStyles } from "./ui.js";

const labels = {
  ...model.findingLabels,
  blocked: "Blocked",
  pending: "Not started",
  empty: "No findings",
};
const join = (values: (string | undefined | null)[]) =>
  values.filter(Boolean).join(" · ");

function indexLink(
  id: string,
  state: keyof typeof labels,
  title: string,
  terms: string[] = [],
) {
  return `<a href="#${id}" data-entry="${id}" data-verdict="${state}" data-search-text="${esc(terms.join(" "))}">${esc(title)} — <strong>${labels[state]}</strong></a>`;
}

function navigation(rows: string[]) {
  const options = Object.entries(labels).map(
    ([value, label]) => `<option value="${value}">${label}</option>`,
  );
  const tools =
    rows.length > 1
      ? `<div hidden data-tools>
    <label>Search index <input type="search" data-search></label>
    <label>Verdict <select data-verdict-filter><option value="">All verdicts</option>${options.join("")}</select></label>
    <output></output></div>`
      : "";
  return `<nav aria-label="Report index"><details><summary>Report index · ${rows.length}</summary>
    <div id="index">${tools}${list(rows)}</div></details></nav>`;
}

function packages(details: model.Advisory[]) {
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

function advisoryDetails(details: model.Advisory[]) {
  if (!details.length) return "";
  const sources = details.map((a) => audit.safeLink(a.url, a.id));
  return `<details><summary>Advisory details</summary>
    ${group("Affected packages", list(packages(details)))}
    ${group("Vulnerable functions", list(model.advisoryFunctions(details).map(code)))}
    ${group("Advisory sources", list(sources))}</details>`;
}

function outcome(section: model.Section, resultId: string) {
  const { result, resultFindingIds, incomplete } = section;
  if (incomplete)
    return `<p id="${resultId}"><strong>${incomplete.heading}</strong> · ${prose(incomplete.reason)}</p>`;
  if (!result) return "";
  const links = resultFindingIds?.map(
    (id) => `<a href="#${id}">${findingNumber(id)}</a>`,
  );
  return `<section class="aggregate-result" id="${resultId}">
    <h3>Overall result — ${labels[result.verdict]}</h3>${para(result.reason)}
    ${result.questions.length ? "<h4>Open questions</h4>" + list(result.questions.map(prose)) : ""}
    <p>${result.review.status === "approved" ? "Independently reviewed" : "Not independently reviewed"}${result.review.reason ? " · " + prose(result.review.reason) : ""}</p>
    ${links?.length ? "<p>Supporting findings: " + links.join(", ") + "</p>" : ""}
  </section>`;
}

function findingNumber(id: string) {
  const [kind, , number] = id.split("-");
  return (kind === "coverage" ? "Candidate " : "Finding ") + number;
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
function callPath(
  { basis, frames, destination, initialIndex, notes, caller }: PathInspector,
  id: string,
) {
  if (!frames.length && !notes.length) return "";
  // The path inspector reuses the exact citation for adjacent steps.
  let lines = new Set<number>();
  const related = frames.map(({ code, line, omittedBefore }, i) => {
    if (omittedBefore || code?.excerpt !== frames[i - 1]?.code?.excerpt)
      lines = new Set();
    if (line !== undefined) lines.add(line);
    return lines;
  });
  const rows = frames.map((frame, i) => {
    if (frame.role === "gap") return para("Gap · " + frame.label);
    const { rawIndex, omittedBefore, line: n } = frame;
    const excerpt = frame.code?.excerpt;
    const path = excerpt?.path ?? frame.path;
    const location = path ? line(path, n) : n && "Line " + n;
    const raw = rawIndex === undefined ? "" : `Frame ${rawIndex} · `;
    const before = omittedBefore
      ? para(
          model.quantity(omittedBefore, "frame") + " omitted from this report",
        )
      : "";
    const body = excerpt
      ? `<a href="#${id}-source-${excerpt.citationIndex + 1}">Source reference ${excerpt.citationIndex + 1}</a>` +
        audit.renderDependencyCode(
          excerpt.text,
          excerpt.startLine,
          n,
          frame.argument,
          related[i],
        )
      : para(frame.unavailable ?? "No matching source excerpt in this report.");
    const content =
      rawIndex === undefined
        ? body
        : `<div id="${id}-raw-${rawIndex}">${body}</div>`;
    return `${before}<details class="frame" data-role="${frame.role}"${i === initialIndex ? " open" : ""}>
      <summary>${raw}${roles[frame.role]} · ${code(frame.label)} ${location ? code(location) : ""}</summary>
      <div id="${id}-frame-${i}">${content}</div></details>`;
  });
  let jump = "";
  if (destination && frames.length > 1) {
    const target =
      destination.rawIndex === undefined
        ? "frame-" + frames.indexOf(destination)
        : "raw-" + destination.rawIndex;
    jump = `<a href="#${id}-${target}">Jump to ${roles[destination.role].toLowerCase()}</a>`;
  }
  const separate =
    caller && !caller.frame && caller.cite.text !== undefined
      ? `<h4>Cited call site · ${code(line(caller.site.path, caller.site.line))}</h4>
       ${audit.renderDependencyCode(caller.cite.text, caller.cite.startLine, caller.site.line)}
       <p>The capture does not link this source line to a specific frame.</p>`
      : "";
  return `<h4>${basis === "captured" ? "Captured stack · caller first" : "Source review"}</h4>
    ${jump}${rows.join("")}${list(notes.map(prose))}${separate}`;
}

function conditions(f: model.Finding) {
  const conditions =
    f.kind === "coverage" ? [] : f.item.proof?.conditions || [];
  if (!conditions.length) return "";
  const evidence = f.item.evidence;
  const byPath = Map.groupBy(evidence.keys(), (i) => evidence[i]!.path);
  const rows = conditions.map((c) => {
    const refs = c.citations.map(({ path, line: n }) => {
      const matches = (byPath.get(path) ?? []).filter((i) =>
        containsLine(evidence[i]!, path, n),
      );
      const label = esc(line(path, n));
      if (
        !matches.length ||
        new Set(matches.map((i) => evidence[i]!.commit)).size !== 1
      )
        return label;
      return `<a href="#${f.id}-source-${matches[0]! + 1}" title="${esc(path)}">${label}</a>`;
    });
    return `<strong data-condition="${c.status}">${model.conditionLabels[c.status]} · ${prose(c.label)}</strong>
        ${para(c.explanation)}${refs.join(" · ")}`;
  });
  return group("Advisory conditions", list(rows));
}

function sectionBody(section: model.Section, i: number, index: string[]) {
  const id = "check-" + (i + 1);
  const resultId = id + "-result";
  const resultHtml = outcome(section, resultId);
  const { firstParty, prepared, title, observations } = section;
  if (firstParty) {
    const { result, evidence, coverage } = firstParty;
    const key = "finding-" + (i + 1);
    index.push(
      indexLink(key, result.verdict, title, evidence.map(model.rangeLabel)),
    );
    return `<h2 id="${key}">${esc(title)}</h2>${resultHtml}
      <h3>Coverage</h3>${list(coverage.map(prose))}
      <h3>Evidence</h3>${list(evidence.map((c) => code(model.rangeLabel(c)) + " — " + prose(c.reason)))}`;
  }
  const { findings } = prepared;
  const emptyId = "empty-" + (i + 1);
  if (!findings.length)
    index.push(
      indexLink(emptyId, section.incomplete?.status ?? "empty", title),
    );
  const { reviewed, unresolved, outcomes } = model.counts(findings);
  const capture = model.captureCounts(observations);
  const summary = join([
    reviewed,
    unresolved,
    ...outcomes,
    observations.length ? capture.observed : undefined,
    ...capture.limits,
  ]);
  // Keep variants of one exact call site together in verdict priority order.
  const sites = Map.groupBy(findings, (f) =>
    f.anchor ? line(f.anchor.path, f.anchor.line) : f,
  );
  const articles = [...sites.values()].flat().map((f) => {
    const path = inspectPath(f, section.target);
    const state = model.findingState(f);
    const site = f.anchor && line(f.anchor.path, f.anchor.line);
    const scope = f.capture
      ? [f.capture.id, model.captureContext(f.capture)]
      : [...(f.item.services ?? []).map((s) => s.name), ...model.placeScope(f)];
    const component =
      f.kind === "use"
        ? [f.item.component, f.item.version].filter(Boolean).join(" ")
        : "";
    const label = findingNumber(f.id) + " · " + f.label;
    const name = join([title, site, label, ...scope]);
    index.push(
      indexLink(f.id, state, name, [
        component,
        ...path.frames.map((frame) => frame.label),
      ]),
    );
    return `<article id="${f.id}">
      <h3>${esc(label)} — ${labels[state]}</h3>
      <p>${esc(join([f.analyzer === "stacks" ? "Stacks analyzer" : "Repository analyzer", site, component, ...scope]))}</p>
      ${audit.decision(f)}${callPath(path, f.id)}${conditions(f)}${audit.findingAudit(f)}
      <p class="back"><a href="#index">Back to index</a> · <a href="#${resultId}">${section.incomplete?.heading ?? "Overall result"}</a></p>
    </article>`;
  });
  const details = model.sectionAdvisories(section);
  const heading = details[0]?.summary || title;
  const empty = observations.length
    ? "No stacks from this capture were assessed."
    : "No dependency use was reviewed.";
  return `<h2${findings.length ? "" : ` id="${emptyId}"`}>${prose(heading === title ? title : title + " · " + heading)}</h2>
    ${details.map((a) => (a.summary !== heading ? para(a.summary) : "") + para(a.overview)).join("")}
    ${advisoryDetails(details)}${resultHtml}
    ${section.analyses.map((a) => para(join([a.analyzer === "repository" ? "Repository analyzer" : "Stacks analyzer", a.status, a.reason]))).join("")}
    ${findings.length || observations.length ? para(summary) : ""}
    <a href="#${id}-scope">Limitations and search coverage</a>
    ${articles.join("") || (section.incomplete ? "" : "<h3>No findings</h3>" + para(empty))}
    <h3 id="${id}-scope">Investigation scope</h3>${audit.sectionAudit(section)}`;
}

const hash = createHash("sha256").update(reportInteractions).digest("base64");
const policy = `default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${hash}'; base-uri 'none'; form-action 'none'`;
const htmlReportHeader = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${policy}"><meta name="referrer" content="no-referrer">`;

export function renderDependencyReport(value: unknown): string {
  const report = model.prepareDependencyReport(value);
  const { title, target, sections } = report;
  const index: string[] = [];
  const pages = sections.map(
    (section, i) => `<section class="advisory" id="check-${i + 1}">
    ${sectionBody(section, i, index)}
    <p class="back"><a href="#index">Back to index</a></p>
  </section>`,
  );
  return `${htmlReportHeader}
<title>${esc(title)} · Validation report</title><style>${reportStyles}</style></head>
<body><header class="masthead">Codex Security · Validation report
<h1>${esc(title)}</h1>${para(report.description)}
<p>${target ? "Repository " + code(target.repository) + " · Analyzed commit " + code(target.sha) : "Checkout not recorded"}</p>
${report.status === "blocked" ? "<strong>Investigation blocked</strong>" + para(report.reason) : ""}
</header>
${index.length ? navigation(index) : ""}
<main id="results">${pages.join("") || (report.status === "blocked" ? "" : "<p>No vulnerabilities were recorded.</p>")}</main>
<script>${reportInteractions}</script></body></html>\n`;
}
