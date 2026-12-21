import { primaryLocation } from "./contract-values";
import { leadReviewWarning } from "./report-leads";
import { findingSummary } from "./lead-citations.js";
import type { CoverageDocument, Finding, ScanManifest } from "./models";
import { locationLabel } from "./report-findings";
import { pathLabel } from "./report-format";
import { compareFindings, findingsNotice } from "./scan-report";

const styles = `
:root { color-scheme: light dark; --muted: #546170; --line: #8884; --accent: #08705d }
body { max-width: 56rem; margin: 0 auto; padding: clamp(1rem, 5vw, 4rem) 1rem;
  font: 1rem/1.55 system-ui, sans-serif; overflow-wrap: anywhere }
header { border-top: 3px solid var(--accent); padding-top: 1rem }
header b { color: var(--accent); font-size: .8rem; letter-spacing: .08em; text-transform: uppercase }
h1, h2 { line-height: 1.25; letter-spacing: -.025em; margin: .5rem 0 }
h2 { margin-top: 2rem; font-size: 1.35rem }
p { color: var(--muted); margin: .5rem 0 1rem }
aside { border-inline-start: .25rem solid #ca8a04; background: #f7b13314; padding: 1rem; margin-top: 1.5rem }
aside h2, aside ul { margin: 0; font-size: 1rem }
aside ul { padding-inline-start: 1.2rem }
li { margin-top: .4rem }
details { padding: 1rem 0; border-top: 1px solid var(--line) }
summary { cursor: pointer; font-weight: 600 }
summary::marker { color: var(--muted) }
summary code { display: block; font-weight: normal; color: var(--muted); margin-top: .25rem }
summary span { display: inline-block; padding: .1rem .4rem; margin-right: .3rem;
  border-radius: .3rem; color: white; background: #536070; text-transform: uppercase; font-size: .75rem }
.critical { background: #861842 } .high { background: #b42318 }
.medium { background: #914b09 } .low { background: #2156a5 }
dl { margin: 1rem 0 0 }
dt { font-weight: 600; color: var(--muted) }
dd { margin: 0 0 .75rem }
code, dd, li { white-space: pre-wrap }
@media (min-width: 42rem) { dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 0 1.5rem } }
@media (prefers-color-scheme: dark) { :root { --muted: #b6c4d2; --accent: #6cdbbc } }
@media print {
  :root { color-scheme: light; --muted: black; --accent: black }
  details::details-content { content-visibility: visible }
  summary span { color: black; border: 1px solid; background: none }
  summary, h2 { break-after: avoid }
}
`;

function escape(value: string) {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function paths(items: string[]) {
  return items.map((path) => pathLabel(path)).join(", ");
}

function fields(values: Record<string, string | undefined>) {
  const rows = Object.entries(values).map(([label, value]) =>
    value ? `<dt>${label}</dt><dd>${escape(value)}</dd>` : "",
  );
  return `<dl>${rows.join("")}</dl>`;
}

function findingDetails(finding: Finding, open: boolean) {
  const primary = primaryLocation(finding);
  const others = finding.locations.filter((row) => row !== primary);
  const level = escape(finding.severity.level);
  return `<details${open ? " open" : ""}>
<summary><span class="${level}">${level}</span> ${escape(finding.title)}
<code>${escape(locationLabel(primary))}</code></summary>
${fields({
  Summary: findingSummary(finding),
  Remediation: finding.remediation,
  Confidence: finding.confidence.level,
  "Other locations": others.map((row) => locationLabel(row)).join("\n"),
  "Finding ID": finding.findingId,
  "Occurrence ID": finding.occurrenceId,
})}
</details>`;
}

export function renderFindingsHtml(
  scan: ScanManifest["scan"],
  findings: Finding[],
  coverage: CoverageDocument,
  deferredCount?: number,
) {
  const { scope, target } = scan;
  const { baseRevision, headRevision, revision } = target;
  const range =
    baseRevision || headRevision
      ? `${baseRevision || "unknown"}...${headRevision || "unknown"}`
      : undefined;
  const version = range ?? revision;
  const title = escape(target.displayName + (version ? " · " + version : ""));
  const warnings = new Set(scope.limitations);
  const incomplete = leadReviewWarning(scan);
  if (incomplete) warnings.add(incomplete);
  for (const { pattern, reason } of coverage.explicitExclusions ?? [])
    warnings.add(`Excluded ${pathLabel(pattern)}: ${reason}`);
  if (deferredCount) warnings.add(`Deferred review items: ${deferredCount}`);
  if (!scan.coverageRef && !scan.reviewState && deferredCount !== 0)
    warnings.add("This saved scan omits details of deferred review.");
  for (const warning of scan.warnings ?? []) warnings.add(warning);
  const limitations = Array.from(
    warnings,
    (warning) => `<li>${escape(warning)}</li>`,
  );
  // Distinct review units can have identical paths and reasons.
  for (const { id, paths: files, reason, surfaceIds } of coverage.deferred ??
    []) {
    const context = [files && paths(files), surfaceIds?.join(", ")]
      .filter(Boolean)
      .join(" · ");
    limitations.push(
      `<li><code>${escape(id)}</code>${context ? " · " + escape(context) : ""}: ${escape(reason)}</li>`,
    );
  }
  const notice = findingsNotice(scan.status, findings.length);
  return Buffer.from(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>${title} — Codex Security findings</title><style>${styles}</style></head>
<body><main>
<header><b>Codex Security · Scan snapshot</b>
<h1>${title}</h1>
<p>${escape(scan.status)} · ${escape(scan.completedAt)} · <code>${escape(scan.id)}</code></p>
<details><summary>Scan scope</summary>${fields({
    Scope: scope.summary,
    "Scan mode": coverage.mode,
    "Target kind": target.kind,
    "Target ID": target.targetId,
    Revision: range ? revision : undefined,
    "Snapshot digest": target.snapshotDigest,
    "Included paths": paths(coverage.includePaths) || "none",
    "Excluded paths": paths(coverage.excludePaths) || "none",
    "Artifacts reviewed": scope.artifactsReviewed?.join(", "),
    "Scan context": scope.context,
    Validation: scope.validationMode,
  })}</details></header>
${limitations.length ? `<aside><h2>Review limitations</h2><ul>${limitations.join("")}</ul></aside>` : ""}
<h2>Saved findings (${findings.length})</h2>
<p>See current triage in the workbench.</p>
${notice ? `<p>${notice}</p>` : ""}
${findings
  .toSorted(compareFindings)
  .map((finding) => findingDetails(finding, findings.length === 1))
  .join("\n")}
</main></body></html>
`);
}
