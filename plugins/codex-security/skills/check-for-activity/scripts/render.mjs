const html = (value) =>
  String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");

const titles = new Map([
  ["reached", "A flagged request reached the target handler"],
  ["blocked", "The edge blocked flagged traffic"],
  ["no_match", "No matches in scope on this build"],
  ["unknown", "Target activity is unresolved"],
]);

export const caseHeading =
  "<b>Codex Security &nbsp;/&nbsp; Activity review</b>";

function row(match, packageName) {
  const build = match.build;
  let status;
  switch (match.status) {
    case "reached":
      status = '<strong class="hit">Reached target</strong>';
      break;
    case "blocked":
      status = "Blocked at edge";
      break;
    case "excluded":
      status = match.affectedVersion ? "Other affected build" : "Other build";
      break;
    default:
      status = "Unresolved";
  }
  return `<tr>
    <th scope="row">${html(match.request)}<small>${html(match.time)}</small></th>
    <td>${status}${match.reason ? `<small>${html(match.reason)}</small>` : ""}</td>
    <td>${build ? `${html(build.asset)}<small>${html(packageName)} ${html(build.version)}</small>` : "Unattributed"}</td>
    <td>${html(match.refs.join(", "))}</td>
  </tr>`;
}

const styles = `
* { box-sizing:border-box }
body { margin:0; background:#eef2f1; color:#142f33; font:16px/1.55 system-ui,sans-serif; overflow-wrap:anywhere }
main { margin:32px auto; width:min(100% - 32px, 1050px); background:white; border:1px solid #ccd7d6; border-radius:18px; overflow:hidden }
header,section,nav { padding:24px clamp(18px,5vw,46px) }
header { color:white; background:#11373d }
.bar,nav { display:flex; gap:12px 24px; flex-wrap:wrap; align-items:center }
.bar { justify-content:space-between; border-bottom:1px solid #57757a; padding-bottom:16px }
.bar span { background:#d9f5e8; color:#124234; font-size:.86rem; font-weight:650; padding:3px 12px; border-radius:30px }
header p { color:#c3e3dd; margin:23px 0 8px }
h1 { margin:0; font-size:clamp(1.7rem,4vw,2.15rem); letter-spacing:-.025em; line-height:1.15 }
header strong { display:inline-block; margin-top:14px; color:#ffdb99 }
h2 { margin:0 0 10px; font-size:1.2rem; line-height:1.3 }
section,nav { border-top:1px solid #d5e1df }
p,dl,dd { margin:0 }
.action { background:#fbf5e9 }
.action h2,dt { color:#4b6468; text-transform:uppercase; font-weight:700; letter-spacing:.08em; font-size:.78rem }
.action h2,.hit { color:#844007 }
.action p { font-weight:600; font-size:1.08rem }
.grid { display:grid; grid-template-columns:1fr 1fr; gap:20px 50px }
.grid > div { min-width:0 }
dt { margin-top:11px }
code,small { font-size:.88rem }
small { display:block; color:#475f62; font-weight:400 }
table { border-collapse:collapse; width:100%; min-width:550px; text-align:left }
.scroll { overflow:auto }
th,td { padding:10px; vertical-align:top; border-bottom:1px solid #dae4e2 }
thead { font-size:.9rem; background:#edf4f3 }
a { color:#08615b; font-weight:650; text-underline-offset:3px }
:focus-visible { outline:3px solid #1d689e; outline-offset:3px }
@media(max-width:680px) { main { width:100%; margin:0; border:0; border-radius:0 } .grid { grid-template-columns:1fr } }
@media print { main { width:100%; margin:0; border:0 } header,header p,header strong { color:black; background:white } tr { break-inside:avoid } }
`;

export function render({
  evidence,
  action,
  verdict,
  review,
  patch,
  report,
  diffSha256,
  attestation,
}) {
  const preview =
    report &&
    typeof diffSha256 === "string" &&
    /^[a-f0-9]{64}$/.test(diffSha256);
  const { search, target, matches } = evidence;
  const { scope } = search;
  const sourceLabel =
    search.queryHash && search.job
      ? evidence.synthetic
        ? "Splunk job · Synthetic events"
        : "Splunk job"
      : evidence.synthetic
        ? "Simulated evidence"
        : "User-supplied evidence";
  const title =
    search.coverage === "not_checked"
      ? "Activity was not checked"
      : (titles.get(evidence.activity) ?? titles.get("unknown"));
  return `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>${html(evidence.cve)} · ${html(target.service)} · Activity review</title>
<style>${styles}</style>
</head><body><main>
<header>
  <div class="bar">${caseHeading}
    <span>${sourceLabel}</span></div>
  <p><b>${html(evidence.cve)}</b> &nbsp;·&nbsp; ${html(target.service)} / ${html(target.environment)}</p>
  <h1>${title}</h1>
  <strong>Exploit outcome unknown.</strong> Handler entry alone does not establish that the vulnerable operation ran.
</header>
<section class="action"><h2>Recommended action</h2><p>${html(action)}</p></section>
<section class="grid">
  <div><h2>Target build</h2>
    <p><b>${html(target.asset)}</b> · ${html(target.package)} ${html(target.version)}</p>
    <dl><dt>Commit</dt><dd><code>${html(target.revision)}</code></dd>
    <dt>Image digest</dt><dd><code>${html(target.digest)}</code></dd>
    <dt>Deployment interval</dt><dd>${html(target.from)} to ${html(target.until)} (exclusive)</dd></dl>
  </div>
  <div><h2>Search coverage</h2>
    <p><b>${search.coverage === "not_checked" ? "Not checked" : search.complete ? "Complete for scope" : "Partial"}</b> · ${html(scope.route)}</p>
    <dl><dt>Search window</dt><dd>${html(scope.earliest)} to ${html(scope.latestExclusive)} (exclusive)</dd>
    <dt>Sources with reported coverage</dt><dd>${html(search.sources.join(", ") || "None")}
    ${search.missing.length ? `<small>Missing coverage for ${html(search.missing.join(", "))}.</small>` : ""}</dd>
    ${search.deniedSources.length ? `<dt>Not checked (access denied)</dt><dd>${html(search.deniedSources.join(", "))}</dd>` : ""}
    ${
      search.rows
        ? `<dt>Distinct records returned / expected</dt>
    <dd>${["waf", "handler"]
      .map((source) => {
        const { observed, expected } = search.rows[source];
        return `${source === "waf" ? "WAF" : "Handler"} ${html(observed ?? "unread")} / ${html(expected ?? "unknown")}`;
      })
      .join(" &nbsp;·&nbsp; ")}</dd>`
        : ""
    }
    <dt>Detector and search job</dt><dd><code>${html(search.detector)}</code>
    <small>${html(search.job ?? "No job ID")} · ${html(search.status)}</small></dd></dl>
    ${search.warnings.map((w) => `<p>${html(w)}</p>`).join("")}
  </div>
</section>
<section><h2 id="requests">Visible flagged requests (${matches.length})</h2>
  ${
    matches.length
      ? `<div class="scroll" tabindex="0" role="region" aria-labelledby="requests">
  <table aria-labelledby="requests"><thead><tr><th>Request and edge time</th><th>Activity</th><th>Handler build</th><th>Record IDs</th></tr></thead>
  <tbody>${matches.map((m) => row(m, target.package)).join("")}</tbody></table></div>`
      : search.complete
        ? "<p>No flagged requests in the returned records.</p>"
        : "<p>Insufficient evidence to determine activity.</p>"
  }
</section>
<section><h2>Code assessment</h2>
  <dl><dt>Verdict</dt><dd>${html(verdict)}</dd><dt>Review</dt><dd>${html(review)}</dd>
  <dt>Patch</dt><dd>${html(patch)}</dd>
  ${
    preview && attestation
      ? `<dt>Finding ${html(attestation.finding)} reviewed by ${html(attestation.review.by)}</dt><dd>${html(attestation.review.evidence)}</dd>
  <dt>Fix verified by ${html(attestation.verification.by)}</dt><dd>${html(attestation.verification.evidence)}</dd>`
      : ""
  }
  ${preview ? `<dt>Patch SHA-256 at attachment</dt><dd><code>${html(diffSha256)}</code><small>Recheck the digest before using the file.</small></dd>` : ""}
  </dl>
</section>
<nav aria-label="Case files">
  <a href="evidence.json">Activity evidence</a>
  ${report ? '<a href="report.json">Code report</a>' : ""}
  ${preview ? '<a href="proposal.diff">Patch preview</a>' : ""}
</nav>
</main></body></html>`;
}
