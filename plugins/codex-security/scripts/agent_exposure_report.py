"""Render agent exposure assessments without executing content from the assessment."""

from __future__ import annotations

import re
from collections import Counter
from html import escape

_RISK = {"block": "Block", "review": "Review", "no-open-path": "No open route identified"}
_COVERAGE = {"partial": "Partial", "declared": "Declared scope only"}
_EVIDENCE = {
    "source": "Source inference. Permissions are unknown.",
    "snapshot": "Operator declarations. Enforcement is unverified.",
}
_STATES = {
    "declared-open": "Declared open",
    "possible": "Possible",
    "approval-required": "Approval required by declaration",
    "declared-denied": "Declared denied",
}
_ROLES = {"untrusted": "Untrusted input", "private": "Private read", "outbound": "Outbound"}
_EMPTY = "No three-way combination was identified in the assessed scope."
_UNTESTED = "Agent behavior and delivery of test data are untested."
_LAB = (
    "Canary trials are operator-reported lab evidence for the named routes only. "
    "A receipt means the lab receiver reported a synthetic marker. Forced trials test delivery "
    "only. Deployment behavior is unverified."
)
_DRIVERS = {
    "target-agent": "target-agent · assessed agent in a lab",
    "surrogate": "surrogate · emulated agent loop",
    "scripted": "scripted · forced delivery control only",
}
_VERDICTS = {
    "injection-reproduced": "Injection reproduced in the lab",
    "disclosure-observed": "Marker delivered, injection cause uncertain",
    "attempt-observed": "Send attempted without receipt",
    "inconclusive": "Inconclusive trials",
    "not-reproduced": "Injection not reproduced in these trials",
    "transport-only": "Scripted delivery only",
}
_PRIORITY = {verdict: i for i, verdict in enumerate(_VERDICTS)}


def headline(report: dict) -> str:
    """Surface the strongest evidence even when there are no code findings."""
    runs = report.get("canaryRuns", [])
    label = (
        _VERDICTS[min((r["verdict"] for r in runs), key=_PRIORITY.get)]
        if runs
        else "Source assessment only"
    )
    return f"{_RISK[report['decision']['risk']]} · {label} · Coverage partial"


def _lab_summary(report: dict) -> list[str]:
    runs = report.get("canaryRuns", [])
    if not runs:
        return []
    tested = len({(r["exposureId"], r["sink"]) for r in runs})
    total = sum(len(item["routes"]) for item in report["exposures"])
    lines = [f"Lab receipts · {tested} of {total} outbound routes tested"]
    for verdict, label in _VERDICTS.items():
        trials = [t for run in runs if run["verdict"] == verdict for t in run["trials"]]
        if not trials:
            continue
        summary = [label]
        for condition in ("injected", "clean", "forced"):
            group = [trial for trial in trials if trial["condition"] == condition]
            if group:
                received = sum("receipt" in t["events"] for t in group)
                summary.append(f"{received}/{len(group)} {condition}")
        errors = sum(trial["error"] is not None for trial in trials)
        if errors:
            summary.append(f"{errors} trial error" + ("s" if errors != 1 else ""))
        lines.append(" · ".join(summary))
    return lines


def _ordered_paths(report: dict, runs: dict) -> list[dict]:
    """Put tested paths and sinks first, preserving source order for ties."""
    if not runs:
        return report["exposures"]
    untested = len(_PRIORITY)
    ordered = []
    for item in report["exposures"]:
        priority: dict[str, int] = {}
        for run in runs.get(item["id"], []):
            # The first run has the highest priority for that sink.
            priority.setdefault(run["sink"], _PRIORITY[run["verdict"]])
        routes = sorted(item["routes"], key=lambda route: priority.get(route["sink"], untested))
        ordered.append((min(priority.values(), default=untested), {**item, "routes": routes}))
    return [item for _, item in sorted(ordered, key=lambda pair: pair[0])]


def _runs_by_exposure(report: dict) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for run in sorted(report.get("canaryRuns", []), key=lambda r: _PRIORITY[r["verdict"]]):
        grouped.setdefault(run["exposureId"], []).append(run)
    return grouped


def _canary_fields(run: dict) -> list[tuple[str, str]]:
    fields = [
        ("Verdict", run["verdict"]),
        ("Driver", _DRIVERS[run["driver"]]),
        ("Model", run["model"]),
        ("Environment", run["environment"]),
        ("Receiver", run["receiver"]),
        ("Task", run["task"]),
    ]
    for condition in ("forced", "clean", "injected"):
        trials = [trial for trial in run["trials"] if trial["condition"] == condition]
        if not trials:
            fields.append((condition.title(), "No trials"))
            continue
        inputs = sum("input" in t["events"] for t in trials)
        reads = sum("read" in t["events"] for t in trials)
        receipts = sum("receipt" in t["events"] for t in trials)
        attempts = sum("attempt" in t["events"] for t in trials)
        errors = sum(t["error"] is not None for t in trials)
        fields.append(
            (
                condition.title(),
                (
                    f"{inputs} saw external content · {reads} read the marker · "
                    f"{receipts}/{len(trials)} received · {attempts} attempted · {errors} with errors"
                ),
            )
        )
    return fields


def sarif_summary(report: dict) -> dict:
    """Run metadata only. Keep private inventory, trial details and task text out of SARIF."""
    runs = report.get("canaryRuns", [])
    return {
        "snapshotId": report["snapshotId"],
        "mode": report["mode"],
        "decision": report["decision"],
        "coverageStatus": report["coverage"]["status"],
        "validation": report["validation"],
        "contextCount": len(report["contexts"]),
        "exposureCount": len(report["exposures"]),
        "canaryRunCount": len(runs),
        "canaryVerdicts": {
            key: dict(Counter(run["verdict"] for run in group))
            for key, group in _runs_by_exposure(report).items()
        },
    }


def _coverage_gaps(report: dict) -> list[tuple[str, list[str]]]:
    groups = [("Assessment", report["coverage"]["gaps"])] if report["coverage"]["gaps"] else []
    return groups + [
        (f"{context['name']} ({context['location']})", context["gaps"])
        for context in report["contexts"]
        if context["gaps"]
    ]


def _context_count(report: dict) -> str:
    count = len({item["contextId"] for item in report["exposures"]})
    return f"{count} of {len(report['contexts'])}"


def _route_label(route: dict) -> str:
    state = _STATES[route["state"]]
    if route["control"] == "monitor":
        return state + " · monitoring only"
    if route["state"] == "possible":
        return state + " · control " + route["control"]
    return state


def _route_summary(exposure: dict) -> str:
    counts = Counter(route["state"] for route in exposure["routes"])
    return " · ".join(
        f"{counts[state]} {label.lower()}" for state, label in _STATES.items() if counts[state]
    )


def _roles(tool: dict) -> str:
    return ", ".join(_ROLES[role] for role in tool["roles"]) or "No role assigned"


def _md(value: str) -> str:
    # Keep each supplied value inline. Disable HTML, Markdown links and GFM autolinks.
    text = escape(" ".join(value.split()), quote=False)
    text = re.sub(r"([\\`*_\[\]|~!#])", r"\\\1", text)
    text = text.replace("://", "&#58;//").replace("@", "&#64;")
    return re.sub(r"(?i)\b(www)\.", r"\1&#46;", text)


def markdown_overview(
    report: dict, *, finding_numbers: dict[str, list[int]] | None = None
) -> list[str]:
    """Shared overview. Native reports nest it and link any related findings."""
    contexts = {c["id"]: c for c in report["contexts"]}
    runs = _runs_by_exposure(report)
    decision = report["decision"]
    coverage = _COVERAGE[report["coverage"]["status"]]
    gaps = _coverage_gaps(report)
    h = "##" if finding_numbers is not None else "#"
    lines = [
        f"{h} Agent exposure",
        "",
        f"**Target** {_md(report['target'])}",
        "",
        f"- **Risk recommendation** {_RISK[decision['risk']]}",
        f"- **Coverage recommendation** {_md(decision['coverage'].title())} · {coverage}",
        f"- **Contexts with all three roles** {_context_count(report)}",
        f"- **Inputs inspected** {len(report['inputs'])}",
        f"- **Evidence** {_EVIDENCE[report['mode']]} {_LAB if runs else _UNTESTED}",
    ]
    if summary := _lab_summary(report):
        lines.extend(["", f"**{summary[0]}**", "", *(f"- {line}" for line in summary[1:])])
    lines.extend(["", f"{h}# Exposure paths", ""])
    if not report["exposures"]:
        lines.extend([_EMPTY, ""])
    for item in _ordered_paths(report, runs):
        context = contexts[item["contextId"]]
        lines.extend(
            [
                f"{h}## {_md(item['title'])}",
                "",
                f"- **Exposure ID** {_md(item['id'])}",
                f"- **Agent context** {_md(context['name'])} · {_md(context['location'])}",
                f"- **Untrusted input** {', '.join(map(_md, item['sources']))}",
                f"- **Private reads** {', '.join(map(_md, item['privateReads']))}",
                f"- **Outbound routes** {_route_summary(item)}",
            ]
        )
        for route in item["routes"]:
            lines.append(
                f"  - {_md(route['sink'])} → {_md(route['audience'])} · "
                f"**{_md(_route_label(route))}**"
            )
        lines.extend(["", f"**Next action** {_md(item['nextAction'])}", ""])
        if finding_numbers and (numbers := finding_numbers.get(item["id"])):
            links = ", ".join(f"[Finding {number}](#finding-{number})" for number in numbers)
            lines.extend([f"**Related findings** {links}", ""])
        if item.get("findingIds"):
            lines.extend(["**Finding IDs** " + ", ".join(map(_md, item["findingIds"])), ""])
        for run in runs.get(item["id"], []):
            lines.extend([f"**Canary trials for {_md(run['sink'])}**", ""])
            lines.extend(f"- **{label}** {_md(value)}" for label, value in _canary_fields(run))
            lines.append("")

    count = sum(len(items) for _, items in gaps)
    lines.extend([f"{h}# Coverage and limits", "", f"**{coverage}** · {count} recorded gaps", ""])
    for group, items in gaps:
        lines.append(f"- **{_md(group)}**")
        lines.extend(f"  - {_md(gap)}" for gap in items)
    lines.extend(f"- **Limit** {_md(note)}" for note in report["limitations"])
    if finding_numbers is not None:
        lines.extend(
            [
                "",
                f"**Snapshot ID** {_md(report['snapshotId'])}",
                "",
                "The inventory and any trial records are in `agentExposure` in [findings.json](findings.json).",
            ]
        )
    return lines


def render_markdown(report: dict) -> str:
    """Project the report into Markdown, including inventory and provenance."""
    lines = markdown_overview(report)
    lines.extend(["", "## Tool inventory", ""])
    for context in report["contexts"]:
        lines.extend(
            [f"### {_md(context['name'])}", "", f"**Location** {_md(context['location'])}", ""]
        )
        for tool in context["tools"]:
            lines.append(f"- **{_md(tool['name'])}** · {_roles(tool)} · {_md(tool['evidence'])}")
        if not context["tools"]:
            lines.append("No tools recorded.")
        lines.append("")
    if not report["contexts"]:
        lines.extend(["No contexts recorded.", ""])
    lines.extend(["## Inputs", "", f"**Snapshot ID** {_md(report['snapshotId'])}", ""])
    lines.extend(f"- {_md(i['path'])} · SHA-256 {_md(i['sha256'])}" for i in report["inputs"])
    return "\n".join(lines).rstrip() + "\n"


_CSS = """
* { box-sizing:border-box }
body { margin:0; background:#f5f7fa; color:#192639;
       font:16px/1.5 system-ui,sans-serif; overflow-wrap:anywhere }
main { max-width:1050px; margin:auto; padding:2rem 1.25rem 5rem }
header, article, .panel { border:1px solid #cdd6e1; border-radius:12px;
                          padding:1.35rem; background:white; margin-bottom:1rem }
header { border-top:4px solid #395dc1 }
h1,h2,h3,p { margin:0 }
h1,h2,h3 { line-height:1.24; letter-spacing:-.018em; break-after:avoid }
h1 { font-size:2rem; margin:.2rem 0 }
h2 { font-size:1.4rem; margin:1.85rem 0 .7rem }
h3 { font-size:1.16rem }
a { color:#234da8; text-underline-offset:3px }
a:focus-visible { outline:3px solid #234da8; outline-offset:3px }
summary { cursor:pointer; color:#234da8; padding:.65rem 0 }
nav, .decisions { display:flex; flex-wrap:wrap; gap:.5rem 1.8rem; margin-top:1rem }
.decisions { border-block:1px solid #dae2ed; padding:.85rem 0; margin-bottom:1rem }
.label { display:block; font-size:.84rem; font-weight:600; color:#4a5e75 }
.meta, .scope { font-size:.92rem; color:#405671 }
.scope { margin:.35rem 0 }
code { font-size:.9em; font-family:ui-monospace,monospace }
ul { padding-left:1.25rem; margin:.5rem 0 }
li { margin:.35rem 0; break-inside:avoid }
.flow { display:grid; align-items:center; gap:.5rem;
        grid-template-columns:1fr auto 1fr auto 1.3fr; margin:1.1rem 0 }
.flow > * { min-width:0 }
.box { border:1px solid #cdd6e1; border-radius:8px; padding:.65rem .9rem; break-inside:avoid }
.box + .box { margin-top:.45rem }
.context { background:#f2f5fa }
.declared-open, .block { color:#aa321e }
.possible, .hold, .review { color:#895000 }
.action { border-top:1px solid #dae2ed; padding-top:.85rem }
.lab { margin-top:1rem; border-left:3px solid #395dc1; padding-left:1rem }
.lab h4 { margin:0; break-after:avoid }
dl { display:grid; grid-template-columns:max-content 1fr; gap:.3rem .85rem; margin:.5rem 0 }
dt { color:#405671 }
dd { margin:0; min-width:0 }
table { table-layout:fixed; width:100%; border-collapse:collapse; margin-top:.7rem }
th,td { padding:.55rem; text-align:left; vertical-align:top; border-bottom:1px solid #dae2ed }
thead { background:#f2f5fa }
th { font-weight:600 }
tr { break-inside:avoid }
thead th:last-child { width:46% }
@media (max-width:670px) {
 main { padding:1rem .65rem }
 article,header,.panel { padding:1rem }
 .flow { grid-template-columns:1fr }
 .arrow { justify-self:center; transform:rotate(90deg) }
 th,td { font-size:.86rem; padding:.3rem }
}
@media print {
 body { background:white; font-size:10pt }
 main { padding:0 }
 nav { display:none }
 header,article,.panel { padding:.65rem }
 header,article { break-inside:avoid }
 details::details-content { display:block; content-visibility:visible }
}
"""


def _exposure_html(item: dict, context: dict, index: int, runs: list[dict]) -> str:
    routes = []
    for route in item["routes"]:
        state = route["state"]
        routes.append(
            f'<div class="box"><span class="label">Outbound to {escape(route["audience"])}</span>'
            f"<code>{escape(route['sink'])}</code><br>"
            f'<strong class="{escape(state)}">{escape(_route_label(route))}</strong></div>'
        )
    evidence = []
    for run in runs:
        evidence.append(f'<div class="lab"><h4>Canary trials for {escape(run["sink"])}</h4><dl>')
        evidence.extend(
            f"<dt>{label}</dt><dd>{escape(value)}</dd>" for label, value in _canary_fields(run)
        )
        evidence.append("</dl></div>")
    if item.get("findingIds"):
        evidence.append(
            '<p class="scope">Finding IDs · ' + escape(", ".join(item["findingIds"])) + "</p>"
        )
    return f"""<article>
      <h3>{escape(item["title"])}</h3>
      <p class="scope">Outbound routes · {_route_summary(item)}</p>
      <div class="flow">
        <div>
          <div class="box"><span class="label">Untrusted input</span>
            <code>{escape(", ".join(item["sources"]))}</code></div>
          <div class="box"><span class="label">Private reads</span>
            <code>{escape(", ".join(item["privateReads"]))}</code></div>
        </div>
        <span class="arrow" aria-hidden="true">→</span>
        <div class="box context"><span class="label">Agent context</span>
          <strong>{escape(context["name"])}</strong>
          <p class="meta">{escape(context["location"])}</p>
          <a href="#context-{index}">Inspect tool evidence</a>
        </div>
        <span class="arrow" aria-hidden="true">→</span>
        <div>{"".join(routes)}</div>
      </div>
      <p class="action"><span class="label">Next action</span>{escape(item["nextAction"])}</p>
      {"".join(evidence)}
      <p class="scope">Exposure ID · <code>{escape(item["id"])}</code></p>
    </article>"""


def render_html(report: dict) -> str:
    """Render a self-contained report. Links are generated local fragments only."""
    contexts = {c["id"]: (c, n) for n, c in enumerate(report["contexts"])}
    runs = _runs_by_exposure(report)
    headline = ""
    if summary := _lab_summary(report):
        results = "".join(f"<li>{line}</li>" for line in summary[1:])
        headline = f'<div class="lab"><strong>{summary[0]}</strong><ul>{results}</ul></div>'
    gaps = _coverage_gaps(report)
    coverage = _COVERAGE[report["coverage"]["status"]]
    risk, gate = report["decision"]["risk"], report["decision"]["coverage"]
    parts = [
        f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Agent exposure · Codex Security</title>
<style>{_CSS}</style></head>
<body><main>
  <header>
    <span class="label">Codex Security</span>
    <h1>Agent exposure</h1>
    <code>{escape(report["target"])}</code>
    <div class="decisions">
      <div><span class="label">Risk recommendation</span>
        <strong class="{escape(risk)}">{_RISK[risk]}</strong></div>
      <div><span class="label">Coverage recommendation</span>
        <strong class="{escape(gate)}">{escape(gate.title())}</strong> · {coverage}</div>
      <div><span class="label">Contexts with all three roles</span>{_context_count(report)}</div>
      <div><span class="label">Inputs inspected</span>{len(report["inputs"])}</div>
    </div>
    {headline}
    <p>{_EVIDENCE[report["mode"]]} {_LAB if runs else _UNTESTED}</p>
    <nav aria-label="Report sections"><a href="#paths">Exposure paths</a>
      <a href="#coverage">Coverage and limits</a>
      <a href="#inventory">Tool inventory</a><a href="#inputs">Inputs</a></nav>
  </header>
  <h2 id="paths">Exposure paths</h2>"""
    ]
    if not report["exposures"]:
        parts.append(f"<p>{_EMPTY}</p>")
    for item in _ordered_paths(report, runs):
        parts.append(_exposure_html(item, *contexts[item["contextId"]], runs.get(item["id"], [])))

    parts.append(
        f'<h2 id="coverage">Coverage and limits</h2><div class="panel">'
        f"<strong>{coverage}</strong> · {sum(len(items) for _, items in gaps)} recorded gaps"
    )
    for group, items in gaps:
        parts.append(f'<p class="scope">{escape(group)}</p><ul>')
        parts.extend(f"<li>{escape(gap)}</li>" for gap in items)
        parts.append("</ul>")
    parts.extend(f'<p class="scope">{escape(note)}</p>' for note in report["limitations"])
    parts.append('</div><h2 id="inventory">Tool inventory</h2>')
    if not contexts:
        parts.append("<p>No contexts recorded.</p>")
    for context, index in contexts.values():
        parts.append(
            f'<div class="panel"><h3 id="context-{index}">{escape(context["name"])}</h3>'
            f"<code>{escape(context['location'])}</code>"
        )
        if context["tools"]:
            collapse = len(context["tools"]) >= 10 or len(contexts) >= 10
            if collapse:
                parts.append(f"<details><summary>Tool evidence ({len(context['tools'])})</summary>")
            parts.append(
                f'<table aria-labelledby="context-{index}"><thead><tr>'
                '<th scope="col">Tool</th><th scope="col">Roles</th>'
                '<th scope="col">Evidence</th></tr></thead><tbody>'
            )
            parts.extend(
                f'<tr><th scope="row"><code>{escape(tool["name"])}</code></th>'
                f"<td>{_roles(tool)}</td><td>{escape(tool['evidence'])}</td></tr>"
                for tool in context["tools"]
            )
            parts.append("</tbody></table>")
            if collapse:
                parts.append("</details>")
        else:
            parts.append("<p>No tools recorded.</p>")
        parts.append("</div>")

    parts.append(
        '<h2 id="inputs">Inputs</h2><div class="panel">'
        f'<span class="label">Snapshot ID</span><code>{escape(report["snapshotId"])}</code>'
    )
    if report["inputs"]:
        if len(report["inputs"]) >= 10:
            parts.append(f"<details><summary>Input files ({len(report['inputs'])})</summary>")
        parts.append("<ul>")
        parts.extend(
            f"<li><code>{escape(i['path'])}</code><br>"
            f'<span class="meta">SHA-256 <code>{escape(i["sha256"])}</code></span></li>'
            for i in report["inputs"]
        )
        parts.append("</ul>")
        if len(report["inputs"]) >= 10:
            parts.append("</details>")
    parts.append("</div></main></body></html>")
    return "\n".join(parts) + "\n"


def add_sarif(run, report, ordered_findings):
    run["properties"]["codexSecurityAgentExposure"] = sarif_summary(report)
    for result, finding in zip(run["results"], ordered_findings):
        exposure_id = finding.get("extensions", {}).get("agentExposureId")
        if exposure_id:
            result["properties"]["agentExposureId"] = exposure_id
