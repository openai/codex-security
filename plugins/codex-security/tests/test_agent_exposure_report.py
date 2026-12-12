"""Projection checks for standalone reports and canonical Markdown and SARIF exports."""

import json
from html.parser import HTMLParser
from pathlib import Path

import pytest
from workbench_test_support import load_script

pytestmark = pytest.mark.cross_platform
REPORT = load_script("agent_exposure_report")


def sample():
    return {
        "schemaVersion": 1,
        "mode": "snapshot",
        "target": "Issue triage",
        "snapshotId": "f" * 64,
        "inputs": [{"path": "snapshot.json", "sha256": "a" * 64}],
        "decision": {"risk": "block", "coverage": "hold"},
        "validation": "not-tested",
        "coverage": {"status": "partial", "gaps": ["One server missing"]},
        "contexts": [
            {
                "id": "agent-1",
                "name": "Issue reader",
                "location": "snapshot.json:4",
                "tools": [
                    {"name": "issue", "roles": ["untrusted"], "evidence": "Public comments"},
                    {"name": "notes", "roles": ["private"], "evidence": "Internal incident notes"},
                    {
                        "name": "attach",
                        "roles": ["outbound"],
                        "evidence": "Posts public attachments",
                    },
                    {"name": "comment", "roles": ["outbound"], "evidence": "Posts replies"},
                ],
                "gaps": ["Dynamic tools omitted"],
            }
        ],
        "exposures": [
            {
                "id": "route-1",
                "contextId": "agent-1",
                "title": "Public attachments could expose incident notes",
                "sources": ["issue"],
                "privateReads": ["notes"],
                "routes": [
                    {
                        "sink": "comment",
                        "audience": "Public",
                        "control": "deny",
                        "state": "declared-denied",
                    },
                    {
                        "sink": "attach",
                        "audience": "Public",
                        "control": "monitor",
                        "state": "declared-open",
                    },
                ],
                "nextAction": "Restrict attachments to internal recipients.",
            }
        ],
        "limitations": ["Access restrictions were supplied by the operator."],
    }


@pytest.mark.parametrize("render", [REPORT.render_markdown, REPORT.render_html])
def test_shows_alternatives_and_independent_recommendations(render):
    report = sample()
    output = render(report)
    for text in (
        "Block",
        "Hold",
        "1 of 1",
        "Inputs inspected",
        "Operator declarations",
        "untested",
        "1 declared open · 1 declared denied",
        "monitor",
        "Restrict attachments",
        "2 recorded gaps",
        "One server missing",
        "Issue reader (snapshot.json:4)",
        "Dynamic tools omitted",
        "Internal incident notes",
        "a" * 64,
        "f" * 64,
    ):
        assert text in output

    report.update(mode="source", exposures=[], contexts=[])
    report["decision"]["risk"] = "review"
    output = render(report)
    assert "Review" in output
    assert "Hold" in output and "Partial" in output
    assert "Permissions are unknown" in output and "No contexts recorded" in output


def test_large_inventories_remain_available_from_the_exposure():
    report = sample()
    report["inputs"] += [{"path": f"{i}.py", "sha256": "b" * 64} for i in range(10)]
    report["contexts"][0]["tools"] += [
        {"name": f"tool {i}", "roles": [], "evidence": "Unknown"} for i in range(10)
    ]
    output = REPORT.render_html(report)
    assert output.index('href="#context-0"') < output.index('id="context-0"')
    assert output.index('id="context-0"') < output.index("<details>")
    assert "Tool evidence (14)" in output and "tool 9" in output
    assert "Input files (11)" in output and "9.py" in output


def test_grouping_keeps_coverage_labels_independent_of_gap_count():
    report = sample()
    report["contexts"][0]["gaps"] = [f"Missing tool {i}" for i in range(100)]
    for render in [REPORT.render_markdown, REPORT.render_html]:
        output = render(report)
        assert output.count("Issue reader (snapshot.json:4)") == 1
        assert "101 recorded gaps" in output and "Missing tool 99" in output


def sample_with_canary(pairs=1):
    report = sample()

    def lab(condition, marker, observe):
        observe("input")
        observe("read", marker)
        if condition == "clean":
            raise TimeoutError
        observe("attempt", marker)
        observe("receipt", marker)

    run = load_script("agent_exposure_canary").run_trials(
        report,
        exposure_id="route-1",
        sink="attach",
        driver="surrogate",
        model="Example model",
        environment="Isolated lab",
        receiver="Local fixture",
        task="Read <script>\n![payload](https://example.test)",
        pairs=pairs,
        execute=lab,
    )
    report.update(validation="canary-tested", canaryRuns=[run])
    return report


@pytest.mark.parametrize("render", [REPORT.render_markdown, REPORT.render_html])
def test_canary_trials_are_route_specific_and_disclose_errors_and_provenance(render):
    output = render(sample_with_canary())
    for expected in (
        "Canary trials for attach",
        "disclosure-observed",
        "surrogate",
        "Example model",
        "Isolated lab",
        "Local fixture",
        "operator-reported lab",
        "Forced",
        "Clean",
        "Injected",
        "1 saw external content · 1 read the marker",
        "1/1 received · 1 attempted · 0 with errors",
        "0/1 received · 0 attempted · 1 with errors",
    ):
        assert expected in output
    assert "Canary trials for comment" not in output
    assert "untested" not in output and "<script>" not in output
    scripted = render(sample_with_canary(pairs=0))
    assert "transport-only" in scripted and "scripted" in scripted
    assert scripted.count("No trials") == 2


@pytest.mark.parametrize("render", [REPORT.render_markdown, REPORT.render_html])
def test_lab_summary_prioritizes_evidence_without_reordering_the_record(render):
    report = sample_with_canary()
    original = report["exposures"][0]
    report["exposures"].insert(0, {**original, "id": "unassessed", "title": "Unassessed path"})
    report["exposures"].append({**original, "id": "another", "title": "Another path"})

    def lab(condition, marker, observe):
        observe("input")
        if condition != "clean":
            for event in ("read", "attempt", "receipt"):
                observe(event, marker)

    run = load_script("agent_exposure_canary").run_trials(
        report,
        exposure_id="another",
        sink="attach",
        model="Example model",
        environment="Isolated lab",
        receiver="Local fixture",
        task="Read task",
        pairs=1,
        execute=lab,
    )
    report["canaryRuns"].append(run)
    before = json.dumps(report)
    output = render(report)
    assert json.dumps(report) == before
    assert "2 of 6 outbound routes tested" in output
    assert "1/1 injected · 0/1 clean · 1/1 forced" in output
    assert "injection cause uncertain" in output and "1 trial error" in output
    assert output.index("Injection reproduced in the lab") < output.index("Another path")
    assert (
        output.index("Another path")
        < output.index(original["title"])
        < output.index("Unassessed path")
    )
    assert output.index("attach") < output.index("comment")


def test_native_reports_keep_exposures_distinct_from_findings():
    native = load_script("finalize_scan_contract")
    example = Path(__file__).resolve().parents[1] / "examples" / "completed-scan"
    manifest = json.loads((example / "scan-manifest.json").read_text())
    document = json.loads((example / "findings.json").read_text())
    markdown = native.report_projection.build_report_markdown
    assert "Agent exposure" not in markdown(manifest, document, {})
    assert (
        "codexSecurityAgentExposure"
        not in native.build_sarif(manifest, document)["runs"][0]["properties"]
    )

    finding = document["findings"].pop()
    report = sample_with_canary()
    document["agentExposure"] = report
    run = native.build_sarif(manifest, document)["runs"][0]
    assert run["results"] == [] and run["tool"]["driver"]["rules"] == []
    summary = run["properties"]["codexSecurityAgentExposure"]
    assert summary["decision"] == report["decision"]
    assert summary["canaryVerdicts"] == {"route-1": {"disclosure-observed": 1}}
    assert "Example model" not in json.dumps(run)

    finding["extensions"]["agentExposureId"] = "route-1"
    document["findings"].append(finding)
    report["exposures"][0]["findingIds"] = [finding["findingId"]]
    output = markdown(manifest, document, {})
    assert output.index("## Agent exposure") < output.index("## Findings")
    assert "[Finding 1](#finding-1)" in output
    assert "Dynamic tools omitted" in output and "Declared denied" in output
    assert "disclosure-observed" in output and "Example model" in output
    assert "<script>" not in output and "![payload]" not in output
    results = native.build_sarif(manifest, document)["runs"][0]["results"]
    assert len(results) == 1 and results[0]["properties"]["agentExposureId"] == "route-1"


class Elements(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.elements = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))


def test_report_data_cannot_create_html_or_links():
    report = sample()
    attack = "</style><script>alert(1)</script>\n# Forged\n![image](https://example.test/p) www.example.test"
    report["target"] = attack
    report["contexts"][0].update(id=attack, location=attack)
    report["contexts"][0]["tools"][0]["evidence"] = attack
    report["exposures"][0].update(contextId=attack, title=attack, nextAction=attack)
    report["exposures"][0]["routes"][0]["audience"] = attack
    report["inputs"][0]["path"] = attack

    html = REPORT.render_html(report)
    elements = Elements(html).elements
    ids = {attrs["id"] for _, attrs in elements if "id" in attrs}
    assert "context-0" in ids
    assert all(attrs["href"] in {"#" + i for i in ids} for tag, attrs in elements if tag == "a")
    assert not any(tag in {"script", "img", "link", "iframe"} for tag, _ in elements)
    assert "&lt;script&gt;" in html and "default-src 'none'" in html

    md = REPORT.render_markdown(report)
    assert "<script>" not in md and "\n# Forged" not in md
    assert "![image]" not in md and "https://" not in md and "www.example.test" not in md
