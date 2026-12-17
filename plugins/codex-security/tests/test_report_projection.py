"""Check how structured scan records and legacy evidence become readable Markdown reports."""

from __future__ import annotations

import copy

import pytest
from workbench_test_support import load_script

pytestmark = pytest.mark.cross_platform

PROJECTION = load_script("report_projection")


def canonical_documents() -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    manifest = {
        "scan": {
            "target": {"displayName": "example/repo"},
            "scope": {
                "includePaths": ["src/"],
                "excludePaths": [],
                "summary": "## Injected scope\n- nested item",
            },
            "threatModel": {"summary": "# Queue boundaries\n\nThreat details"},
        }
    }
    findings = {
        "findings": [
            {
                "occurrenceId": "occ_1",
                "title": "Parser | boundary\n## Injected finding heading",
                "summary": "```\ncode fence\n```",
                "severity": {"level": "high"},
                "confidence": {"level": "high", "rationale": "Direct | trace."},
                "taxonomy": {"category": "parser | injection", "cwe": ["CWE-20"]},
                "locations": [{"path": "src/parser.py", "startLine": 10}],
                "remediation": "## Injected remediation\n- unsafe instruction",
            }
        ]
    }
    coverage = {
        "mode": "repository",
        "inventoryStrategy": "repository",
        "includePaths": ["src/"],
        "excludePaths": [],
        "surfaces": [],
        "explicitExclusions": [],
        "deferred": [],
    }
    return manifest, findings, coverage


def dependency_report(status, **counts):
    manifest, findings, coverage = canonical_documents()
    findings["findings"] = []
    manifest["scan"]["extensions"] = {"leadReview": {"status": status, "dependencies": counts}}
    return PROJECTION.build_report_markdown(manifest, findings, coverage)


def test_empty_inventory_is_visible_in_a_scan_without_findings():
    report = dependency_report("skipped", installed=0, matched=0, resolved=0)
    assert "skipped" in report and "0 installed" in report and "lockfile" in report


@pytest.mark.parametrize("corroborating", [False, True])
def test_chain_citations_keep_review_order_and_rating(corroborating):
    manifest, findings, coverage = canonical_documents()
    finding = findings["findings"][0]
    first = {"report": "report.sarif", "run": 0, "result": 4, "ruleId": "CVE-2099-1234"}
    second = {**first, "result": 2, "ruleId": "CVE-2099-5678"}
    description = "A leaked token lets the caller read another account's files."
    details = {"cveIds": [first["ruleId"], second["ruleId"]], "chainDescription": description}
    lead = {**first, **details, "chain": [second]}
    if corroborating:
        review = {**lead, "severity": finding["severity"], "summary": "One leak enables a read."}
        finding["provenance"] = {
            "originalSeverity": {"level": "medium"},
            "corroboratingLeads": [review],
        }
        findings["findings"].append({**finding, "occurrenceId": "occ_2", "title": "Second issue"})
    else:
        finding["provenance"] = {"lead": lead}

    assert PROJECTION.sarif_leads(finding) == [{**first, **details}, second]
    summary = PROJECTION.finding_summary(finding)
    assert "CVE-2099-1234 → CVE-2099-5678" in summary and description in summary
    report = PROJECTION.build_report_markdown(manifest, findings, coverage)
    assert report.index("CVE-2099-1234 | high") < report.index("CVE-2099-5678 | high")
    assert "CVE-2099-1234 → CVE-2099-5678" in report
    assert report.count(description) == 1
    if corroborating:
        assert "[#1](#finding-1), [#2](#finding-2)" in report


def test_legacy_chain_separates_rule_ids_from_cves():
    first = {"report": "input.sarif", "run": 0, "result": 0, "ruleId": "public-upload"}
    second = {**first, "result": 1, "ruleId": "cve-2099-5678"}
    report = report_with_finding(
        provenance={"lead": {**first, "chain": [second]}},
        summary="The parser opens a file from the public upload.",
    )
    chains = report.split("### Attack chains")[1].split("### Lead evidence")[0]
    assert "**CVE-2099-5678**" in chains
    assert "public-upload → cve-2099-5678" in chains
    assert "The parser opens a file from the public upload." in chains


def test_lockfile_matches_distinguish_external_metadata_from_readable_source():
    report = dependency_report(
        "completed", installed=0, locked=8, matched=4, external=3, resolved=2
    )
    assert "8 from lockfiles only" in report
    assert "3 with matching external metadata" in report
    assert "4 matched, 2 with local source" in report
    assert "No dependency versions" not in report


@pytest.mark.parametrize("external", [False, True], ids=["inline", "coverage"])
@pytest.mark.parametrize("distinct", [False, True], ids=["same-model", "additional-model"])
def test_report_points_to_saved_distinct_worker_models(external, distinct):
    manifest, findings, coverage = canonical_documents()
    scan = manifest["scan"]
    reviews = [
        {"workerId": "same", "threatModel": copy.deepcopy(scan["threatModel"])},
        {"workerId": "unrecorded"},
    ]
    if distinct:
        reviews.append({"workerId": "other", "threatModel": {"summary": "Job state"}})
    if external:
        scan["coverageRef"] = "coverage.json"
        coverage["reviews"] = reviews
        reference = "`reviews` in the [coverage record](coverage.json)"
    else:
        scan["reviewState"] = {"reviews": reviews}
        reference = "`scan.reviewState.reviews` in the [scan manifest](scan-manifest.json)"

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert (reference in markdown) == distinct


def report_with_finding(**fields: object) -> str:
    manifest, findings, coverage = canonical_documents()
    findings["findings"][0].update(fields)
    return PROJECTION.build_report_markdown(manifest, findings, coverage)


def section(markdown: str, heading: str) -> str:
    return markdown.split(f"#### {heading}\n", 1)[1].split("\n#### ", 1)[0]


def test_projection_normalizes_structured_fields() -> None:
    markdown = PROJECTION.build_report_markdown(*canonical_documents())

    assert "\n## Injected" not in markdown
    assert "\n# Injected" not in markdown
    assert "\n```" not in markdown
    assert r"| Confidence rationale | Direct \| trace. |" in markdown
    assert "Text: ## Injected scope - nested item" in markdown
    assert "Text: # Queue boundaries Threat details" in markdown
    assert "\n# Queue boundaries" not in markdown
    assert "Text: \\`\\`\\` code fence \\`\\`\\`" in markdown
    assert "Parser \\| boundary ## Injected finding heading" in markdown
    assert "Text: ## Injected remediation - unsafe instruction" in markdown


def test_projection_normalizes_block_syntax_and_preserves_inline_tildes() -> None:
    manifest, findings, coverage = canonical_documents()
    finding = findings["findings"][0]
    finding["summary"] = "~~~\ncode fence\n~~~"
    instruction = (
        "1) Retry 3–5 times, then 5 to 10. See https://example.test/~docs?version=~1. "
        "Use chmod 0~777 or chmod 0~600 key.pem."
    )
    finding["remediation"] = instruction

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert "\n~~~" not in markdown
    assert "Text: ~~~ code fence ~~~" in markdown
    assert f"Text: {instruction}" in markdown


@pytest.mark.parametrize(
    "escaped", [r"\#", r"\######", r"\+", r"\-", r"1\.", r"999999999\)", r"\--", r"\-- -"]
)
def test_projection_keeps_markers_literal_in_paragraphs_and_lists(escaped):
    marker = escaped.replace("\\", "")
    markdown = report_with_finding(
        summary=f" {marker} ", remediation=marker, remediationTests=[marker, "--flag"]
    )
    for heading in ("Summary", "Remediation"):
        assert section(markdown, heading).strip().splitlines()[0] == escaped
    assert f"\n- {escaped}\n- --flag\n" in markdown


def test_projection_keeps_heading_hashes_visible_and_preserves_inline_values():
    manifest, findings, coverage = canonical_documents()
    manifest["scan"]["target"].update(displayName="C# ##", revision="1.")
    findings["findings"][0]["title"] = "#"
    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)
    assert "# Security Review: C# #\\#\n" in markdown
    assert "### [1] \\#\n" in markdown
    assert "[#](#finding-1)" in markdown
    assert "- Revision: 1.\n" in markdown


@pytest.mark.parametrize("writeup", [None, {"reportPath": "findings/parser/parser.md"}])
def test_projection_merges_unique_fixes_from_each_source(writeup):
    original = {
        "remediation": "Check length",
        "remediationTests": ["Long record"],
        "preventiveControls": ["Shared validator"],
    }
    other = {
        "remediation": "Reject duplicates",
        "remediationTests": ["Long record", "Duplicate keys"],
        "preventiveControls": ["Shared validator", "Track keys"],
    }
    sources = [original, other, {**other, "remediationTests": ["Duplicate keys", "Case variants"]}]
    markdown = report_with_finding(
        **original,
        writeup=writeup,
        provenance={
            "sourceFindings": [{"id": str(i), "finding": f} for i, f in enumerate(sources)]
        },
    )
    if writeup:
        assert writeup["reportPath"] in markdown
    fixes = section(markdown, "Remediation")
    assert "Source 1: Reject duplicates" in fixes
    for text in (
        "Check length",
        "Reject duplicates",
        "Long record",
        "Duplicate keys",
        "Case variants",
        "Shared validator",
        "Track keys",
    ):
        assert fixes.count(text) == 1


def test_projection_renders_source_headings_as_fenced_code_in_each_referencing_section():
    code = "### [2] Heading inside reviewed source"
    markdown = report_with_finding(
        summary="Inspect the `route/set` RPC.",
        codeEvidence=[
            {
                "id": "source",
                "label": "Reviewed source",
                "path": "docs/source.md",
                "startLine": 25,
                "endLine": 29,
                "language": "markdown",
                "code": code,
                "explanation": "Missing `owner` check.",
            }
        ],
        rootCause={"evidenceRefs": ["source"]},
        validation={"evidenceRefs": ["source"]},
        attackPath={"evidenceRefs": ["source"]},
    )
    assert "`route/set`" in section(markdown, "Summary")
    for heading in ("Root Cause", "Validation", "Dataflow"):
        part = section(markdown, heading)
        assert "Reviewed source" in part
        assert "`docs/source.md:25-29`" in part
        assert f"```markdown\n{code}\n```" in part
        assert "Missing `owner` check." in part


@pytest.mark.parametrize("reference_key", ["evidenceRefs", "evidence_refs"])
def test_nested_dataflow_and_reachability_references_reach_the_right_section(reference_key):
    markdown = report_with_finding(
        codeEvidence=[{"id": "source", "code": "source()"}, {"id": "sink", "code": "sink()"}],
        attackPath={
            "dataflow": {"evidenceRefs": [], "evidence_refs": "source"},
            "reachability": {reference_key: "sink"},
        },
    )
    assert "source()" in section(markdown, "Dataflow")
    assert "sink()" in section(markdown, "Reachability")


def test_projection_merges_transformations_across_data_flow_aliases() -> None:
    markdown = report_with_finding(
        attackPath={
            "dataFlow": {"transformations": ["decode archive entry", "parse *input*"]},
            "dataflow": {
                "summary": "request -> archive extraction -> filesystem write",
                "transformations": ["dispatch extraction", "decode archive entry"],
            },
            "data_flow": {"transformations": None},
        },
    )

    assert markdown.count("- decode archive entry") == 1
    assert "- dispatch extraction" in markdown
    assert "- parse \\*input\\*" in markdown.splitlines()


def test_projection_uses_top_level_attack_path_summary_as_reachability_fallback():
    markdown = report_with_finding(attackPath={"summary": "Reachable via parse_file."})
    assert section(markdown, "Reachability").strip() == r"Reachable via parse\_file."


def test_typed_outcomes_and_assessments_reach_their_sections():
    markdown = report_with_finding(
        validation={"status": "validated", "disposition": "reported", "result": "Write confirmed"},
        attackPath={
            "impact": {"level": "low", "rationale": "File write", "why": "Uncontained"},
            "likelihood": "Reachable by uploaders",
            "dataflow": {"source": "Entry name", "sink": "Destination", "outcome": "Overwrite"},
            "reachability": {"source": "Upload", "sink": "Write"},
        },
    )
    validation = section(markdown, "Validation")
    assert "**Status:** validated" in validation
    assert "**Disposition:** reported" in validation
    assert "**Result:** Write confirmed" in validation
    flow = section(markdown, "Dataflow")
    assert "**Source:** Entry name" in flow
    assert "**Sink:** Destination" in flow
    assert "**Outcome:** Overwrite" in flow
    reachability = section(markdown, "Reachability")
    assert "**Source:** Upload" in reachability
    assert "**Sink:** Write" in reachability
    severity = section(markdown, "Severity")
    assert "Impact assessment:" in severity
    assert "**Level:** low" in severity
    assert "**Rationale:** File write" in severity
    assert "**Why:** Uncontained" in severity
    assert "Likelihood assessment:** Reachable by uploaders" in severity


def test_attack_steps_and_merged_preconditions_reach_their_sections():
    markdown = report_with_finding(
        attackPath={
            "steps": ["Upload archive", "Trigger extraction"],
            "assumptions": ["Automatic extraction"],
            "blindspots": ["External sandbox"],
            "controls": ["Authenticated uploads"],
            "limitations": ["Static validation"],
            "preconditions": ["Enabled", "Upload allowed"],
            "reachability": {"preconditions": ["Upload allowed", "Archive accepted"]},
        },
    )
    dataflow = section(markdown, "Dataflow")
    assert dataflow.index("Upload archive") < dataflow.index("Trigger extraction")
    reachability = section(markdown, "Reachability")
    for expected in (
        "Enabled",
        "Upload allowed",
        "Archive accepted",
        "Automatic extraction",
        "External sandbox",
        "Authenticated uploads",
        "Static validation",
    ):
        assert reachability.count(expected) == 1


def test_projection_renders_string_root_cause() -> None:
    markdown = report_with_finding(
        rootCause="The authorization check runs after the privileged `write`.",
    )

    assert (
        "#### Root Cause\n\nThe authorization check runs after the privileged `write`." in markdown
    )


@pytest.mark.parametrize("missing_summary", [" ", 42])
def test_projection_combines_text_and_evidence_from_both_root_cause_aliases(missing_summary):
    markdown = report_with_finding(
        rootCause={
            "summary": missing_summary,
            "code": "\t",
            "language": "text",
            "evidenceRefs": ["canonical"],
            "codeEvidence": [{"id": "embedded", "code": "embedded()"}],
        },
        root_cause={
            "summary": "Unchecked write.",
            "code": "write(payload)",
            "language": "python",
            "evidence_refs": "legacy",
            "codeEvidence": [{"id": "inline", "code": "inline()"}],
        },
        codeEvidence=[{"id": "canonical", "code": "lookup()"}],
        code_evidence=[{"id": "legacy", "code": "older()"}],
    )
    root = section(markdown, "Root Cause")
    assert "Unchecked write." in root
    assert "42" not in root
    for code in ("embedded()", "inline()", "lookup()", "older()"):
        assert code in root
    assert "```python\nwrite(payload)\n```" in root


@pytest.mark.parametrize(
    "flow",
    [
        {"dataFlow": "request -> sink"},
        {"dataFlow": {"summary": ["invalid"]}, "dataflow": "request -> sink"},
        {"dataFlow": {"summary": ["invalid"]}, "data_flow": "request -> sink"},
    ],
)
def test_projection_uses_populated_dataflow_alias_and_scalar_reachability(flow):
    markdown = report_with_finding(attackPath={**flow, "reachability": "Uploader"})
    assert r"request -\> sink" in section(markdown, "Dataflow")
    assert "Uploader" in section(markdown, "Reachability")


@pytest.mark.parametrize("mode", ["deep_repository", "scoped_path"])
def test_projection_groups_deep_reports_by_candidate_id(mode):
    manifest, findings, coverage = canonical_documents()
    coverage["mode"] = mode
    if mode == "scoped_path":
        coverage["inventoryStrategy"] = mode
    original = findings["findings"][0]
    findings["findings"] = [
        {
            **original,
            "title": f"Unchecked write [{report}]",
            "occurrenceId": f"occ-{report}",
            "extensions": {"candidateId": "DSS-079", "reportId": report},
            "severity": {"level": severity},
            "writeup": {"reportPath": f"findings/{suffix}/{suffix}.md"},
        }
        for report, suffix, severity in [
            ("DSS-079-one", "one", "high"),
            ("DSS-079-two", "two", "medium"),
        ]
    ]
    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)
    assert "| Reportable DSS findings | 1 |" in markdown
    assert "| Report instances | 2 |" in markdown
    (group,) = [line for line in markdown.splitlines() if "| Unchecked write |" in line]
    assert "| high<br>medium | high |" in group
    for index, suffix in enumerate(("one", "two"), 1):
        assert f"[DSS-079-{suffix}](#finding-{index})" in group
        assert f"[Open DSS-079-{suffix}](findings/{suffix}/{suffix}.md)" in group
        assert f'<a id="finding-{index}"></a>' in markdown


def test_projection_groups_deep_candidates_within_the_originating_worker():
    manifest, findings, coverage = canonical_documents()
    coverage["mode"] = "deep_repository"
    original = findings["findings"][0]
    candidate = {"candidateId": "local"}
    findings["findings"] = [
        {**original, "occurrenceId": name, "provenance": provenance, "extensions": extensions}
        for name, provenance, extensions in [
            ("a1", {**candidate, "sourceFindingIds": ["a:0", "b:0"]}, {"candidateId": "old"}),
            ("a2", {"sourceFindings": [{"id": "a:1", "finding": original}]}, candidate),
            ("b1", {**candidate, "workerId": "b"}, {}),
            ("b2", {**candidate, "sourceFindingIds": ["b:2"]}, {}),
            ("unattributed", candidate, {}),
            ("local", {}, {}),
        ]
    ]
    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)
    assert "| Reportable DSS findings | 4 |" in markdown
    assert "| Report instances | 6 |" in markdown
    assert "| [a1](#finding-1)<br>[a2](#finding-2) |" in markdown
    assert "| [b1](#finding-3)<br>[b2](#finding-4) |" in markdown


def test_projection_uses_legacy_annotations_to_distinguish_reports_with_the_same_id():
    manifest, findings, coverage = canonical_documents()
    coverage["mode"] = "deep_repository"
    original = findings["findings"][0]
    findings["findings"] = [
        {
            **original,
            "title": f"Unchecked write [R07W01; COV-004; control:{instance}]",
            "occurrenceId": f"occ-{instance}",
            "extensions": {"candidateId": "DSS-145", "ledgerRowId": "R07W01; COV-004"},
        }
        for instance in ("one", "two")
    ]
    findings["findings"][1]["identity"] = {"instance": "dss-145-two"}
    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)
    (group,) = [line for line in markdown.splitlines() if "| Unchecked write |" in line]
    assert "[R07W01; COV-004; control:one](#finding-1)" in group
    assert "[R07W01; COV-004; control:two](#finding-2)" in group


def test_projection_keeps_standard_findings_table_unchanged() -> None:
    manifest, findings, coverage = canonical_documents()
    coverage["mode"] = "scoped_path"
    coverage["inventoryStrategy"] = "scoped_path"
    finding = findings["findings"][0]
    finding["title"] = "Parser boundary [SCAN-001-parser]"
    finding["provenance"] = {"candidateId": "parent", "sourceFindingIds": ["reviewer:0"]}
    finding["extensions"] = {"ledgerRowId": "SCAN-001-parser"}

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert "| Finding | Severity | Confidence | Detailed write-up |" in markdown
    assert "| Findings | Reports | Severity | Confidence | Detailed write-up |" not in markdown
    assert "| Reportable findings | 1 |" in markdown
    assert "| Report instances |" not in markdown
    assert "[Parser boundary \\[SCAN-001-parser\\]](#finding-1)" in markdown


@pytest.mark.parametrize("path", ["../outside.md", "findings/one/two.md"])
def test_projection_rejects_invalid_writeup_path(path):
    with pytest.raises(PROJECTION.ReportProjectionError, match="invalid reportPath"):
        report_with_finding(writeup={"reportPath": path})


def test_projection_rejects_duplicate_detailed_writeup_paths() -> None:
    manifest, findings, coverage = canonical_documents()
    report_path = "findings/parser-boundary/parser-boundary.md"
    findings["findings"][0]["writeup"] = {"reportPath": report_path}
    duplicate = copy.deepcopy(findings["findings"][0])
    duplicate["title"] = "Second parser boundary"
    findings["findings"].append(duplicate)

    with pytest.raises(PROJECTION.ReportProjectionError, match="duplicate writeup reportPath"):
        PROJECTION.build_report_markdown(manifest, findings, coverage)

    duplicate["writeup"] = {"reportPath": "findings/second-boundary/second-boundary.md"}
    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)
    assert "## Injected remediation" not in markdown
    assert "### [1] Parser" in markdown
    assert f"[detailed technical write-up]({report_path})" in markdown
    assert f"[Open report]({report_path})" in markdown
    assert "[Open report](findings/second-boundary/second-boundary.md)" in markdown


def test_projection_links_structural_hardening_portfolio() -> None:
    manifest, findings, coverage = canonical_documents()
    assert "## Structural Hardening" not in PROJECTION.build_report_markdown(
        manifest, findings, coverage
    )
    manifest["scan"]["hardening"] = {"portfolioPath": "hardening/hardening.md"}

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert "## Structural Hardening" in markdown
    assert "[Open the structural hardening portfolio](hardening/hardening.md)" in markdown
    assert "do not indicate that any finding has been remediated" in markdown


def test_projection_rejects_unsafe_structural_hardening_portfolio() -> None:
    manifest, findings, coverage = canonical_documents()
    manifest["scan"]["hardening"] = {"portfolioPath": "../hardening.md"}

    with pytest.raises(PROJECTION.ReportProjectionError, match="invalid portfolioPath"):
        PROJECTION.build_report_markdown(manifest, findings, coverage)


def test_escapes_supplied_links_and_raw_html_without_breaking_internal_anchor():
    markdown = report_with_finding(
        title="Parser ](https://example.com) [boundary",
        summary='<img src="x" onerror="alert(1)">',
        remediation="[Open report](file:///tmp/report.md)",
    )
    assert r"[Parser \](https://example.com) \[boundary](#finding-1)" in markdown
    assert '<a id="finding-1"></a>' in markdown
    assert r'\<img src="x" onerror="alert(1)"\>' in markdown
    assert r"\[Open report\](file:///tmp/report.md)" in markdown
    assert "[Parser ](https://example.com)" not in markdown


def test_projection_normalizes_target_and_quotes_scope_control_characters() -> None:
    manifest, findings, coverage = canonical_documents()
    manifest["scan"]["target"]["displayName"] = "repo\n## Injected target heading"
    path = "src\n## Injected path heading"
    coverage["includePaths"] = [path]
    coverage["explicitExclusions"] = [{"pattern": path, "reason": "Generated\nfiles"}]

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert "\n## Injected target heading" not in markdown
    assert "\n## Injected path heading" not in markdown
    assert "# Security Review: repo ## Injected target heading" in markdown
    label = '`"src\\n## Injected path heading"`'
    assert f"- Included paths: {label}" in markdown
    assert f"- Excluded {label}: Generated files" in markdown


@pytest.mark.parametrize(
    ("path", "marker"),
    [(" ", "`"), ("a  b", "`"), (" a`b ", "``"), ("a``b,c", "```")],
)
@pytest.mark.parametrize("inline", [False, True])
def test_projection_preserves_ambiguous_literal_paths(path: str, marker: str, inline: bool) -> None:
    manifest, findings, coverage = canonical_documents()
    scope = {"includePaths": [path], "excludePaths": [path]}
    review = {"explicitExclusions": [{"pattern": path, "reason": "Generated"}]}
    if inline:
        manifest["scan"].update(scope=scope, review={}, reviewState=review)
    else:
        coverage.update(scope, **review)
    finding = findings["findings"][0]
    location = {"path": path, "startLine": 1}
    finding["locations"] = [location]
    finding["codeEvidence"] = [{"id": "source", "label": "Source", "code": "source()", **location}]
    finding["rootCause"] = {"evidenceRefs": ["source"]}

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    label = f'{marker}"{path}"{marker}'
    assert f"- Included paths: {label}" in markdown
    assert f"- Excluded paths: {label}" in markdown
    assert f"- Excluded {label}: Generated" in markdown
    assert f"| Affected lines | {label}:1 |" in markdown
    assert f'{marker}"{path}":1{marker}' in markdown


def test_projection_distinguishes_repeated_spaces_from_ordinary_path_spacing() -> None:
    manifest, findings, coverage = canonical_documents()
    scan = manifest["scan"]
    scan["scope"]["includePaths"] = ["a  b", "a b", " ", "  "]
    scan["review"] = {"excludedPaths": ["src/generated  reports/*.json", "src/fixtures/"]}

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert '- Included paths: `"a  b"`, a b, `" "`, `"  "`' in markdown
    assert '- Excluded `"src/generated  reports/*.json"`: Excluded from review' in markdown
    assert "- Excluded src/fixtures/: Excluded from review" in markdown


def test_projection_keeps_printable_non_ascii_in_quoted_paths() -> None:
    manifest, findings, coverage = canonical_documents()
    coverage["includePaths"] = ["docs/Résumé, final.md", "docs/a\u202eb, c.md"]

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert '- Included paths: `"docs/Résumé, final.md"`, `"docs/a\\u202eb, c.md"`' in markdown


def test_projection_includes_exact_target_identity() -> None:
    manifest, findings, coverage = canonical_documents()
    manifest["scan"]["target"].update(
        {
            "kind": "git_diff",
            "targetId": "repo-1",
            "baseRevision": "base-sha",
            "headRevision": "head-sha",
            "snapshotDigest": "codex-security-snapshot/v1:sha256:" + "a" * 64,
        }
    )

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert "- Target kind: git\\_diff" in markdown
    assert "- Target ID: repo-1" in markdown
    assert "- Revision range: base-sha...head-sha" in markdown
    assert "- Snapshot digest: codex-security-snapshot/v1:sha256:" in markdown


def test_projection_keeps_html_entities_literal_in_markdown() -> None:
    manifest, findings, coverage = canonical_documents()
    findings["findings"][0]["summary"] = "Sanitizer decodes &#x3C;script&#x3E; and &amp;lt;"
    coverage["includePaths"] = ["docs/&lt;b&gt;.md"]

    markdown_text = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert r"Sanitizer decodes \&#x3C;script\&#x3E; and \&amp;lt;" in markdown_text
    assert "- Included paths: `docs/&lt;b&gt;.md`" in markdown_text


def test_projection_preserves_url_entities_in_prose_and_tables():
    links = (
        "http://example.com/`a`?payload=&#x3C;tag&#x3E;&mode=1 "
        "GET/POST(WwW.example.com/?payload=&lt;tag&gt;) "
        "例子.com?first=1&word;=2 "
        "//localhost:8080/?first=1&word;=2"
    )
    markdown = report_with_finding(
        summary=f"R&D decoded &#60;tag&#62;. Reproduce with {links} then compare &amp;.",
        confidence={"level": "high", "rationale": links},
    )
    assert rf"R&D decoded \&#60;tag\&#62;. Reproduce with {links} then compare \&amp;." in markdown
    assert f"| Confidence rationale | {links} |" in markdown


def test_projection_keeps_underscores_in_web_paths_and_escapes_neighboring_markup():
    links = (
        "https://example.com/_next/static https://example.com/__init__.py "
        "https://example.com/\u1c89_x (www.example.com/_api/v1) "
        "!https://example.com/path/_file.py"
    )
    markdown = report_with_finding(
        summary=f"Keep {links} then __init__.py and https://example.com/_api/[text](more).",
        confidence={"level": "high", "rationale": links},
    )
    assert rf"Keep {links} then \_\_init\_\_.py and https://example.com/_api/\[text\]" in markdown
    assert f"| Confidence rationale | {links} |" in markdown


def test_projection_preserves_inline_code_and_intraword_url_underscores() -> None:
    manifest, findings, coverage = canonical_documents()
    findings["findings"][0]["summary"] = (
        "Compare `&amp;` and `https://example.com/?a=1&b=2 &amp;` with "
        "https://example.com/a__b_café_été?first=1&second=2 and a__b_c &amp;. "
        "Keep https://example.com/`a _b_` as written."
    )
    coverage["includePaths"] = [
        "docs/www.example.com/&lt;tag&gt;.md",
        "docs/`&lt;tag&gt;`.md",
        "dir&lt;tag&gt;.example/file.md",
        "dir.example/file&lt;tag&gt;.md",
        "www.example.com/file&amp;.md",
        "`&amp;`",
        "`&amp;.md",
        "file&amp;`",
    ]

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert "Compare `&amp;` and `https://example.com/?a=1&b=2 &amp;`" in markdown
    assert r"https://example.com/a__b_café_été?first=1&second=2 and a\_\_b\_c \&amp;." in markdown
    assert "Keep https://example.com/`a _b_` as written." in markdown
    assert "- Included paths: `docs/www.example.com/&lt;tag&gt;.md`" in markdown
    assert "``docs/`&lt;tag&gt;`.md``" in markdown
    assert "`dir&lt;tag&gt;.example/file.md`" in markdown
    assert "`dir.example/file&lt;tag&gt;.md`" in markdown
    assert "`www.example.com/file&amp;.md`" in markdown
    assert "`` `&amp;` ``" in markdown
    assert "`` `&amp;.md ``" in markdown
    assert "`` file&amp;` ``" in markdown


@pytest.mark.parametrize("status", ["completed", "interrupted"])
def test_projection_explains_informational_only_findings(status: str) -> None:
    manifest, findings, coverage = canonical_documents()
    manifest["scan"]["status"] = status
    findings["findings"][0]["severity"]["level"] = "informational"

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)
    section = markdown.split("## Findings", 1)[1]

    assert "| Reportable findings | 0 |" in markdown
    assert "### No reportable findings" in section
    assert "This report omits details for 1 informational finding." in section
    assert "`findings.json`" in section and "SARIF" in section and "CSV" in section
    assert "No findings" not in section
    assert ("No vulnerability conclusion can be drawn." in section) == (status == "interrupted")
    assert r"Parser \| boundary" not in markdown


def test_deep_projection_counts_omitted_informational_findings() -> None:
    manifest, findings, coverage = canonical_documents()
    coverage["mode"] = "deep_repository"
    reportable = findings["findings"][0]
    for index in range(2):
        findings["findings"].append(
            {
                **reportable,
                "occurrenceId": f"info-{index}",
                "title": f"Informational detail {index}",
                "severity": {"level": "informational"},
            }
        )

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert "| Reportable DSS findings | 1 |" in markdown
    assert "This report omits details for 2 informational findings." in markdown
    assert r"Parser \| boundary" in markdown
    assert "Informational detail" not in markdown


@pytest.mark.parametrize("status", ["completed", "failed", "canceled", "interrupted"])
def test_report_labels_retained_findings_as_partial_after_a_stop(status: str) -> None:
    manifest, findings, coverage = canonical_documents()
    manifest["scan"]["status"] = status

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    _, findings_section = markdown.split("## Findings", 1)
    assert "#finding-1" in findings_section
    intro = findings_section.split("| Finding", 1)[0]
    assert ("partial review" in intro) == (status != "completed")


def test_projection_does_not_claim_completed_gates_for_stopped_scan() -> None:
    manifest, findings, coverage = canonical_documents()
    manifest["scan"]["status"] = "failed"
    findings["findings"] = []

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert "No findings were retained before the scan stopped." in markdown
    assert "survived the canonical discovery, validation" not in markdown
    assert "No vulnerability conclusion can be drawn" in markdown


def test_limit_reasons_remain_deferred_work():
    manifest, findings, coverage = canonical_documents()
    findings["findings"] = []
    reasons = [
        "Validation was deferred because the scan reached its cost limit.",
        (
            "The configured discovery time limit elapsed before any source review completed. "
            "Saved findings and pending review were preserved without a completed reduction."
        ),
    ]
    coverage["deferred"] = [{"id": str(i), "reason": reason} for i, reason in enumerate(reasons)]
    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)
    assert "No findings were reported." in markdown
    assert "This report omits details" not in markdown
    assert "## Open Questions And Follow Up" not in markdown
    deferred = markdown.split("## Deferred Requested Work", 1)[1]
    for reason in reasons:
        assert reason in deferred


def test_projection_separates_deferred_work_from_open_questions() -> None:
    manifest, findings, coverage = canonical_documents()

    coverage["openQuestions"] = [{"question": "Is production authentication enabled?"}]
    coverage["deferred"] = [
        {
            "id": "parser-review",
            "reason": "Parser review incomplete.",
            "paths": ["src/parser.py"],
            "surfaceIds": ["parser-surface"],
        }
    ]

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert "Review deferred unit parser-review" in markdown
    assert "Paths: src/parser.py." in markdown
    assert "Surfaces: parser-surface." in markdown
    deferred_section, optional_section = markdown.split("## Open Questions And Follow Up")
    assert "## Deferred Requested Work" in deferred_section
    assert "Parser review incomplete." in deferred_section
    assert "Is production authentication enabled?" not in deferred_section
    assert "Is production authentication enabled?" in optional_section
    assert "Parser review incomplete." not in optional_section


def test_projection_includes_surface_evidence_receipts() -> None:
    manifest, findings, coverage = canonical_documents()
    coverage["surfaces"] = [
        {
            "id": "parser-surface",
            "label": "Parser",
            "disposition": "no_issue_found",
            "receiptRefs": ["artifacts/receipts/parser.jsonl"],
            "notes": "Reviewed parser entrypoints.",
        }
    ]

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert "Reviewed parser entrypoints. Evidence: artifacts/receipts/parser.jsonl" in markdown


@pytest.mark.parametrize(
    ("source_path", "rendered_location"),
    [
        ("app/api/[id]/route.ts", "`app/api/[id]/route.ts:7`"),
        ("app/api/`id`/route.ts", "``app/api/`id`/route.ts:7``"),
        ("`route`.ts", "`` `route`.ts:7 ``"),
    ],
)
def test_projection_preserves_identifier_text_and_code_path_spelling(
    source_path: str, rendered_location: str
) -> None:
    markdown = report_with_finding(
        title="__proto__ pollution",
        validation={"evidenceRefs": ["source"]},
        codeEvidence=[
            {
                "id": "source",
                "label": "Source control",
                "path": source_path,
                "startLine": 7,
                "code": "handle(request)",
                "explanation": "A source-backed operation.",
            }
        ],
    )
    assert "\\_\\_proto\\_\\_ pollution" in markdown
    assert rendered_location in markdown


@pytest.mark.parametrize(
    ("bounds", "rendered_location"),
    [
        ({"startLine": 37, "endLine": None}, "`src/evidence.py:37`"),
        ({"startLine": 48, "endLine": 47}, "`src/evidence.py:48`"),
        ({"startLine": 59, "endLine": "60"}, "`src/evidence.py:59`"),
        ({"startLine": 37, "endLine": True}, "`src/evidence.py:37`"),
        ({"startLine": True, "endLine": 4}, "`src/evidence.py`"),
        ({"startLine": 0}, "`src/evidence.py`"),
        ({"startLine": -1}, "`src/evidence.py`"),
    ],
)
def test_projection_normalizes_invalid_legacy_code_evidence_bounds(
    bounds: dict[str, object], rendered_location: str
) -> None:
    markdown = report_with_finding(
        validation={"evidenceRefs": ["source"]},
        code_evidence=[
            {
                "id": "source",
                "label": "Source control",
                "path": "src/evidence.py",
                **bounds,
                "code": "handle(request)",
            }
        ],
    )
    assert rendered_location in markdown
