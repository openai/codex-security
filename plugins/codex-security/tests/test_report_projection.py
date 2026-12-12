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


@pytest.mark.parametrize("external", [False, True], ids=["inline", "coverage"])
@pytest.mark.parametrize("distinct", [False, True], ids=["same-model", "additional-model"])
def test_report_points_to_saved_distinct_worker_models(external, distinct):
    manifest, findings, coverage = canonical_documents()
    scan = manifest["scan"]
    scan["review"] = {}
    coverage["includePaths"] = ["external"]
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
    included = "external" if external else "src/"
    assert f"- Included paths: {included}" in markdown.splitlines()


def report(*findings, scan=None, coverage=None) -> str:
    manifest, document, state = canonical_documents()
    template = document["findings"][0]
    manifest["scan"].update(scan or {})
    state.update(coverage or {})
    document["findings"] = [
        {**template, "occurrenceId": f"occ-{i}", **finding} for i, finding in enumerate(findings)
    ]
    return PROJECTION.build_report_markdown(manifest, document, state)


def section(markdown: str, heading: str) -> str:
    return markdown.split(f"#### {heading}\n", 1)[1].split("\n#### ", 1)[0].strip()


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
    markdown = report(
        {"summary": f" {marker} ", "remediation": marker, "remediationTests": [marker, "--flag"]}
    )
    for heading in ("Summary", "Remediation"):
        assert section(markdown, heading).splitlines()[0] == escaped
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
    markdown = report(
        {
            **original,
            "writeup": writeup,
            "provenance": {
                "sourceFindings": [{"id": str(i), "finding": f} for i, f in enumerate(sources)]
            },
        }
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


def test_each_section_renders_the_code_evidence_it_references():
    code = "```\n### [2] Heading inside reviewed source\n```"
    markdown = report(
        {
            "summary": "`route/set` forwards `routeName` to `RouteTable::set_route()`.",
            "codeEvidence": [
                {
                    "id": "shared",
                    "label": "Reserved names",
                    "path": "docs/security.md",
                    "startLine": 25,
                    "endLine": 29,
                    "language": "markdown",
                    "code": code,
                    "explanation": "`owner` is reserved.",
                },
                {"id": "entry", "code": "entry()"},
                {"id": "flow", "code": "flow()"},
                {"id": "sink", "code": "sink()"},
                {"id": "legacy", "code": "legacy()"},
                {"id": "unused", "code": "unused()"},
            ],
            "root_cause": {"summary": "Reserved names are writable.", "evidence_refs": "shared"},
            "validation": {"evidenceRefs": ["shared", "shared"]},
            "attackPath": {
                "evidenceRefs": ["shared", "entry"],
                "dataflow": {"evidenceRefs": [], "evidence_refs": "flow"},
                "reachability": {"evidenceRefs": ["sink"], "evidence_refs": "legacy"},
            },
        }
    )
    assert "`route/set` forwards `routeName`" in section(markdown, "Summary")
    block = f"````markdown\n{code}\n````"
    assert markdown.count(block) == 3
    for name in ("Root Cause", "Validation", "Dataflow"):
        text = section(markdown, name)
        assert "**Reserved names** — `docs/security.md:25-29`" in text
        assert "`owner` is reserved." in text
        assert block in text
    for name, snippets in (
        ("Dataflow", ["entry()", "flow()"]),
        ("Reachability", ["sink()", "legacy()"]),
    ):
        for snippet in snippets:
            assert snippet in section(markdown, name)
            assert markdown.count(snippet) == 1
    assert "unused()" not in markdown


def test_report_combines_canonical_and_legacy_attack_path_fields():
    markdown = report(
        {
            "rootCause": "The authorization check runs after the privileged `write`.",
            "attackPath": {
                "summary": "An uploader can trigger parse_file.",
                "dataFlow": {
                    "summary": ["malformed"],
                    "source": "upload",
                    "transformations": ["decode entry", "parse *input*"],
                },
                "dataflow": {
                    "summary": "request -> extraction",
                    "source": "older source",
                    "transformations": ["dispatch extraction", "decode entry"],
                },
                "data_flow": {"sink": "filesystem", "transformations": None},
                "steps": ["Upload an archive.", "Trigger extraction."],
                "preconditions": ["Active service.", "Uploader account."],
                "reachability": {"preconditions": ["Uploader account.", "Automatic extraction."]},
            },
        }
    )
    assert (
        section(markdown, "Root Cause")
        == "The authorization check runs after the privileged `write`."
    )
    flow = section(markdown, "Dataflow")
    assert flow.startswith(r"request -\> extraction")
    assert "- **Source:** upload" in flow and "- **Sink:** filesystem" in flow
    assert "older source" not in flow
    assert "Attack steps:\n- Upload an archive.\n- Trigger extraction." in flow
    assert flow.count("- decode entry") == 1
    assert r"- parse \*input\*" in flow and "- dispatch extraction" in flow
    reach = section(markdown, "Reachability")
    assert reach.startswith(r"An uploader can trigger parse\_file.")
    for condition in ("Active service.", "Uploader account.", "Automatic extraction."):
        assert reach.count(f"- {condition}") == 1


def test_typed_outcomes_and_assessments_reach_their_sections():
    markdown = report(
        {
            "validation": {
                "status": "validated",
                "disposition": "reported",
                "result": "Write confirmed",
            },
            "attackPath": {
                "impact": {"level": "low", "rationale": "File write", "why": "Uncontained"},
                "likelihood": "Reachable by uploaders",
                "dataflow": {"source": "Entry name", "sink": "Destination", "outcome": "Overwrite"},
                "reachability": {"source": "Upload", "sink": "Write"},
            },
        }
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
    markdown = report(
        {
            "attackPath": {
                "steps": ["Upload archive", "Trigger extraction"],
                "assumptions": ["Automatic extraction"],
                "blindspots": ["External sandbox"],
                "controls": ["Authenticated uploads"],
                "limitations": ["Static validation"],
                "preconditions": ["Enabled", "Upload allowed"],
                "reachability": {"preconditions": ["Upload allowed", "Archive accepted"]},
            }
        }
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


@pytest.mark.parametrize("missing_summary", [" ", 42])
def test_projection_combines_text_and_evidence_from_both_root_cause_aliases(missing_summary):
    markdown = report(
        {
            "rootCause": {
                "summary": missing_summary,
                "code": "\t",
                "language": "text",
                "evidenceRefs": ["canonical"],
                "codeEvidence": [{"id": "embedded", "code": "embedded()"}],
            },
            "root_cause": {
                "summary": "Unchecked write.",
                "code": "write(payload)",
                "language": "python",
                "evidence_refs": "legacy",
                "codeEvidence": [{"id": "inline", "code": "inline()"}],
            },
            "codeEvidence": [{"id": "canonical", "code": "lookup()"}],
            "code_evidence": [{"id": "legacy", "code": "older()"}],
        }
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
    markdown = report({"attackPath": {**flow, "reachability": "Uploader"}})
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
            ("DSS-079-two", "two", "medium"),
            ("DSS-079-one", "one", "high"),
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
        detail = markdown.split(f'<a id="finding-{index}"></a>', 1)[1].split('<a id="finding-', 1)[
            0
        ]
        assert f"[detailed technical write-up](findings/{suffix}/{suffix}.md)" in detail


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
    coverage["mode"] = "scoped_path"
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


def test_report_id_alone_selects_scoped_grouping_and_repeated_labels_use_instances():
    rows = [
        {"extensions": {"reportId": "shared"}, "identity": {"instance": name}}
        for name in ("read", "write")
    ]
    markdown = report(*rows, coverage={"mode": "scoped_path"})
    assert "| Reportable DSS findings | 1 |" in markdown
    assert "| [read](#finding-1)<br>[write](#finding-2) |" in markdown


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
        report({"writeup": {"reportPath": path}})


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
    markdown = report(
        {
            "title": "Parser ](https://example.com) [boundary",
            "summary": '<img src="x" onerror="alert(1)">',
            "remediation": "[Open report](file:///tmp/report.md)",
        }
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


@pytest.mark.parametrize("inline", [False, True])
def test_ambiguous_literal_paths_match_scope_locations_and_code_evidence(inline):
    paths = {" ": "`", "a  b": "`", "a,b.ts": "`", " a`b ": "``", "a``b,c": "```"}
    locations = [{"path": path, "startLine": line} for line, path in enumerate(paths, 1)]
    scope = {
        "includePaths": list(paths),
        "excludePaths": [
            "docs/Résumé, final.md",
            "docs/a\u202eb, c.md",
            "a  b",
            "a b",
            "  ",
            " service ",
        ],
    }
    review = {"explicitExclusions": [{"pattern": path, "reason": "Generated"} for path in paths]}
    markdown = report(
        {
            "locations": locations,
            "rootCause": {
                "codeEvidence": [
                    {**item, "code": f"source({item['startLine']})"} for item in locations
                ]
            },
        },
        scan={"scope": scope, "review": {}, "reviewState": review} if inline else None,
        coverage=None if inline else {**scope, **review},
    )
    quoted = [f'{marker}"{path}"{marker}' for path, marker in paths.items()]
    assert f"- Included paths: {', '.join(quoted)}" in markdown
    assert (
        '- Excluded paths: `"docs/Résumé, final.md"`, `"docs/a\\u202eb, c.md"`, `"a  b"`, a b, `"  "`, `" service "`'
        in markdown
    )
    for label in quoted:
        assert f"- Excluded {label}: Generated" in markdown
    affected = ", ".join(f"{path}:{line}" for line, path in enumerate(quoted, 1))
    assert f"| Affected lines | {affected} |" in markdown
    cause = section(markdown, "Root Cause")
    for line, (path, marker) in enumerate(paths.items(), 1):
        assert f'{marker}"{path}":{line}{marker}' in cause


def test_scope_identifies_the_exact_target_and_revision_range():
    digest = "codex-security-snapshot/v1:sha256:" + "a" * 64
    target = {
        "displayName": "checkout",
        "kind": "git_diff",
        "targetId": "repo-1",
        "baseRevision": "base-sha",
        "headRevision": "head-sha",
        "snapshotDigest": digest,
    }
    scope = {"artifactsReviewed": ["bundle.tar"], "context": "Release review."}
    excluded = {"pattern": "examples/", "reason": "Synthetic sources."}
    markdown = report(
        scan={"target": target, "scope": scope}, coverage={"explicitExclusions": [excluded]}
    )
    assert "- Artifacts reviewed: bundle.tar" in markdown
    assert "- Scan context: Release review." in markdown
    assert "Excluded examples/: Synthetic sources." in markdown
    assert "- Target kind: git\\_diff" in markdown
    assert "- Target ID: repo-1" in markdown
    assert "- Revision range: base-sha...head-sha" in markdown
    assert f"- Snapshot digest: {digest}" in markdown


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
    markdown = report(
        {
            "summary": f"R&D decoded &#60;tag&#62;. Reproduce with {links} then compare &amp;.",
            "confidence": {"level": "high", "rationale": links},
        }
    )
    assert rf"R&D decoded \&#60;tag\&#62;. Reproduce with {links} then compare \&amp;." in markdown
    assert f"| Confidence rationale | {links} |" in markdown


def test_projection_keeps_underscores_in_web_paths_and_escapes_neighboring_markup():
    links = (
        "https://example.com/_next/static https://example.com/__init__.py "
        "https://example.com/\u1c89_x (www.example.com/_api/v1) "
        "!https://example.com/path/_file.py"
    )
    markdown = report(
        {
            "summary": f"Keep {links} then __init__.py and https://example.com/_api/[text](more).",
            "confidence": {"level": "high", "rationale": links},
        }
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


def test_deferred_work_remains_actionable_even_in_an_empty_report():
    reasons = {
        "parser": "Validation was deferred because the scan reached its cost limit.",
        "queue": (
            "The configured discovery time limit elapsed before any source review completed. "
            "Saved findings and pending review were preserved without a completed reduction."
        ),
        "proxy": "The parser runtime could not be inspected in this environment.",
    }
    deferred = [
        {"id": name, "reason": reason, "paths": [f"src/{name}.py"]}
        for name, reason in reasons.items()
    ]
    markdown = report(coverage={"deferred": deferred})
    assert "No findings were reported." in markdown
    assert "omits details" not in markdown and "## Open Questions" not in markdown
    work = markdown.split("## Deferred Requested Work")[1]
    for name, reason in reasons.items():
        prompt = work.split(f"- {reason}\n", 1)[1].splitlines()[0]
        assert f"Review deferred unit {name}" in prompt and f"Paths: src/{name}.py." in prompt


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


def test_legacy_code_locations_preserve_literal_paths_and_skip_invalid_line_numbers():
    locations = [
        ("app/api/[id]/route.ts", 37, None, "`app/api/[id]/route.ts:37`"),
        ("app/api/`id`/route.ts", 48, 47, "``app/api/`id`/route.ts:48``"),
        ("`route`.ts", 59, "60", "`` `route`.ts:59 ``"),
        ("flag", True, 4, "`flag`"),
        ("zero", 0, None, "`zero`"),
        ("negative", -1, None, "`negative`"),
        ("end", 37, True, "`end:37`"),
    ]
    catalog = [
        {
            "id": path,
            "path": path,
            "startLine": start,
            "endLine": end,
            "label": f"Sample {n}",
            "code": "handle(request)",
        }
        for n, (path, start, end, _) in enumerate(locations)
    ]
    markdown = report(
        {
            "title": "__proto__ pollution",
            "code_evidence": catalog,
            "validation": {"evidenceRefs": [row["id"] for row in catalog]},
        }
    )
    assert r"\_\_proto\_\_ pollution" in markdown
    rendered = section(markdown, "Validation")
    for n, (_, _, _, expected) in enumerate(locations):
        assert f"**Sample {n}** — {expected}" in rendered
