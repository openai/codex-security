"""Check how saved review exclusion patterns appear in the Markdown report."""

import pytest
from test_report_projection import PROJECTION, canonical_documents

pytestmark = pytest.mark.cross_platform


@pytest.mark.parametrize("inline", [False, True], ids=["legacy", "inline"])
def test_report_keeps_exact_explicit_exclusion_patterns(inline):
    manifest, findings, coverage = canonical_documents()
    exclusions = [
        {"pattern": "src/generated  reports/*.json", "reason": "Generated reports"},
        {"pattern": "src/fixtures/", "reason": "Test fixtures"},
    ]
    if inline:
        manifest["scan"]["review"] = {}
        manifest["scan"]["reviewState"] = {"explicitExclusions": exclusions}
    else:
        coverage["explicitExclusions"] = exclusions

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert (
        '- Excluded `"src/generated  reports/*.json"`: Generated reports' in markdown.splitlines()
    )
    assert "- Excluded src/fixtures/: Test fixtures" in markdown.splitlines()
