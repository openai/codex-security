"""Deferred follow-up text retains the exact recorded repository paths."""

import pytest
from test_report_projection import PROJECTION, canonical_documents


@pytest.mark.cross_platform
def test_deferred_report_quotes_paths_that_have_spaces_and_commas() -> None:
    manifest, findings, coverage = canonical_documents()
    coverage["deferred"] = [
        {
            "id": "queue-review",
            "reason": "Review the remaining configuration files.",
            "paths": ["src/queue  options.py", "src/queue,extra.py"],
            "surfaceIds": ["queue"],
        }
    ]

    markdown = PROJECTION.build_report_markdown(manifest, findings, coverage)

    assert 'Paths: `"src/queue  options.py"`, `"src/queue,extra.py"`.' in markdown
    assert "Surfaces: queue." in markdown
