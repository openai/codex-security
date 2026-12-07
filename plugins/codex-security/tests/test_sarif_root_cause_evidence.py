"""Check that SARIF can link source locations saved in root-cause evidence."""

import json
from pathlib import Path

import pytest
from workbench_test_support import load_script

FINALIZER = load_script("finalize_scan_contract", module_name="sarif_root_cause_finalizer")
EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "legacy-completed-scan"


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("section", "evidence_key"),
    [
        ("rootCause", "codeEvidence"),
        ("root_cause", "code_evidence"),
    ],
)
def test_sarif_includes_locations_from_embedded_root_cause_evidence(section, evidence_key):
    manifest = json.loads((EXAMPLE / "scan-manifest.json").read_text(encoding="utf-8"))
    findings = json.loads((EXAMPLE / "findings.json").read_text(encoding="utf-8"))
    findings["findings"][0][section] = {
        "summary": "A synthetic example.",
        evidence_key: [
            {
                "id": "recorded-call",
                "path": "src/example file.py",
                "startLine": 7,
                "endLine": 9,
                "code": "example()",
            },
        ],
    }

    result = FINALIZER.build_sarif(manifest, findings)["runs"][0]["results"][0]

    assert {
        "physicalLocation": {
            "artifactLocation": {"uri": "src/example%20file.py"},
            "region": {"startLine": 7, "endLine": 9},
        },
        "message": {"text": "evidence:recorded-call"},
    } in result["locations"]
    assert "example()" not in result["message"]["text"]
