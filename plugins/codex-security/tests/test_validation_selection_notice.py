"""Check that scan setup names the destination of the selected validation provider."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from workbench_setup import validation_selection  # noqa: E402


def test_tenzai_notice_names_the_target_and_what_is_sent():
    selection = validation_selection(
        {
            "validation": {
                "provider": "Tenzai",
                "tenzai": {
                    "target_url": "https://staging.example.test/",
                    "application_id": "synthetic",
                },
            }
        }
    )

    assert selection["validationProvider"] == "tenzai"
    assert "https://staging.example.test/" in selection["validationNotice"]
    assert "synthetic" in selection["validationNotice"]
    assert "secrets" in selection["validationNotice"]
    assert "Continuum" not in selection["validationNotice"]


def test_continuum_notice_still_names_its_environment():
    selection = validation_selection(
        {
            "validation": {
                "provider": "continuum",
                "continuum": {"environment_id": "synthetic-environment"},
            }
        }
    )

    assert "synthetic-environment" in selection["validationNotice"]
