"""Exercise the shipped research layout and native encryption evidence contracts."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

PLUGIN = Path(__file__).resolve().parents[1]
REPOSITORY = PLUGIN.parents[1]
SKILL = PLUGIN / "skills" / "encryption-pqc-audit"
pytestmark = pytest.mark.cross_platform


def read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_guidance_parts_preserve_reviewed_records_and_ship_together() -> None:
    shipped = set(read(PLUGIN / "plugin-files.json")["shippedExact"])
    observed = {}
    for kind in ("catalog", "cache"):
        index = read(SKILL / "references" / f"guidance-{kind}.json")
        records = [] if kind == "catalog" else {}
        for part in index["parts"]:
            path = SKILL / "references" / part["path"]
            content = path.read_bytes()
            assert digest(content) == part["sha256"]
            assert path.relative_to(PLUGIN).as_posix() in shipped
            # This is the upstream source-import contract, not an audit-input limit.
            assert len(content) <= 150_000
            values = read(path)["sources"]
            ids = [value["id"] for value in values] if kind == "catalog" else list(values)
            assert ids == part["source_ids"]
            if kind == "catalog":
                records.extend(values)
            else:
                assert not set(records).intersection(values)
                records.update(values)
        assert len(records) == index["source_count"]
        canonical = json.dumps(
            records, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        assert digest(canonical) == index["source_semantic_sha256"]
        observed[kind] = records
    ids = [source["id"] for source in observed["catalog"]]
    assert len(ids) == len(set(ids))
    assert set(ids) == set(observed["cache"])
    required = {"url", "revision", "publication_status", "authority_type", "scope", "applicability"}
    assert all(required <= source.keys() for source in observed["catalog"])


def test_encryption_examples_use_current_native_contracts(tmp_path: Path) -> None:
    output = tmp_path / "contracts.json"
    subprocess.run(
        [
            sys.executable,
            str(REPOSITORY / "evals/encryption-pqc-audit/host-integration/check_contracts.py"),
            "--proposal",
            str(REPOSITORY),
            "--host-plugin",
            str(PLUGIN),
            "--output",
            str(output),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    receipt = read(output)
    assert receipt["tests"] >= 1
    assert receipt["failures"] == receipt["errors"] == receipt["skipped"] == 0
    assert receipt["synthetic_only"] is True
    assert receipt["network_used"] is False
