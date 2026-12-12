"""End-to-end checks for the read-only agent exposure workflow."""

import hashlib
import json
import subprocess
import sys

import pytest
from workbench_test_support import load_script

HELPER = load_script("agent_exposure")
pytestmark = pytest.mark.cross_platform


def run(target, output, *options):
    return subprocess.run(
        [sys.executable, "-I", "-B", HELPER.__file__, str(target), str(output), *options],
        capture_output=True,
        text=True,
    )


def test_source_end_to_end_without_importing_target(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    source = target / "app.py"
    source.write_text(
        "raise RuntimeError('never import this file')\n"
        "agent = Agent(tools=[read_issue, read_file, post_comment])\n",
        encoding="utf-8",
    )
    output = tmp_path / "first"
    result = run(target, output)
    assert result.returncode == 0, result.stderr
    records = json.loads((output / "agent-exposures.json").read_text("utf-8"))
    assert records["decision"] == {"risk": "review", "coverage": "hold"}
    assert records["validation"] == "not-tested"
    assert records["inputs"][0]["sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
    assert records["exposures"][0]["routes"][0]["state"] == "possible"
    assert "app.py:2" in (output / "report.md").read_text("utf-8")
    assert "app.py:2" in (output / "report.html").read_text("utf-8")
    assert HELPER.assess(target) == records
    source.write_text("\n" + source.read_text("utf-8"), encoding="utf-8")
    moved = HELPER.assess(target)
    assert moved["snapshotId"] != records["snapshotId"]
    assert moved["exposures"][0]["id"] == records["exposures"][0]["id"]
    assert run(target, output).returncode == 2
    assert run(target, target / "results").returncode == 2
    assert list(target.iterdir()) == [source]


def test_unparsed_sources_leave_coverage_open(tmp_path):
    (tmp_path / "broken.py").write_text("def (", encoding="utf-8")
    report = HELPER.assess(tmp_path)
    assert not report["exposures"]
    assert "SyntaxError" in " ".join(report["coverage"]["gaps"])
    assert report["decision"] == {"risk": "review", "coverage": "hold"}


def test_source_does_not_follow_external_link(tmp_path):
    root = tmp_path / "target"
    root.mkdir()
    outside = tmp_path / "elsewhere.py"
    outside.write_text("Agent(tools=[read_inbox,send_mail])", encoding="utf-8")
    try:
        (root / "link.py").symlink_to(outside)
    except OSError:
        pytest.skip("Creating symlinks is unavailable")
    report = HELPER.assess(root)
    assert not report["inputs"]
    assert not report["contexts"]
    assert any("link.py" in gap for gap in report["coverage"]["gaps"])


def tools():
    return [
        {"name": "inbox.read", "roles": ["untrusted", "private"]},
        {"name": "post", "roles": ["outbound"], "control": "deny", "audience": "public"},
        {"name": "attach", "roles": ["outbound"], "control": "allow", "audience": "public"},
    ]


def context(name, entries):
    return {"name": name, "tools": entries, "expectedTools": [entry["name"] for entry in entries]}


def snapshot(tmp_path, *contexts):
    inventory = {
        "schemaVersion": 1,
        "contexts": contexts,
        "expectedContexts": [item["name"] for item in contexts],
    }
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(inventory), encoding="utf-8")
    return HELPER.assess(tmp_path, path)


@pytest.mark.parametrize(
    ("control", "risk", "coverage", "state"),
    [
        ("allow", "block", "pass", "declared-open"),
        ("monitor", "block", "pass", "declared-open"),
        ("deny", "no-open-path", "pass", "declared-denied"),
        ("approval", "review", "pass", "approval-required"),
        ("unknown", "review", "hold", "possible"),
    ],
)
def test_controls_apply_per_outbound_route(tmp_path, control, risk, coverage, state):
    entries = tools()
    entries[2]["control"] = control
    report = snapshot(tmp_path, context("support", entries))
    assert report["decision"] == {"risk": risk, "coverage": coverage}
    assert len(report["exposures"]) == 1
    routes = report["exposures"][0]["routes"]
    assert [route["state"] for route in routes] == ["declared-denied", state]


def test_never_compose_isolated_contexts(tmp_path):
    entries = tools()
    report = snapshot(tmp_path, context("reader", entries[:1]), context("writer", entries[1:]))
    assert not report["exposures"]
    assert report["decision"] == {"risk": "no-open-path", "coverage": "pass"}


def test_missing_tool_does_not_clear_known_risk(tmp_path):
    item = context("reviewer", tools())
    item["expectedTools"].append("unavailable")
    report = snapshot(tmp_path, item)
    assert report["decision"] == {"risk": "block", "coverage": "hold"}
    assert "missing unavailable" in report["contexts"][0]["gaps"][0]
    del item["tools"][2]["audience"]
    report = snapshot(tmp_path, item)
    assert report["decision"] == {"risk": "review", "coverage": "hold"}


@pytest.mark.parametrize(
    "extra",
    [
        {"control": "denied"},
        {"roles": ["typo"]},
        {"name": "post"},
        {"controlOverride": "deny"},
    ],
)
def test_ambiguous_or_misspelled_policies_are_rejected(tmp_path, extra):
    entries = tools()
    entries[2].update(extra)
    with pytest.raises(ValueError):
        snapshot(tmp_path, context("reviewer", entries))


def test_duplicate_json_keys_do_not_replace_policy(tmp_path):
    path = tmp_path / "inventory.json"
    path.write_text('{"schemaVersion": 1, "contexts": [], "contexts": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate snapshot key"):
        HELPER.assess(tmp_path, path)
