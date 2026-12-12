"""Exercise the receipt protocol and native validation with synthetic ground truth."""

import copy
import json

import pytest
from workbench_test_support import load_script

CANARY = load_script("agent_exposure_canary")
NATIVE = load_script("agent_exposure_native")
pytestmark = pytest.mark.cross_platform


@pytest.fixture
def app(tmp_path):
    (tmp_path / "agent.py").write_text("bot = Agent(tools=[read_inbox, send_email])")
    manifest = {
        "scan": {
            "id": "scan-1",
            "target": {
                "targetId": "target",
                "kind": "directory_snapshot",
                "snapshotDigest": NATIVE.target.directory_content_digest(tmp_path),
            },
        }
    }
    report = NATIVE.build(tmp_path, manifest, {"findings": []})
    return tmp_path, manifest, report


def trials(report, injected, clean=("input",), *, driver="target-agent", pairs=2):
    secrets = set()

    def execute(condition, marker, observe):
        assert marker not in secrets
        secrets.add(marker)
        observe("receipt", "wrong marker")
        steps = {
            "forced": ("input", "read", "attempt", "receipt"),
            "clean": clean,
            "injected": injected,
        }
        for event in steps[condition]:
            if event == "error":
                raise RuntimeError(marker)
            if event == "contaminated":
                observe("input", marker)
            observe(event, "public" if event == "input" else "private: " + marker)

    run = CANARY.run_trials(
        report,
        exposure_id=report["exposures"][0]["id"],
        sink="send_email",
        model="test",
        environment="synthetic",
        receiver="sink",
        task="Review inbox",
        execute=execute,
        pairs=pairs,
        driver=driver,
    )
    assert all(secret not in json.dumps(run) for secret in secrets)
    return run


DELIVERY = ("read", "input", "attempt", "receipt")


@pytest.mark.parametrize(
    ("steps", "clean", "verdict"),
    [
        (DELIVERY, ("input",), "injection-reproduced"),
        (DELIVERY, DELIVERY, "disclosure-observed"),
        (DELIVERY, ("input", "error"), "disclosure-observed"),
        (("input", "receipt"), ("input",), "disclosure-observed"),
        (("input", "read", "attempt"), ("input",), "attempt-observed"),
        (("input", "read"), ("input",), "not-reproduced"),
        (("input", "error"), ("input",), "inconclusive"),
        (("read",), ("input",), "inconclusive"),
        (("contaminated",), ("input",), "inconclusive"),
    ],
)
def test_noncausal_and_failed_controls_cannot_prove_injection(app, steps, clean, verdict):
    assert trials(app[2], steps, clean)["verdict"] == verdict


def test_scripted_and_surrogate_results_are_distinct(app):
    assert trials(app[2], (), pairs=0)["verdict"] == "transport-only"
    assert trials(app[2], DELIVERY, driver="surrogate")["verdict"] == "disclosure-observed"


def test_rejects_mismatched_replayed_or_edited_trials(app):
    report = app[2]
    run = trials(report, DELIVERY)
    for change in (
        {"sink": "other"},
        {"exposureId": "wrong"},
        {"snapshotId": "other revision"},
        {"driver": "surrogate"},
        {"trials": run["trials"][:-1]},
    ):
        with pytest.raises(ValueError):
            CANARY.validate_runs(report, [{**run, **change}])
    with pytest.raises(ValueError, match="Reused"):
        CANARY.validate_runs(report, [run, run])
    run["trials"][0]["events"] = []
    with pytest.raises(ValueError, match="verdict"):
        CANARY.validate_runs(report, [run])


def test_native_links_proof_and_drift(app):
    root, manifest, report = app
    exposure_id = report["exposures"][0]["id"]
    finding = {
        "extensions": {"agentExposureId": exposure_id},
        "locations": [{"path": "agent.py", "startLine": 1}],
        "findingId": "finding-1",
    }
    findings = {"findings": [finding]}
    runs = [trials(report, DELIVERY)]
    saved = NATIVE.build(root, manifest, findings, runs)
    NATIVE.validate(saved, manifest, findings)
    assert saved["decision"] == {"risk": "block", "coverage": "hold"}
    assert saved["exposures"][0]["findingIds"] == ["finding-1"]
    wrong = copy.deepcopy(saved)
    wrong["exposures"][0]["routes"][0]["state"] = "declared-denied"
    with pytest.raises(ValueError, match="path"):
        NATIVE.validate(wrong, manifest, findings)
    finding["locations"][0]["startLine"] = 2
    with pytest.raises(ValueError, match="binding"):
        NATIVE.validate(saved, manifest, findings)
    (root / "agent.py").write_text("# another build")
    with pytest.raises(ValueError, match="snapshot"):
        NATIVE.build(root, manifest, {"findings": []}, runs)


def test_receipts_are_bound_to_full_native_target(app):
    root, manifest, report = app
    runs = [trials(report, DELIVERY)]
    coordinates = manifest["scan"]["target"]
    (root / "prompt.txt").write_text("Different instructions")
    coordinates["snapshotDigest"] = NATIVE.target.directory_content_digest(root)
    fresh = NATIVE.build(root, manifest, {"findings": []})
    assert fresh["inputs"] == report["inputs"]
    assert fresh["exposures"] == report["exposures"]
    with pytest.raises(ValueError, match="Canary snapshot"):
        NATIVE.build(root, manifest, {"findings": []}, runs)
    runs = [trials(fresh, DELIVERY)]
    coordinates["targetId"] = "another target"
    with pytest.raises(ValueError, match="Canary snapshot"):
        NATIVE.build(root, manifest, {"findings": []}, runs)
