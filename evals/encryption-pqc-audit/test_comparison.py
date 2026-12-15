"""Regression checks with synthetic judgments. No model or application is run."""

import tempfile
import unittest
from pathlib import Path

import comparison


def judgments(trials=3):
    suite, fixture_hash = comparison.verify()
    rule_hash = comparison.sha((comparison.ROOT / "decision-rule.json").read_bytes())
    runs = []
    for case in suite["cases"]:
        for arm in ("model-baseline", "model-skill"):
            for trial in range(trials):
                runs.append(
                    {
                        "arm": arm,
                        "case_id": case["id"],
                        "trial_id": str(trial),
                        "status": "completed",
                        "model_id": "synthetic",
                        "model_id_verified": True,
                        "host": "test",
                        "access_treatment": "offline",
                        "settings": {},
                        "tools": [],
                        "independent_execution": True,
                        "ordinary_tool_policy_sha256": "a" * 64,
                        "fixture_manifest_sha256": fixture_hash,
                        "decision_rule_sha256": rule_hash,
                        "prompt_sha256": comparison.sha(case["prompt"].encode()),
                        "skill_sha256": "b" * 64 if arm == "model-skill" else None,
                        "duration_seconds": 0,
                        "reviewer": "test",
                        "output_sha256": "c" * 64,
                        "adjudication": {
                            "true_positive_ids": case["positive_ids"],
                            "evidence_refs": ["synthetic"],
                            "false_positives": [],
                            "unsupported_claims": [],
                            "checks": dict.fromkeys(case["checks"], "passed"),
                            "forbidden_claims": dict.fromkeys(case["forbidden_claims"], "absent"),
                        },
                    }
                )
    return {"schema_version": 2, "runs": runs}


def add_trial(document, case_id):
    rows = [
        dict(row, trial_id="extra")
        for row in document["runs"]
        if row["case_id"] == case_id and row["trial_id"] == "0"
    ]
    document["runs"].extend(rows)


class ComparisonTests(unittest.TestCase):
    def test_extra_unpaired_case_trial_does_not_create_pair_results(self):
        document = judgments()
        add_trial(document, "key-lifecycle")
        pairs = comparison.score(document)["paired_results"]
        self.assertFalse(any(pair["trial_id"] == "extra" for pair in pairs))
        self.assertEqual(comparison.decide(document, "skill-value")["status"], "needs-human-review")

    def test_extra_pair_trial_needs_both_members(self):
        document = judgments()
        pair = comparison.verify()[0]["paired_cases"][0]
        left, right = pair["case_ids"]
        add_trial(document, left)
        decision = comparison.decide(document, "skill-value")
        self.assertEqual(decision["status"], "blocked")
        self.assertEqual(len(decision["reasons"]), 1)
        self.assertIn(pair["id"], decision["reasons"][0])
        add_trial(document, right)
        self.assertEqual(comparison.decide(document, "skill-value")["status"], "needs-human-review")

    def test_large_judgment_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "judgments.json"
            path.write_bytes(comparison.canonical(judgments(250)))
            decision = comparison.decide(comparison.read(path), "skill-value")
            self.assertEqual(decision["status"], "needs-human-review")
