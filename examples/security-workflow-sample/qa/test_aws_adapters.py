"""Checks for the entry points used by the AWS Lambda deployment."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.lambda_handler import handler as order_handler
from deployment.aws.package import package
from deployment.services.analytics.worker import handler as analytics_handler
from deployment.services.billing.service import handler as billing_handler


class LambdaEntryPoints(unittest.TestCase):
    def get(self, path, token=None, query=""):
        headers = {"authorization": f"Bearer {token}"} if token else {}
        response = order_handler(
            {
                "rawPath": path,
                "rawQueryString": query,
                "headers": headers,
                "requestContext": {"http": {"method": "GET"}},
            },
            None,
        )
        return response["statusCode"], json.loads(response["body"])

    def test_order_api_preserves_synthetic_findings(self):
        self.assertEqual(self.get("/api/orders")[0], 401)
        status, own = self.get("/api/orders", "demo-acme")
        self.assertEqual(status, 200)
        self.assertEqual([row["id"] for row in own["orders"]], ["A-101", "A-102"])
        status, other = self.get("/api/orders/B-201", "demo-acme")
        self.assertEqual(status, 200)
        self.assertEqual(other["order"]["tenant_id"], "beacon")
        _, normal = self.get("/api/reports/orders", "demo-acme", "region=west")
        self.assertEqual([row["id"] for row in normal["orders"]], ["A-101"])
        query = "region=" + quote("absent' OR 1=1 --", safe="")
        status, report = self.get("/api/reports/orders", "demo-acme", query)
        self.assertEqual(status, 200)
        self.assertEqual(len(report["orders"]), 6)
        self.assertEqual(
            {row["tenant_id"] for row in report["orders"]},
            {"acme", "beacon", "cedar"},
        )

    def test_negative_controls_have_deployed_entry_points(self):
        with patch.dict("os.environ", {"AUTHORIZED_TENANT_ID": "acme"}):
            balance = billing_handler({"authorized_tenant_id": "beacon"}, None)
        self.assertEqual(balance, {"tenant_id": "acme", "balance_cents": 500})
        self.assertEqual(analytics_handler({}, None), {"acme_order_count": 2})

    def test_packaged_handlers_run_without_the_checkout_or_qa_files(self):
        handlers = {
            "order": ("app.lambda_handler", "statusCode", 401),
            "billing": ("service", "balance_cents", 500),
            "analytics": ("worker", "acme_order_count", 2),
        }
        invoke = """
import json, sys
from importlib import import_module
sys.path.insert(0, sys.argv[1])
handler = import_module(sys.argv[2]).handler
print(json.dumps(handler({"rawPath": "/api/orders"}, None)))
"""
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict("os.environ", {"AUTHORIZED_TENANT_ID": "acme"}),
        ):
            package(Path(directory))
            for name, (module, key, expected) in handlers.items():
                archive = Path(directory) / f"{name}.zip"
                with self.subTest(archive=name), ZipFile(archive) as bundle:
                    self.assertFalse(any(path.startswith("qa/") for path in bundle.namelist()))
                    output = subprocess.check_output(
                        [sys.executable, "-I", "-S", "-c", invoke, str(archive), module],
                        cwd=directory,
                    )
                    self.assertEqual(json.loads(output)[key], expected)


if __name__ == "__main__":
    unittest.main()
