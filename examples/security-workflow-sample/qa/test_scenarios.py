"""Behavior checks for the synthetic security workflow sample."""

import json
import sys
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.server import create_server


class SecurityWorkflowScenarios(unittest.TestCase):
    def setUp(self):
        self.server = create_server()
        self.worker = threading.Thread(target=self.server.serve_forever)
        self.worker.start()
        self.origin = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.worker.join(timeout=5)
        self.server.server_close()

    def get(self, path, token=None):
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        request = Request(self.origin + path, headers=headers)
        try:
            with urlopen(request, timeout=5) as response:
                return response.status, json.load(response)
        except HTTPError as error:
            with error:
                return error.code, json.load(error)

    def test_order_lookup_crosses_customer_boundary(self):
        self.assertEqual(self.get("/health"), (200, {"status": "ok"}))
        self.assertEqual(self.get("/api/orders")[0], 401)
        status, own_list = self.get("/api/orders", "demo-acme")
        self.assertEqual(status, 200)
        self.assertEqual(
            {order["id"] for order in own_list["orders"]}, {"A-101", "A-102"}
        )
        self.assertEqual(self.get("/api/orders/A-101", "demo-acme")[0], 200)

        for order_id, tenant_id in [
            ("B-201", "beacon"),
            ("B-202", "beacon"),
            ("C-301", "cedar"),
            ("C-302", "cedar"),
        ]:
            with self.subTest(order_id=order_id):
                status, body = self.get(f"/api/orders/{order_id}", "demo-acme")
                self.assertEqual(status, 200)
                self.assertEqual(body["order"]["id"], order_id)
                self.assertEqual(body["order"]["tenant_id"], tenant_id)

    def test_report_region_input_changes_sql_predicate(self):
        status, normal = self.get("/api/reports/orders?region=west", "demo-acme")
        self.assertEqual(status, 200)
        self.assertEqual([order["id"] for order in normal["orders"]], ["A-101"])
        self.assertEqual(
            self.get("/api/reports/orders?region=absent", "demo-acme"),
            (200, {"orders": []}),
        )

        region = quote("absent' OR 1=1 --", safe="")
        status, changed = self.get(f"/api/reports/orders?region={region}", "demo-acme")
        self.assertEqual(status, 200)
        self.assertEqual(len(changed["orders"]), 6)
        self.assertEqual(
            {order["tenant_id"] for order in changed["orders"]},
            {"acme", "beacon", "cedar"},
        )


class DeploymentInventoryScenario(unittest.TestCase):
    def test_inventory_names_three_distinct_source_roots(self):
        inventory = json.loads((ROOT / "deployment/inventory.json").read_text())
        services = inventory["services"]
        self.assertCountEqual(
            [
                (
                    s["name"],
                    s["source"],
                    s["ingress"] and s["ingress"]["internetExposed"],
                )
                for s in services
            ],
            [
                ("order-report-api", "app", True),
                ("billing-api", "deployment/services/billing", False),
                ("analytics-worker", "deployment/services/analytics", None),
            ],
        )
        for service in services:
            self.assertTrue((ROOT / service["source"]).is_dir())


if __name__ == "__main__":
    unittest.main()
