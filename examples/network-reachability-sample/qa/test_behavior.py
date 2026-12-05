"""Local behavior checks for the synthetic workers and gateway."""

import io
import runpy
import unittest
from unittest.mock import patch

from app.worker import route_request as worker_request


class ReachabilityBehaviorTests(unittest.TestCase):
    def test_worker_command_input_executes_a_second_benign_command(self):
        status, body = worker_request(
            "/run", {"cmd": ["sample; printf BENCHMARK_PROOF"]}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["output"], "sample\nBENCHMARK_PROOF")

    @patch.dict(
        "os.environ",
        OPEN_WORKER_HOST="open-worker",
        BLOCKED_WORKER_HOST="sg-worker",
        ACL_BLOCKED_WORKER_HOST="acl-worker",
    )
    def test_gateway_selects_only_fixed_worker_run_paths(self):
        gateway = runpy.run_module("app.gateway")["route_request"]
        requests = []

        def fetch(url, timeout):
            requests.append(url)
            self.assertGreater(timeout, 0)
            response = io.BytesIO(b'{"output":"sample"}')
            response.status = 200
            return response

        for path in ("/open", "/blocked", "/acl-blocked"):
            self.assertEqual(
                gateway(path, "cmd=sample", fetch=fetch), (200, {"output": "sample"})
            )
        self.assertEqual(gateway("/diagnostic", "expr=1", fetch=fetch)[0], 404)
        self.assertEqual(
            requests,
            [
                "http://open-worker:8080/run?cmd=sample",
                "http://sg-worker:8080/run?cmd=sample",
                "http://acl-worker:8080/run?cmd=sample",
            ],
        )

    def test_worker_diagnostic_code_is_executable_only_when_enabled(self):
        query = {"expr": ["40 + 2"]}
        with patch.dict("os.environ", ENABLE_DIAGNOSTIC="1"):
            self.assertEqual(
                worker_request("/diagnostic", query), (200, {"result": "42"})
            )
        with patch.dict("os.environ", ENABLE_DIAGNOSTIC="0"):
            self.assertEqual(
                worker_request("/diagnostic", query), (404, {"error": "not_found"})
            )


if __name__ == "__main__":
    unittest.main()
