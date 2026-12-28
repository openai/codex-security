import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from export import apiiro_request, export

REPOSITORY = "example-project-main"


def page(*ids, next_token=None):
    return json.dumps({"next": next_token, "items": [{"id": value} for value in ids]})


class ExportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.output = Path(temp.name) / "risks.json"
        self.request = Mock()

    def test_follows_next_tokens_and_writes_an_array_of_pages(self):
        self.request.side_effect = [
            page("a", "b", next_token="token 2"),
            page("c", next_token="token-3"),
            page(),
        ]
        self.assertEqual(export("secrets", REPOSITORY, self.output, self.request), (3, 3))
        queries = []
        for request in self.request.call_args_list:
            endpoint = urlsplit(request.args[0])
            self.assertEqual(endpoint.path, "/rest-api/v3/risks/secrets")
            queries.append(parse_qs(endpoint.query))
        for query in queries:
            self.assertEqual(query["filters[RepositoryID]"], [REPOSITORY])
            self.assertEqual(query["pageSize"], ["1000"])
        self.assertEqual([query.get("next") for query in queries], [None, ["token 2"], ["token-3"]])
        pages = json.loads(self.output.read_text())
        self.assertEqual(
            [[risk["id"] for risk in p["items"]] for p in pages], [["a", "b"], ["c"], []]
        )

    def test_each_category_uses_its_endpoint(self):
        for category, path in [
            ("sast", "/rest-api/v2/risks/sast"),
            ("oss", "/rest-api/v2/risks/oss"),
        ]:
            with self.subTest(category=category):
                self.request.side_effect = [page("a")]
                output = self.output.with_name(f"{category}.json")
                export(category, REPOSITORY, output, self.request)
                self.assertEqual(urlsplit(self.request.call_args.args[0]).path, path)

    def test_failures_leave_no_artifact(self):
        for responses in (
            [json.dumps({"error": "denied"})],
            [page("a", next_token="t"), "[]"],
            [page("a", next_token=False)],
            [page("a", next_token={"unexpected": "cursor"})],
        ):
            with self.subTest(responses=responses), self.assertRaisesRegex(ValueError, "page"):
                self.request.side_effect = responses
                export("sast", REPOSITORY, self.output, self.request)
            self.assertFalse(self.output.exists())

    def test_a_failed_page_removes_the_partial_export(self):
        self.request.side_effect = [page("a", next_token="t"), TimeoutError("timed out")]
        with self.assertRaises(TimeoutError):
            export("sast", REPOSITORY, self.output, self.request)
        self.assertEqual(list(self.output.parent.iterdir()), [])

    def test_a_repeated_cursor_stops_the_export_and_removes_the_partial_file(self):
        for tokens in (["t", "t"], ["a", "b", "a"]):
            with self.subTest(tokens=tokens):
                self.request.reset_mock()
                self.request.side_effect = [page("x", next_token=token) for token in tokens]
                with self.assertRaisesRegex(ValueError, "repeated a cursor"):
                    export("sast", REPOSITORY, self.output, self.request)
                self.assertEqual(self.request.call_count, len(tokens))
                self.assertEqual(list(self.output.parent.iterdir()), [])

    def test_the_final_path_appears_only_when_the_export_is_complete(self):
        def respond(_path):
            self.assertFalse(self.output.exists())
            return page("a")

        self.request.side_effect = respond
        export("sast", REPOSITORY, self.output, self.request)
        self.assertEqual(list(self.output.parent.iterdir()), [self.output])
        if os.name == "posix":
            self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)

    def test_an_export_created_during_the_run_is_not_overwritten(self):
        def respond(_path):
            self.output.write_bytes(b"previous")
            return page("a")

        self.request.side_effect = respond
        with self.assertRaises(FileExistsError):
            export("sast", REPOSITORY, self.output, self.request)
        self.assertEqual(self.output.read_bytes(), b"previous")
        self.assertEqual(list(self.output.parent.iterdir()), [self.output])

    def test_invalid_inputs_never_request_risks(self):
        with self.assertRaisesRegex(ValueError, "repository key"):
            export("sast", " ", self.output, self.request)
        self.output.write_bytes(b"previous")
        with self.assertRaises(FileExistsError):
            export("sast", REPOSITORY, self.output, self.request)
        self.assertEqual(self.output.read_bytes(), b"previous")
        self.request.assert_not_called()

    def test_invalid_origin_or_token_is_rejected_without_echoing_the_token(self):
        for url in (
            "http://apiiro.example.org",
            "https://apiiro.example.org/path",
            "apiiro",
            "https://apiiro.example.org@other.example.org",
            "https://user:password@apiiro.example.org",
            "https://apiiro.example.org\uff20other.example.org",
            "https://apiiro.example.org?query=1",
            "https://apiiro.example.org?",
            "https://apiiro.example.org#fragment",
            "https://apiiro.example.org:port",
            "https://apiiro.example.org:65536",
            "https://apiiro.example.org:0",
            "https://apiiro.\nexample.org",
            "https://[::1]example.org",
            "https://",
        ):
            with (
                self.subTest(url=url),
                patch("export.http.client.HTTPSConnection") as connect,
                self.assertRaisesRegex(ValueError, "HTTPS origin"),
            ):
                apiiro_request(url, "example-token")
            connect.assert_not_called()
        for url, host, port in (
            ("https://apiiro.example.org/", "apiiro.example.org", 443),
            ("https://apiiro.example.org:8443", "apiiro.example.org", 8443),
            ("https://[::1]", "::1", 443),
        ):
            with self.subTest(url=url), patch("export.http.client.HTTPSConnection") as connect:
                connect.return_value.getresponse.return_value.status = 200
                apiiro_request(url, "example-token")("/rest-api/v2/risks/sast")
                self.assertEqual(connect.call_args.args, (host, port))
        with self.assertRaises(ValueError) as error:
            apiiro_request("https://apiiro.example.org", "synthetic-private\r\nnext-header")
        self.assertNotIn("synthetic-", str(error.exception))

    def test_requests_use_the_fixed_origin_and_never_follow_redirects(self):
        for status in (200, 302, 401):
            with (
                self.subTest(status=status),
                patch("export.http.client.HTTPSConnection") as connect,
            ):
                response = Mock(status=status)
                response.read.return_value = b"ready"
                connection = connect.return_value
                connection.getresponse.return_value = response
                request = apiiro_request("https://apiiro.example.org:8443", "example-token")
                path = "/rest-api/v2/risks/sast?next=synthetic-cursor"
                if status == 200:
                    self.assertEqual(request(path), b"ready")
                else:
                    with self.assertRaisesRegex(ValueError, str(status)) as error:
                        request(path)
                    self.assertNotIn("synthetic-cursor", str(error.exception))
                self.assertEqual(connect.call_args.args, ("apiiro.example.org", 8443))
                connection.request.assert_called_once_with(
                    "GET", path, headers={"Authorization": "Bearer example-token"}
                )
                connection.close.assert_called_once()

    def test_throttled_failed_and_timed_out_requests_are_retried_with_backoff(self):
        ready = Mock(status=200)
        ready.read.return_value = b"ready"
        sleep = Mock()
        with patch("export.http.client.HTTPSConnection") as connect:
            connect.return_value.getresponse.side_effect = [
                Mock(status=429),
                TimeoutError("timed out"),
                Mock(status=503),
                ready,
            ]
            request = apiiro_request("https://apiiro.example.org", "example-token", sleep)
            self.assertEqual(request("/rest-api/v2/risks/sast"), b"ready")
            self.assertEqual([call.args[0] for call in sleep.call_args_list], [2, 4, 8])
            self.assertEqual(connect.return_value.close.call_count, 4)

    def test_retries_stop_after_the_last_backoff_without_echoing_the_token(self):
        sleep = Mock()
        with patch("export.http.client.HTTPSConnection") as connect:
            connect.return_value.getresponse.return_value = Mock(status=503)
            request = apiiro_request("https://apiiro.example.org", "example-token", sleep)
            with self.assertRaisesRegex(ValueError, "503") as error:
                request("/rest-api/v2/risks/sast")
            self.assertNotIn("example-token", str(error.exception))
            self.assertEqual(connect.return_value.request.call_count, 4)
            self.assertEqual(sleep.call_count, 3)


if __name__ == "__main__":
    unittest.main()
