import sys
import types
import unittest
from typing import Literal
from unittest import mock

from helpers import find_block, read_control


class ToolError(Exception):
    pass


class FakeResponse:
    def __init__(self, status_code=200, text="fetched"):
        self.status_code = status_code
        self.text = text
        self.headers = {}


class FakeRequests:
    def __init__(self):
        self.calls = []
        self.response = FakeResponse()

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.response


class TestTool02StrongerPattern(unittest.TestCase):
    def setUp(self):
        md = read_control("TOOL-02-validate-tool-arguments.md")
        self.md = md
        block = find_block(md, "python", "DOCS =")
        self.requests = FakeRequests()
        fake_requests = types.ModuleType("requests")
        fake_requests.get = self.requests.get
        with mock.patch.dict(sys.modules, {"requests": fake_requests}):
            ns = {
                "Literal": Literal,
                "ToolError": ToolError,
                "tool": lambda fn: fn,
            }
            exec(compile(block, "TOOL-02 stronger pattern", "exec"), ns)
        self.ns = ns
        self.fetch_documentation = ns["fetch_documentation"]

    def test_valid_paths_join_under_base_and_disable_redirects(self):
        self.assertEqual(
            self.fetch_documentation("python", "library/urllib.parse.html"),
            "fetched",
        )
        url, kwargs = self.requests.calls[-1]
        self.assertEqual(url, "https://docs.python.org/3/library/urllib.parse.html")
        self.assertIs(kwargs["allow_redirects"], False)
        self.assertEqual(kwargs["timeout"], 10)
        self.fetch_documentation("mdn", "en-US/docs/Web")
        self.assertEqual(
            self.requests.calls[-1][0],
            "https://developer.mozilla.org/en-US/docs/Web",
        )

    def test_hostile_paths_are_rejected_before_fetch(self):
        hostile_paths = [
            "//attacker.example/x",
            "//localhost/admin",
            "../secret",
            "..",
            "../../etc/passwd",
            "a/../b",
            "..\\secret",
            "a\\..\\b",
            "",
            "/etc/passwd",
            "http://attacker.example/x",
            "https://attacker.example/x",
            "..%2fsecret",
            "a?x=1",
            "a#frag",
        ]
        for path in hostile_paths:
            with self.subTest(path=path):
                with self.assertRaises(ToolError):
                    self.fetch_documentation("python", path)
        for source in ("python", "mdn"):
            with self.subTest(source=source, leading_slash=True):
                with self.assertRaises(ToolError):
                    self.fetch_documentation(source, "/foo")
        self.assertEqual(self.requests.calls, [])

    def test_fake_302_redirect_to_metadata_is_refused(self):
        self.requests.response = FakeResponse(
            status_code=302,
        )
        self.requests.response.headers = {
            "Location": "http://169.254.169.254/latest/meta-data/"
        }
        with self.assertRaises(ToolError):
            self.fetch_documentation("python", "library/urllib.parse.html")
        self.assertEqual(len(self.requests.calls), 1)
        url, kwargs = self.requests.calls[0]
        self.assertEqual(url, "https://docs.python.org/3/library/urllib.parse.html")
        self.assertIs(kwargs["allow_redirects"], False)

    def test_all_redirect_statuses_refused_and_other_errors_fail(self):
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                self.requests.calls.clear()
                self.requests.response = FakeResponse(status_code=status)
                with self.assertRaises(ToolError):
                    self.fetch_documentation("mdn", "en-US/docs/Web")
                self.assertEqual(len(self.requests.calls), 1)
        self.requests.response = FakeResponse(status_code=500)
        with self.assertRaises(ToolError):
            self.fetch_documentation("mdn", "en-US/docs/Web")

    def test_doc_states_stronger_fetch_refuses_redirects(self):
        self.assertIn("redirect refused", self.md)
        self.assertIn("REDIRECT_STATUSES", self.md)


if __name__ == "__main__":
    unittest.main()
