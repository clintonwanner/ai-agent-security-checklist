import unittest
from typing import Literal

from helpers import find_block, read_control


class ToolError(Exception):
    pass


class TestTool02StrongerPattern(unittest.TestCase):
    def setUp(self):
        md = read_control("TOOL-02-validate-tool-arguments.md")
        block = find_block(md, "python", "DOCS =")
        self.calls = []

        def fake_get(url):
            self.calls.append(url)
            return "fetched"

        ns = {
            "Literal": Literal,
            "ToolError": ToolError,
            "tool": lambda fn: fn,
            "_get": fake_get,
        }
        exec(compile(block, "TOOL-02 stronger pattern", "exec"), ns)
        self.fetch_documentation = ns["fetch_documentation"]

    def test_valid_paths_join_under_base(self):
        self.assertEqual(
            self.fetch_documentation("python", "library/urllib.parse.html"),
            "fetched",
        )
        self.assertEqual(self.calls[-1], "https://docs.python.org/3/library/urllib.parse.html")
        self.fetch_documentation("mdn", "en-US/docs/Web")
        self.assertEqual(self.calls[-1], "https://developer.mozilla.org/en-US/docs/Web")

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
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
