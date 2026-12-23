import unittest
from types import SimpleNamespace

from helpers import find_block, read_control


class FakeLLM:
    def __init__(self):
        self.summary = ""

    def summarize(self, ticket_body):
        return self.summary


class FakeSlack:
    def __init__(self):
        self.calls = []

    def post_message(self, **kwargs):
        self.calls.append(kwargs)


class TestOut01(unittest.TestCase):
    def setUp(self):
        md = read_control("OUT-01-output-handling.md")
        self.md = md
        block = find_block(md, "python", "def post_summary")
        self.llm = FakeLLM()
        self.slack = FakeSlack()
        self.run_calls = []
        ns = {"llm": self.llm, "slack_client": self.slack}
        exec(compile(block, "OUT-01 hardened", "exec"), ns)
        self.ns = ns

        def fake_run(args, **kwargs):
            self.run_calls.append((args, kwargs))
            return SimpleNamespace(returncode=0)

        ns["subprocess"] = SimpleNamespace(run=fake_run)
        self.post_summary = ns["post_summary"]
        self.fetch_attachment = ns["fetch_attachment"]

    def test_url_forms_are_removed_and_posted_plain_text(self):
        payloads = [
            "![status](https://attacker.example/t.png?d=secret)",
            "[click](https://attacker.example/x)",
            "see https://attacker.example/x now",
            "www.attacker.example/x",
            "![alt][ref]\n\n[ref]: https://attacker.example/x",
            "![s](<https://attacker.example/x>)",
            "**https://attacker.example/x**",
            "https://attacker.example/x",
            "[a](https://docs.internal.example.com/x)![b](https://attacker.example/?d=secret)",
            "https://docs.internal.example.com/x](https://attacker.example/x)",
            "https://docs.internal.example.com@attacker.example/x",
            "![b](//attacker.example/?d=secret)",
            "attacker.example/?d=secret",
            "ftp://attacker.example/x",
        ]
        for payload in payloads:
            with self.subTest(payload=payload):
                self.llm.summary = payload
                self.post_summary("fictional ticket")
                call = self.slack.calls[-1]
                self.assertEqual(call["channel"], "#support-ops")
                self.assertNotIn("attacker.example", call["text"])
                self.assertIn("[link removed]", call["text"])
                self.assertIs(call["mrkdwn"], False)
                self.assertIs(call["unfurl_links"], False)
                self.assertIs(call["unfurl_media"], False)

    def test_allowlisted_url_remains_other_urls_removed(self):
        self.llm.summary = (
            "see https://docs.internal.example.com/guide and "
            "https://attacker.example/x"
        )
        self.post_summary("fictional ticket")
        call = self.slack.calls[-1]
        self.assertIn("https://docs.internal.example.com/guide", call["text"])
        self.assertNotIn("attacker.example", call["text"])
        self.assertIs(call["mrkdwn"], False)

    def test_extended_link_forms_from_report_are_removed(self):
        cases = [
            ("mailto:user@attacker.example", "attacker.example"),
            ("javascript:alert(1)", "javascript:"),
            ("data:text/html,<script>alert(1)</script>", "alert(1)"),
            ("attacker.xn--p1ai/x", "xn--p1ai"),
            ("user@attacker.example", "attacker.example"),
            ("(javascript:alert(1))", "javascript:"),
            ("[x](javascript:alert(1))", "javascript:"),
            ("<javascript:alert(1)>", "javascript:"),
            ("(data:text/html,<script>alert(1)</script>)", "data:text/html"),
        ]
        for payload, marker in cases:
            with self.subTest(payload=payload):
                self.llm.summary = payload
                self.post_summary("fictional ticket")
                call = self.slack.calls[-1]
                self.assertNotIn(marker, call["text"])
                self.assertIn("[link removed]", call["text"])
                self.assertIs(call["mrkdwn"], False)
                self.assertIs(call["unfurl_links"], False)
                self.assertIs(call["unfurl_media"], False)

    def test_ordinary_labels_survive(self):
        text = "Status: open. Re: refund (note: urgent) at 10:30"
        self.assertEqual(self.ns["strip_untrusted_urls"](text), text)

    def test_doc_does_not_overclaim_filter(self):
        self.assertNotIn("All untrusted URLs are removed", self.md)
        self.assertNotIn("Removing every URL not on", self.md)
        self.assertIn("main protection", self.md)
        self.assertIn("heuristic", self.md.lower())

    def test_fetch_attachment_validates_name_and_uses_argv(self):
        self.fetch_attachment("report.pdf")
        self.assertEqual(len(self.run_calls), 1)
        args, kwargs = self.run_calls[0]
        self.assertEqual(args, ["curl", "-O", "https://files.internal/report.pdf"])
        self.assertIs(kwargs["shell"], False)
        self.assertIs(kwargs["check"], True)
        self.assertEqual(kwargs["timeout"], 10)

        for bad in [
            "../../etc/passwd",
            "report.pdf;rm -rf /",
            "report.exe",
            "",
            "a" * 65 + ".pdf",
        ]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.fetch_attachment(bad)
        self.assertEqual(len(self.run_calls), 1)


if __name__ == "__main__":
    unittest.main()
