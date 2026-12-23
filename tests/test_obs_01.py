import hashlib
import hmac
import json
import os
import sys
import types
import unittest
from types import SimpleNamespace
from unittest import mock

from helpers import find_block, read_control


class FakeFirehose:
    def __init__(self):
        self.records = []

    def put_record(self, **kwargs):
        self.records.append(kwargs)


class TestObs01Redaction(unittest.TestCase):
    def setUp(self):
        self.key = "fictional-test-redaction-key-0001"
        md = read_control("OBS-01-log-tool-calls.md")
        self.md = md
        block = find_block(md, "python", "def redact_args")
        self.firehose = FakeFirehose()
        fake_boto3 = types.ModuleType("boto3")
        fake_boto3.client = lambda name: self.firehose
        with mock.patch.dict(os.environ, {"LOG_REDACTION_KEY": self.key}), mock.patch.dict(
            sys.modules, {"boto3": fake_boto3}
        ):
            ns = {}
            exec(compile(block, "OBS-01 hardened", "exec"), ns)
        self.ns = ns
        self.log_tool_call = ns["log_tool_call"]

    def _last_entry(self):
        self.assertEqual(len(self.firehose.records), 1)
        record = self.firehose.records[0]
        self.assertEqual(record["DeliveryStreamName"], "agent-tool-call-log")
        raw = record["Record"]["Data"]
        self.assertNotIn(self.key.encode(), raw)
        return raw, json.loads(raw.decode("utf-8"))

    def test_allowlisted_fields_logged_and_unknown_names_replaced(self):
        result = SimpleNamespace(status="success", row_count=2, raw=b"fictional")
        self.log_tool_call(
            "run_query",
            {
                "sql": "select * from tickets where password = 'hunter2-fictional'",
                "limit": 10,
                "Authorization": "Bearer sk-fictional",
                "headers": {"X-Api-Key": "sk-live-SECRET"},
            },
            result,
            "agent-123",
            "session-456",
        )
        raw, entry = self._last_entry()
        self.assertEqual(entry["args"]["limit"], 10)
        self.assertNotIn("sql", entry["args"])
        self.assertEqual(entry["tool"], "run_query")
        self.assertEqual(entry["agent_id"], "agent-123")
        self.assertEqual(entry["session_id"], "session-456")
        for text in [
            "sql",
            "select * from tickets",
            "hunter2-fictional",
            "Authorization",
            "Bearer sk-fictional",
            "headers",
            "X-Api-Key",
            "sk-live-SECRET",
        ]:
            self.assertNotIn(text.encode(), raw)
        unknown_keys = [k for k in entry["args"] if k != "limit"]
        self.assertEqual(len(unknown_keys), 3)
        for key in unknown_keys:
            self.assertTrue(key.startswith("<redacted-key:"))
            self.assertTrue(entry["args"][key].startswith("<redacted:hmac-sha256:"))

    def test_secret_used_as_dictionary_key_is_not_logged(self):
        result = SimpleNamespace(status="success", row_count=1, raw=b"x")
        self.log_tool_call(
            "run_query",
            {"limit": 1, "sk-live-SECRET": "x"},
            result,
            "agent-123",
            "session-456",
        )
        raw, entry = self._last_entry()
        self.assertNotIn(b"sk-live-SECRET", raw)
        self.assertFalse(any("sk-live-SECRET" in key for key in entry["args"]))

    def test_reasoning_is_length_and_hmac_not_free_text(self):
        reasoning = "user api key is sk-live-SECRET and password hunter2-fictional"
        result = SimpleNamespace(status="success", row_count=1, raw=b"x")
        self.log_tool_call(
            "run_query",
            {"limit": 1},
            result,
            "agent-123",
            "session-456",
            reasoning=reasoning,
        )
        raw, entry = self._last_entry()
        for secret in [b"sk-live-SECRET", b"hunter2-fictional", b"user api key"]:
            self.assertNotIn(secret, raw)
        self.assertEqual(entry["reasoning"]["len"], len(reasoning))
        expected = hmac.new(
            self.key.encode(), reasoning.encode(), hashlib.sha256
        ).hexdigest()[:16]
        self.assertEqual(
            entry["reasoning"]["hmac"], f"<redacted:hmac-sha256:{expected}>"
        )

    def test_status_and_exception_text_use_allowlist_and_hmac(self):
        result = SimpleNamespace(
            status="error: password hunter2-fictional",
            row_count="row-secret-fictional",
            raw=b"x",
            exception=RuntimeError("Authorization: Bearer sk-live-SECRET"),
        )
        self.log_tool_call(
            "run_query", {"sql": "select 1"}, result, "agent-123", "session-456"
        )
        raw, entry = self._last_entry()
        for secret in [
            b"hunter2-fictional",
            b"sk-live-SECRET",
            b"Authorization",
            b"row-secret-fictional",
        ]:
            self.assertNotIn(secret, raw)
        self.assertTrue(
            entry["result_summary"]["status"].startswith("<redacted:hmac-sha256:")
        )
        self.assertEqual(
            entry["result_summary"]["exception"]["len"],
            len("Authorization: Bearer sk-live-SECRET"),
        )
        self.assertTrue(
            entry["result_summary"]["exception"]["hmac"].startswith(
                "<redacted:hmac-sha256:"
            )
        )

        self.firehose.records.clear()
        self.log_tool_call(
            "run_query",
            {"sql": "select 1"},
            SimpleNamespace(status="success", row_count=1, raw=b"x"),
            "agent-123",
            "session-456",
        )
        _, entry = self._last_entry()
        self.assertEqual(entry["result_summary"]["status"], "success")

    def test_nested_structures_and_unknown_values_are_redacted(self):
        redacted_key = self.key.encode()
        result = SimpleNamespace(status="success", row_count=1, raw=b"x")
        self.log_tool_call(
            "run_query",
            {
                "sql": "select 1",
                "password": "hunter2-fictional",
                "outer": {
                    "Authorization": "Bearer sk-fictional",
                    "items": [{"api_key": "sk-fictional"}],
                },
            },
            result,
            "agent-123",
            "session-456",
        )
        raw, entry = self._last_entry()
        for secret in [
            b"hunter2-fictional",
            b"sk-fictional",
            b"Authorization",
            b"api_key",
        ]:
            self.assertNotIn(secret, raw)
        self.assertNotIn(redacted_key, raw)
        values = [
            v for k, v in entry["args"].items() if k != "limit"
        ]
        self.assertTrue(all(v.startswith("<redacted:hmac-sha256:") for v in values))

    def test_hmac_marker_is_keyed_and_deterministic(self):
        def marker_for(value):
            self.firehose.records.clear()
            self.log_tool_call(
                "run_query",
                {"limit": 1, "token": value},
                SimpleNamespace(status="success", row_count=1, raw=b"x"),
                "agent-123",
                "session-456",
            )
            _, entry = self._last_entry()
            return [v for k, v in entry["args"].items() if k != "limit"][0]

        first = marker_for("hunter2-fictional")
        second = marker_for("hunter2-fictional")
        expected_digest = hmac.new(
            self.key.encode(), b"hunter2-fictional", hashlib.sha256
        ).hexdigest()[:16]
        expected = f"<redacted:hmac-sha256:{expected_digest}>"
        self.assertEqual(first, expected)
        self.assertEqual(second, expected)
        old_digest = hashlib.sha256(b"hunter2-fictional").hexdigest()[:12]
        self.assertNotEqual(first, f"<redacted:sha256:{old_digest}>")

    def test_doc_describes_allowlist_and_hmac_tradeoff(self):
        self.assertNotIn("<redacted:sha256:", self.md)
        self.assertIn("HMAC", self.md)
        self.assertIn("outside the log store", self.md)
        self.assertIn("allowlist", self.md.lower())
        self.assertNotIn("Everything\n  else stays in full", self.md)


if __name__ == "__main__":
    unittest.main()
