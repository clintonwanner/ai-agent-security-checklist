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
        block = find_block(md, "python", "def redact")
        self.firehose = FakeFirehose()
        fake_boto3 = types.ModuleType("boto3")
        fake_boto3.client = lambda name: self.firehose
        with mock.patch.dict(os.environ, {"LOG_REDACTION_KEY": self.key}), mock.patch.dict(
            sys.modules, {"boto3": fake_boto3}
        ):
            ns = {}
            exec(compile(block, "OBS-01 hardened", "exec"), ns)
        self.ns = ns
        self.redact = ns["redact"]

    def test_hmac_marker_matches_keyed_hmac_not_unsalted_hash(self):
        result = self.redact({"ssn": "123-45-6789"})
        expected_digest = hmac.new(
            self.key.encode(), b"123-45-6789", hashlib.sha256
        ).hexdigest()[:16]
        expected = f"<redacted:hmac-sha256:{expected_digest}>"
        self.assertEqual(result["ssn"], expected)
        self.assertNotIn("123-45-6789", result["ssn"])
        old_digest = hashlib.sha256(b"123-45-6789").hexdigest()[:12]
        self.assertNotEqual(result["ssn"], f"<redacted:sha256:{old_digest}>")
        self.assertEqual(self.redact({"ssn": "123-45-6789"}), result)

    def test_nested_dicts_and_lists_are_redacted(self):
        payload = {
            "query": "select * from tickets",
            "outer": {
                "password": "hunter2-fictional",
                "ok": "visible",
                "items": [
                    {"credit_card": "4111-1111-1111-1111"},
                    {"api_key": "sk-fictional"},
                    {"note": "keep me"},
                ],
            },
            "tags": ["a", "b"],
        }
        result = self.redact(payload)
        self.assertEqual(result["query"], "select * from tickets")
        self.assertEqual(result["outer"]["ok"], "visible")
        self.assertEqual(result["outer"]["items"][2], {"note": "keep me"})
        for secret in [
            "hunter2-fictional",
            "4111-1111-1111-1111",
            "sk-fictional",
        ]:
            self.assertNotIn(secret, json.dumps(result))
        self.assertTrue(result["outer"]["password"].startswith("<redacted:hmac-sha256:"))
        self.assertTrue(
            result["outer"]["items"][0]["credit_card"].startswith("<redacted:hmac-sha256:")
        )
        self.assertTrue(
            result["outer"]["items"][1]["api_key"].startswith("<redacted:hmac-sha256:")
        )
        self.assertEqual(result["tags"], ["a", "b"])

    def test_log_tool_call_redacts_arguments_before_delivery(self):
        result = SimpleNamespace(status="success", row_count=2, raw=b"fictional")
        self.ns["log_tool_call"](
            "run_query",
            {
                "sql": "select * from tickets",
                "password": "hunter2-fictional",
                "nested": {"api_key": "sk-fictional"},
            },
            result,
            "agent-123",
            "session-456",
            reasoning="looked up ticket",
        )
        self.assertEqual(len(self.firehose.records), 1)
        record = self.firehose.records[0]
        self.assertEqual(record["DeliveryStreamName"], "agent-tool-call-log")
        raw = record["Record"]["Data"]
        self.assertNotIn(self.key.encode(), raw)
        self.assertNotIn(b"hunter2-fictional", raw)
        self.assertNotIn(b"sk-fictional", raw)
        entry = json.loads(raw.decode("utf-8"))
        self.assertEqual(entry["tool"], "run_query")
        self.assertEqual(entry["agent_id"], "agent-123")
        self.assertEqual(entry["session_id"], "session-456")
        self.assertEqual(entry["reasoning"], "looked up ticket")
        self.assertEqual(entry["result_summary"], {"status": "success", "row_count": 2, "bytes": 9})
        self.assertEqual(entry["args"]["sql"], "select * from tickets")
        self.assertTrue(entry["args"]["password"].startswith("<redacted:hmac-sha256:"))
        self.assertTrue(
            entry["args"]["nested"]["api_key"].startswith("<redacted:hmac-sha256:")
        )

    def test_doc_explains_keyed_hmac_tradeoff_and_no_unsalted_label(self):
        self.assertNotIn("<redacted:sha256:", self.md)
        self.assertIn("HMAC", self.md)
        self.assertIn("outside the log store", self.md)


if __name__ == "__main__":
    unittest.main()
