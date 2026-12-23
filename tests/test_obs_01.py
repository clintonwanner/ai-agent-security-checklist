import hashlib
import hmac
import json
import os
import re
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
        self.key_id = "epoch-1"
        md = read_control("OBS-01-log-tool-calls.md")
        self.md = md
        block = find_block(md, "python", "def redact_args")
        self.firehose = FakeFirehose()
        fake_boto3 = types.ModuleType("boto3")
        fake_boto3.client = lambda name: self.firehose
        with mock.patch.dict(
            os.environ,
            {"LOG_REDACTION_KEY": self.key, "LOG_REDACTION_KEY_ID": self.key_id},
        ), mock.patch.dict(sys.modules, {"boto3": fake_boto3}):
            ns = {}
            exec(compile(block, "OBS-01 hardened", "exec"), ns)
        self.ns = ns
        self.log_tool_call = ns["log_tool_call"]
        self.marker_prefix = f"<redacted:hmac-sha256:{self.key_id}:"

    def _session(self, **overrides):
        data = {
            "agent_id": "agent-123",
            "session_id": "session-456",
            "user_id": "user-789",
            "tenant_id": "tenant-abc",
        }
        data.update(overrides)
        return SimpleNamespace(**data)

    def _last_entry(self):
        self.assertEqual(len(self.firehose.records), 1)
        record = self.firehose.records[0]
        self.assertEqual(record["DeliveryStreamName"], "agent-tool-call-log")
        raw = record["Record"]["Data"]
        self.assertNotIn(self.key.encode(), raw)
        return raw, json.loads(raw.decode("utf-8"))

    def _login(self, tool, args, result=None, session=None, reasoning=None):
        self.firehose.records.clear()
        if result is None:
            result = SimpleNamespace(status="success", row_count=2, raw=b"fictional")
        self.log_tool_call(
            tool,
            args,
            result,
            session or self._session(),
            reasoning=reasoning,
        )
        return self._last_entry()

    def test_safe_fields_logged_and_unknown_names_replaced(self):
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
            self._session(),
        )
        raw, entry = self._last_entry()
        self.assertEqual(entry["args"]["limit"], 10)
        self.assertNotIn("sql", entry["args"])
        self.assertEqual(entry["tool"], "run_query")
        self.assertEqual(entry["agent_id"], "agent-123")
        self.assertEqual(entry["session_id"], "session-456")
        self.assertEqual(entry["user_id"], "user-789")
        self.assertEqual(entry["tenant_id"], "tenant-abc")
        self.assertIsInstance(entry["call_id"], str)
        self.assertRegex(entry["call_id"], r"^[0-9a-f]{32}$")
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
            self.assertTrue(entry["args"][key].startswith(self.marker_prefix))

    def test_secret_in_each_safe_field_is_hmaced(self):
        cases = [
            ("run_query", {"limit": "sk-live-SECRET"}, [b"sk-live-SECRET"]),
            ("run_query", {"limit": 1001}, [b"1001"]),
            ("run_query", {"limit": True}, [b"\"limit\": true"]),
            ("run_query", {"limit": -1}, [b"\"limit\": -1"]),
            ("read_ticket", {"ticket_id": "sk-live-SECRET"}, [b"sk-live-SECRET"]),
            ("read_ticket", {"ticket_id": "ticket-123"}, [b"ticket-123"]),
            ("read_ticket", {"ticket_id": "T" * 40}, [b"TTTTTTTT"]),
            ("read_ticket", {"ticket_id": "SUPERSECRETKEY"}, [b"SUPERSECRETKEY"]),
        ]
        for tool, args, forbidden in cases:
            with self.subTest(tool=tool, args=args):
                raw, entry = self._login(tool, args)
                for text in forbidden:
                    self.assertNotIn(text, raw)
                field = next(iter(args))
                self.assertNotIn(field, entry["args"])
                self.assertEqual(len(entry["args"]), 1)
                value = next(iter(entry["args"].values()))
                self.assertTrue(value.startswith(self.marker_prefix))

        raw, entry = self._login("read_ticket", {"ticket_id": "TICKET-123"})
        self.assertEqual(entry["args"], {"ticket_id": "TICKET-123"})

    def test_unregistered_tool_names_are_hmaced(self):
        raw, entry = self._login("sk-live-SECRET-tool", {"limit": 1})
        self.assertNotIn(b"sk-live-SECRET-tool", raw)
        self.assertTrue(entry["tool"].startswith(self.marker_prefix))
        self.assertNotIn("limit", entry["args"])

        _, registered = self._login("run_query", {"limit": 1})
        self.assertEqual(registered["tool"], "run_query")

    def test_identity_fields_come_from_authenticated_session(self):
        raw, entry = self._login(
            "run_query",
            {
                "limit": 1,
                "agent_id": "spoofed-agent",
                "session_id": "spoofed-session",
                "user_id": "spoofed-user",
                "tenant_id": "spoofed-tenant",
            },
        )
        self.assertEqual(entry["agent_id"], "agent-123")
        self.assertEqual(entry["session_id"], "session-456")
        self.assertEqual(entry["user_id"], "user-789")
        self.assertEqual(entry["tenant_id"], "tenant-abc")
        for text in [b"spoofed-agent", b"spoofed-session", b"spoofed-user", b"spoofed-tenant"]:
            self.assertNotIn(text, raw)

        raw, entry = self._login(
            "run_query",
            {"limit": 1},
            session=self._session(session_id="sk live/SECRET"),
        )
        self.assertNotIn(b"sk live/SECRET", raw)
        self.assertTrue(entry["session_id"].startswith(self.marker_prefix))

    def test_secret_used_as_dictionary_key_is_not_logged(self):
        raw, entry = self._login("run_query", {"limit": 1, "sk-live-SECRET": "x"})
        self.assertNotIn(b"sk-live-SECRET", raw)
        self.assertFalse(any("sk-live-SECRET" in key for key in entry["args"]))

    def test_reasoning_is_length_and_keyed_hmac_with_key_id(self):
        reasoning = "user api key is sk-live-SECRET and password hunter2-fictional"
        raw, entry = self._login(
            "run_query", {"limit": 1}, reasoning=reasoning
        )
        for secret in [b"sk-live-SECRET", b"hunter2-fictional", b"user api key"]:
            self.assertNotIn(secret, raw)
        self.assertEqual(entry["reasoning"]["len"], len(reasoning))
        expected = hmac.new(
            self.key.encode(), reasoning.encode(), hashlib.sha256
        ).hexdigest()[:16]
        self.assertEqual(
            entry["reasoning"]["hmac"],
            f"<redacted:hmac-sha256:{self.key_id}:{expected}>",
        )

    def test_marker_is_keyed_and_deterministic(self):
        def marker_for(value):
            _, entry = self._login("run_query", {"limit": 1, "token": value})
            return next(v for k, v in entry["args"].items() if k != "limit")

        first = marker_for("hunter2-fictional")
        second = marker_for("hunter2-fictional")
        expected_digest = hmac.new(
            self.key.encode(), b"hunter2-fictional", hashlib.sha256
        ).hexdigest()[:16]
        expected = f"<redacted:hmac-sha256:{self.key_id}:{expected_digest}>"
        self.assertEqual(first, expected)
        self.assertEqual(second, expected)
        old_digest = hashlib.sha256(b"hunter2-fictional").hexdigest()[:12]
        self.assertNotEqual(first, f"<redacted:sha256:{old_digest}>")
        self.assertIn(self.key_id, first)

    def test_status_and_exception_text_use_allowlist_and_hmac(self):
        result = SimpleNamespace(
            status="error: password hunter2-fictional",
            row_count="row-secret-fictional",
            raw=b"x",
            exception=RuntimeError("Authorization: Bearer sk-live-SECRET"),
        )
        raw, entry = self._login(
            "run_query", {"sql": "select 1"}, result=result
        )
        for secret in [
            b"hunter2-fictional",
            b"sk-live-SECRET",
            b"Authorization",
            b"row-secret-fictional",
        ]:
            self.assertNotIn(secret, raw)
        self.assertTrue(
            entry["result_summary"]["status"].startswith(self.marker_prefix)
        )
        self.assertEqual(
            entry["result_summary"]["exception"]["len"],
            len("Authorization: Bearer sk-live-SECRET"),
        )
        self.assertTrue(
            entry["result_summary"]["exception"]["hmac"].startswith(
                self.marker_prefix
            )
        )

        _, entry = self._login(
            "run_query",
            {"limit": 1},
            result=SimpleNamespace(status="success", row_count=1, raw=b"x"),
        )
        self.assertEqual(entry["result_summary"]["status"], "success")

    def test_nested_structures_are_redacted(self):
        raw, entry = self._login(
            "run_query",
            {
                "sql": "select 1",
                "password": "hunter2-fictional",
                "outer": {
                    "Authorization": "Bearer sk-fictional",
                    "items": [{"api_key": "sk-fictional"}],
                },
            },
        )
        for secret in [
            b"hunter2-fictional",
            b"sk-fictional",
            b"Authorization",
            b"api_key",
        ]:
            self.assertNotIn(secret, raw)
        values = [v for k, v in entry["args"].items() if k != "limit"]
        self.assertTrue(all(v.startswith(self.marker_prefix) for v in values))

    def test_odd_values_never_drop_the_record(self):
        ok = SimpleNamespace(status="success", row_count=1, raw=b"x")
        circular = {}
        circular["self"] = circular
        cases = [
            ("surrogate-arg", {"sql": chr(0xD800)}, ok, None),
            ("surrogate-reasoning", {"limit": 1}, ok, chr(0xD800)),
            (
                "surrogate-status",
                {"limit": 1},
                SimpleNamespace(
                    status=chr(0xD800),
                    row_count=1,
                    raw=b"x",
                    exception=RuntimeError(chr(0xD800)),
                ),
                None,
            ),
            ("circular-arg", {"sql": circular}, ok, None),
            (
                "raw-none",
                {"limit": 1},
                SimpleNamespace(status="success", row_count=1, raw=None),
                None,
            ),
            (
                "raw-unexpected-type",
                {"limit": 1},
                SimpleNamespace(status="success", row_count=1, raw=object()),
                None,
            ),
        ]
        for name, args, result, reasoning in cases:
            with self.subTest(name=name):
                raw, entry = self._login(
                    "run_query", args, result=result, reasoning=reasoning
                )
                self.assertIsInstance(entry["call_id"], str)
                raw.decode("ascii")

    def test_formatting_failure_sends_minimal_record(self):
        def broken(*args, **kwargs):
            raise RuntimeError("format exploded")

        self.ns["redact_args"] = broken
        self.firehose.records.clear()
        self.log_tool_call(
            "run_query",
            {"sql": "secret sk-live-SECRET"},
            SimpleNamespace(status="success", row_count=1, raw=b"x"),
            self._session(),
        )
        raw, entry = self._last_entry()
        self.assertEqual(entry["error"], "log-format-error:RuntimeError")
        self.assertIsInstance(entry["call_id"], str)
        self.assertIn("ts", entry)
        self.assertNotIn(b"sk-live-SECRET", raw)

    def test_doc_plainly_discloses_hmac_only_arguments_and_call_id(self):
        flat = re.sub(r"\s+", " ", self.md)
        self.assertIn("cannot be read from this log", flat)
        self.assertIn("separate tightly access-controlled store", flat)
        self.assertIn("call ID", flat)
        self.assertIn("registered tool", flat)
        self.assertIn("authenticated runtime", flat)
        self.assertIn("never from tool arguments", flat)
        self.assertIn("key ID", flat)
        self.assertNotIn("with no other access can reconstruct", flat)
        self.assertIn("no call ID", flat)
        self.assertNotIn("<redacted:sha256:", self.md)
        self.assertIn("HMAC", self.md)
        self.assertIn("outside the log store", self.md)
        self.assertIn("allowlist", self.md.lower())
        self.assertNotIn("Everything\n  else stays in full", self.md)


if __name__ == "__main__":
    unittest.main()
