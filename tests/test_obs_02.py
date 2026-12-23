import unittest

import yaml

from helpers import fenced_blocks, find_block, read_control


class TestObs02RulesAndAlerts(unittest.TestCase):
    def setUp(self):
        md = read_control("OBS-02-detect-abnormal-agent-behavior.md")
        self.md = md
        hardened = md.split("**Hardened**", 1)[1]
        self.rules = yaml.safe_load(fenced_blocks(hardened, "yaml")[0])["rules"]
        self.by_name = {rule["name"]: rule for rule in self.rules}
        self.alerts = []
        self.ns = {
            "SESSION_VOLUME_THRESHOLD": 200,
            "USER_VOLUME_THRESHOLD": 600,
            "hours_ago": lambda hours: f"{hours}h-ago",
            "count_tool_calls": lambda ident, since: 201,
            "count_user_tool_calls": lambda ident, since: 601,
            "raise_alert": lambda **kwargs: self.alerts.append(kwargs),
        }
        block = find_block(hardened, "python", "def evaluate_session_volume")
        exec(compile(block, "OBS-02 hardened", "exec"), self.ns)

    def test_rules_cover_cross_session_and_injection_event(self):
        self.assertIn("session-call-volume-spike", self.by_name)
        user_rules = [
            r for r in self.rules
            if "user_id" in str(r.get("signal", ""))
        ]
        tenant_rules = [
            r for r in self.rules
            if "tenant_id" in str(r.get("signal", ""))
        ]
        global_rules = [
            r for r in self.rules
            if "global" in r["name"] or (
                "WHERE" not in str(r.get("signal", ""))
                and "tool_calls" in str(r.get("signal", ""))
            )
        ]
        self.assertTrue(user_rules)
        self.assertTrue(tenant_rules)
        self.assertTrue(global_rules)
        injection = self.by_name["injection-suspected-flag"]
        self.assertIn("ingestion_events", injection["signal"])
        self.assertIn("injection_suspected = true", injection["signal"])
        self.assertNotIn("metadata.injection_suspected", injection["signal"])
        inp = read_control("INP-01-external-content-is-adversarial.md")
        self.assertIn("record_ingestion_event", inp)

    def test_evaluate_session_and_user_volume_raise_alerts(self):
        self.ns["evaluate_session_volume"]("session-1")
        self.assertEqual(len(self.alerts), 1)
        self.assertEqual(self.alerts[-1]["rule"], "session-call-volume-spike")
        self.assertEqual(self.alerts[-1]["severity"], "high")

        self.ns["count_tool_calls"] = lambda ident, since: 200
        self.ns["evaluate_session_volume"]("session-1")
        self.assertEqual(len(self.alerts), 1)

        self.ns["evaluate_user_volume"]("user-1")
        self.assertEqual(len(self.alerts), 2)
        self.assertEqual(self.alerts[-1]["rule"], "user-call-volume-spike")
        self.assertEqual(self.alerts[-1]["user_id"], "user-1")

        self.ns["count_user_tool_calls"] = lambda ident, since: 600
        self.ns["evaluate_user_volume"]("user-1")
        self.assertEqual(len(self.alerts), 2)

    def test_every_rule_reads_a_field_a_control_writes(self):
        obs01 = read_control("OBS-01-log-tool-calls.md")
        hil01 = read_control("HIL-01-gate-privileged-actions.md")
        inp01 = read_control("INP-01-external-content-is-adversarial.md")
        obs01_block = find_block(obs01, "python", "def redact_args")
        hil01_block = find_block(hil01, "python", "READ_ONLY_TOOLS")
        self.assertIn("hil_denials.record", hil01_block)
        self.assertIn("session_id=ctx.session_id", hil01_block)
        self.assertIn("session_id", obs01_block)
        self.assertIn("user_id", obs01_block)
        self.assertIn("tenant_id", obs01_block)
        self.assertIn("tool", obs01_block)
        self.assertIn("ts", obs01_block)
        self.assertIn("record_ingestion_event", inp01)
        self.assertIn("injection_suspected", inp01)
        for rule in self.rules:
            signal = str(rule["signal"])
            with self.subTest(rule=rule["name"]):
                if "tool_calls" in signal or "sequence_match" in signal:
                    for field in ["session_id", "user_id", "tenant_id", "ts", "tool"]:
                        if field in signal:
                            self.assertIn(field, obs01_block)
                elif "hil_denials" in signal:
                    self.assertIn("hil_denials", hil01_block)
                    self.assertIn("session_id", signal)
                elif "ingestion_events" in signal:
                    self.assertIn("record_ingestion_event", inp01)
                    self.assertIn("injection_suspected", signal)
                else:
                    self.fail(f"rule has no known writer: {signal}")
        sequence = self.by_name["unexpected-tool-sequence"]["signal"]
        self.assertIn("session_id", sequence)
        self.assertIn("tool", sequence)

    def test_doc_names_reset_gap_writers_and_weak_model_flag(self):
        self.assertIn("new session", self.md)
        self.assertIn("weak", self.md)
        self.assertIn("ingestion_events", self.md)
        self.assertIn("authenticated user", self.md)
        self.assertIn("hil_denials", self.md)
        self.assertIn("HIL-01", self.md)
        self.assertIn("OBS-01", self.md)
        self.assertIn("reads fields a control actually writes", self.md)


if __name__ == "__main__":
    unittest.main()
