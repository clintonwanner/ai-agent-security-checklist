import unittest
from types import SimpleNamespace

import yaml

from helpers import fenced_blocks, find_block, read_control


class TestDat02ClassificationGuard(unittest.TestCase):
    def setUp(self):
        md = read_control("DAT-02-provider-retention-terms.md")
        self.md = md
        hardened = md.split("**Hardened**", 1)[1]
        self.config = yaml.safe_load(fenced_blocks(hardened, "yaml")[0])
        block = find_block(hardened, "python", "def call_model")
        self.block = block
        self.calls = []

        def create(**kwargs):
            self.calls.append(kwargs)
            return "model-response"

        client = SimpleNamespace(
            messages=SimpleNamespace(create=create)
        )
        ns = {"config": self.config, "client": client, "MODEL": "fictional-model"}
        exec(compile(block, "DAT-02 hardened", "exec"), ns)
        self.ns = ns
        self.call_model = ns["call_model"]
        self.classify_payload = ns["classify_payload"]

    def test_config_is_nested_under_model_provider_and_valid_call_sends(self):
        provider = self.config["model_provider"]
        self.assertEqual(provider["contract_ref"], "DPA-2026-014")
        self.assertEqual(
            self.call_model("hello team", SimpleNamespace(data_class="internal")),
            "model-response",
        )
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0]["model"], "fictional-model")

        result = self.call_model(
            "contact jane@example.com", SimpleNamespace(data_class="pii_general")
        )
        self.assertEqual(result, "model-response")
        self.assertEqual(len(self.calls), 2)

    def test_attacker_supplied_label_cannot_send_phi_payload(self):
        session = SimpleNamespace(data_class="pii_general")
        with self.assertRaises(PermissionError):
            self.call_model("patient SSN 123-45-6789", session)
        self.assertEqual(self.calls, [])

        with self.assertRaises((AttributeError, TypeError, PermissionError)):
            self.call_model("patient SSN 123-45-6789", "pii_general")
        self.assertEqual(self.calls, [])

        with self.assertRaises(PermissionError):
            self.call_model("patient SSN 123-45-6789", SimpleNamespace(data_class="phi"))
        self.assertEqual(self.calls, [])

        self.assertEqual(self.classify_payload("patient SSN 123-45-6789"), "phi")

    def test_unpatterned_phi_passes_allowed_session_class(self):
        result = self.call_model(
            "Diagnosis: diabetes; DOB 02/14/1978; MRN 123 45 6789",
            SimpleNamespace(data_class="internal"),
        )
        self.assertEqual(result, "model-response")
        self.assertEqual(len(self.calls), 1)

    def test_doc_requires_session_derived_classification(self):
        flat = " ".join(self.md.split())
        self.assertIn("authenticated server-side session", flat)
        self.assertIn("never from", self.block)
        self.assertNotIn(
            "a caller cannot choose an allowed label to bypass the guard", flat
        )
        self.assertIn("unpatterned PHI", flat)
        self.assertIn("real DLP", flat)


if __name__ == "__main__":
    unittest.main()
