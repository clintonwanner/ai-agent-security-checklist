import sys
import types
import unittest
from unittest import mock

from helpers import find_block, read_control


class FakeConfig:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        for key, value in kwargs.items():
            setattr(self, key, value)


class FakeS3Client:
    def __init__(self):
        self.calls = []

    def put_object(self, **kwargs):
        self.calls.append(kwargs)


class FakeBotoSession:
    def __init__(self, clients):
        self.clients = clients
        self.client_calls = []

    def client(self, service_name, **kwargs):
        self.client_calls.append((service_name, kwargs))
        return self.clients[service_name]


class TestIdn02Attribution(unittest.TestCase):
    def setUp(self):
        md = read_control("IDN-02-agent-action-attribution.md")
        self.md = md
        block = find_block(md, "python", "s3.put_object")
        self.s3 = FakeS3Client()
        self.session = FakeBotoSession({"s3": self.s3})
        self.boto3 = types.ModuleType("boto3")
        self.boto3.Session = lambda **kwargs: self.session
        botocore = types.ModuleType("botocore")
        botocore_config = types.ModuleType("botocore.config")
        botocore_config.Config = FakeConfig
        botocore.config = botocore_config
        ns = {
            "run_id": "run_8f2a1c9e-pr4821",
            "pr_number": 4821,
            "report_id": "report-1",
            "payload": "fictional payload",
        }
        with mock.patch.dict(
            sys.modules,
            {
                "boto3": self.boto3,
                "botocore": botocore,
                "botocore.config": botocore_config,
            },
        ):
            exec(compile(block, "IDN-02 hardened", "exec"), ns)
        self.ns = ns

    def test_client_sets_user_agent_suffix_and_object_metadata(self):
        self.assertEqual(len(self.s3.calls), 1)
        call = self.s3.calls[0]
        self.assertEqual(call["Bucket"], "build-artifacts")
        self.assertEqual(
            call["Metadata"],
            {
                "agent-session-id": "run_8f2a1c9e-pr4821",
                "agent-task": "review-and-fix",
                "on-behalf-of": "pr:4821",
            },
        )
        self.assertEqual(len(self.session.client_calls), 1)
        service, kwargs = self.session.client_calls[0]
        self.assertEqual(service, "s3")
        config = kwargs.get("config")
        self.assertIsInstance(config, FakeConfig)
        extra = config.user_agent_extra
        self.assertIn("agent-session=run_8f2a1c9e-pr4821", extra)
        self.assertIn("agent-task=review-and-fix", extra)
        self.assertIn("on-behalf-of=pr:4821", extra)

    def test_doc_corrects_cloudtrail_metadata_claim(self):
        normalized = " ".join(self.md.split())
        self.assertIn(
            "S3 object metadata does not appear in CloudTrail S3 data events",
            normalized,
        )
        self.assertIn("userAgent", self.md)
        self.assertIn("Config(user_agent_extra=...)", self.md)


if __name__ == "__main__":
    unittest.main()
