import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import fenced_blocks, read_control


class TestIdn01Isolation(unittest.TestCase):
    def setUp(self):
        md = read_control("IDN-01-no-shared-credentials.md")
        self.md = md
        self.hardened = md.split("**Hardened**", 1)[1]

    def test_env_i_and_home_do_not_isolate_and_doc_requires_container(self):
        with tempfile.TemporaryDirectory(prefix="idn01-") as td:
            root = Path(td)
            engineer_home = root / "engineer"
            agent_home = root / "agent-home"
            (engineer_home / ".aws").mkdir(parents=True)
            agent_home.mkdir()
            (engineer_home / ".aws" / "credentials").write_text(
                "fictional-engineer-secret\n", encoding="utf-8"
            )
            (root / ".env").write_text(
                "API_KEY=fictional-env-secret\n", encoding="utf-8"
            )
            proc = subprocess.run(
                [
                    "env",
                    "-i",
                    f"HOME={agent_home}",
                    "PATH=/usr/bin:/bin",
                    "sh",
                    "-c",
                    f"cat {engineer_home}/.aws/credentials; cat {root}/.env",
                ],
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("fictional-engineer-secret", proc.stdout)
            self.assertIn("fictional-env-secret", proc.stdout)

        self.assertNotIn(
            "so the agent does not read the engineer's credential files", self.md
        )
        self.assertIn("do not isolate files", self.hardened)
        self.assertIn("docker run", self.hardened)
        self.assertIn("--mount type=bind", self.hardened)
        self.assertIn("--user 10001:10001", self.hardened)
        self.assertIn("Do not mount the host home", self.hardened)
        self.assertIn("AWS_SESSION_TOKEN", self.hardened)

    def test_agent_role_trusts_launcher_and_log_resource_is_pinned(self):
        self.assertNotIn("aws_iam_user.engineer.arn", self.hardened.split(
            'resource "aws_iam_role" "coding_agent"', 1
        )[1].split('resource "aws_iam_role_policy" "coding_agent"', 1)[0])
        agent_role = self.hardened.split(
            'resource "aws_iam_role" "coding_agent"', 1
        )[1].split('resource "aws_iam_role_policy" "coding_agent"', 1)[0]
        self.assertIn("aws_iam_role.agent_launcher.arn", agent_role)
        self.assertIn(
            "arn:aws:logs:us-east-1:123456789012:log-group:/app/staging:*",
            self.hardened,
        )
        self.assertNotIn("arn:aws:logs:*:*:log-group", self.hardened)
        self.assertIn("sts:AssumeRole", self.hardened)
        self.assertNotIn("AWS_PROFILE=agent-coding", self.hardened)

    def test_first_role_hop_permission_and_metadata_block_are_shown(self):
        self.assertIn(
            'resource "aws_iam_user_policy" "engineer_assume_launcher"',
            self.hardened,
        )
        first_hop = self.hardened.split(
            'resource "aws_iam_user_policy" "engineer_assume_launcher"', 1
        )[1].split(
            'resource "aws_iam_role_policy" "launcher_assume_agent"', 1
        )[0]
        self.assertIn("user = aws_iam_user.engineer.name", first_hop)
        self.assertIn("Resource = aws_iam_role.agent_launcher.arn", first_hop)
        self.assertIn("sts:AssumeRole", first_hop)
        launcher = self.hardened.split(
            'resource "aws_iam_role_policy" "launcher_assume_agent"', 1
        )[1].split('resource "aws_iam_role" "coding_agent"', 1)[0]
        self.assertIn("Resource = aws_iam_role.coding_agent.arn", launcher)
        self.assertIn("first hop", self.hardened.lower())
        self.assertIn("169.254.169.254", self.hardened)
        self.assertIn("metadata", self.hardened.lower())

    def test_launcher_script_is_valid_and_passes_only_temporary_credentials(self):
        blocks = fenced_blocks(self.hardened, "bash")
        self.assertEqual(len(blocks), 1)
        script = blocks[0]
        self.assertNotIn("env -i", script)
        self.assertIn("aws sts assume-role", script)
        self.assertIn("docker run", script)
        self.assertIn("AWS_ACCESS_KEY_ID", script)
        self.assertIn("AWS_SESSION_TOKEN", script)
        self.assertNotIn("AWS_PROFILE", script)
        self.assertNotIn("~/.aws", script)
        proc = subprocess.run(
            ["bash", "-n"],
            input=script,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
