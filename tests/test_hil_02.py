import asyncio
import hashlib
import unittest
from types import SimpleNamespace

from helpers import find_block, read_control


class ToolError(Exception):
    pass


class FakeSnapshot:
    def __init__(self, db):
        self.db = db

    async def __aenter__(self):
        self.db.snapshots += 1
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def count_matching(self, filter_expr):
        return await self.db.count_matching(filter_expr)

    async def sample_matching(self, filter_expr, n=5):
        return await self.db.sample_matching(filter_expr, n=n)


class FakeDB:
    def __init__(self, matched=12, on_count=None):
        self.matched = matched
        self.on_count = on_count
        self.filters = []
        self.snapshots = 0

    def snapshot(self):
        return FakeSnapshot(self)

    async def count_matching(self, filter_expr):
        self.filters.append(filter_expr)
        result = self.matched
        if self.on_count:
            self.on_count()
        return result

    async def sample_matching(self, filter_expr, n=5):
        self.filters.append(filter_expr)
        return [{"id": 1, "status": "stale"}, {"id": 2, "status": "stale"}][:n]


class FakeApprovals:
    def __init__(self):
        self.posts = []

    async def post(self, message, **kwargs):
        self.posts.append({"message": message, **kwargs})
        return SimpleNamespace(id="approval-1")


class TestHil02ApprovalCard(unittest.TestCase):
    def setUp(self):
        md = read_control("HIL-02-meaningful-approval.md")
        self.md = md
        block = find_block(md, "python", "FIRST_APPROVER")
        self.db = FakeDB()
        self.approvals = FakeApprovals()
        self.cards = []
        self.ns = {
            "ToolError": ToolError,
            "Approval": SimpleNamespace,
            "db": self.db,
            "approvals": self.approvals,
            "BULK_ACTION_REVIEW_THRESHOLD": 100,
            "APPROVAL_TIMEOUT": 300,
            "render_approval_card": lambda **kwargs: self.cards.append(kwargs) or "card",
        }
        exec(compile(block, "HIL-02 hardened", "exec"), self.ns)
        self.request_approval = self.ns["request_approval"]

    def test_unsupported_tool_raises_and_never_returns_none(self):
        with self.assertRaises(ToolError):
            asyncio.run(
                self.request_approval(
                    "send_customer_email", {"to": "all@example.com"}, "notify"
                )
            )
        self.assertEqual(self.approvals.posts, [])
        self.assertEqual(self.cards, [])

    def test_card_uses_frozen_filter_and_one_snapshot(self):
        args = {"filter": "status = 'stale'"}

        def mutate():
            args["filter"] = "1=1"

        self.db = FakeDB(matched=12, on_count=mutate)
        self.ns["db"] = self.db
        result = asyncio.run(
            self.request_approval("bulk_delete_records", args, "clean up stale rows")
        )
        self.assertEqual(result.id, "approval-1")
        self.assertEqual(self.db.snapshots, 1)
        self.assertEqual(
            self.db.filters, ["status = 'stale'", "status = 'stale'"]
        )
        expected_hash = hashlib.sha256(b"status = 'stale'").hexdigest()
        self.assertEqual(len(self.cards), 1)
        card = self.cards[0]
        self.assertEqual(card["filter_expr"], "status = 'stale'")
        self.assertEqual(card["filter_hash"], expected_hash)
        self.assertEqual(card["affected_count"], 12)
        self.assertEqual(card["required_approvers"], ["support-lead"])
        self.assertEqual(len(self.approvals.posts), 1)
        post = self.approvals.posts[0]
        self.assertEqual(post["tool"], "bulk_delete_records")
        self.assertEqual(post["filter_hash"], expected_hash)
        self.assertEqual(post["snapshot_count"], 12)
        self.assertEqual(post["required_approvers"], ["support-lead"])
        self.assertIs(post["require_second_approver"], False)

    def test_large_action_requires_second_distinct_approver(self):
        self.db = FakeDB(matched=101)
        self.ns["db"] = self.db
        asyncio.run(
            self.request_approval(
                "bulk_delete_records", {"filter": "last_login IS NULL"}, "cleanup"
            )
        )
        card = self.cards[0]
        self.assertEqual(
            card["required_approvers"], ["support-lead", "security-reviewer"]
        )
        self.assertEqual(len(set(card["required_approvers"])), 2)
        post = self.approvals.posts[0]
        self.assertIs(post["require_second_approver"], True)
        self.assertEqual(
            post["required_approvers"], ["support-lead", "security-reviewer"]
        )

    def test_unknown_arguments_are_rejected_before_any_card(self):
        bad_args = [
            {"filter": "status = 'stale'", "cascade": True},
            {"filter": "status = 'stale'", "tenant": "other"},
            {"filter": "status = 'stale'", "table": "tickets"},
            {"table": "tickets"},
            {"filter": 123},
            {"filter": ""},
        ]
        for args in bad_args:
            with self.subTest(args=args):
                self.cards.clear()
                self.approvals.posts.clear()
                self.db.filters.clear()
                with self.assertRaises(ToolError):
                    asyncio.run(
                        self.request_approval("bulk_delete_records", args, "cleanup")
                    )
                self.assertEqual(self.cards, [])
                self.assertEqual(self.approvals.posts, [])
                self.assertEqual(self.db.filters, [])

    def test_doc_states_unsupported_tools_and_snapshot_limits(self):
        self.assertIn("Unsupported tools and unknown arguments raise", self.md)
        self.assertIn("point-in-time view", self.md)
        self.assertIn("HIL-01's execution example does not implement that re-count", self.md)
        self.assertIn("required_approvers", self.md)


if __name__ == "__main__":
    unittest.main()
