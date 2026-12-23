import asyncio
import time
import unittest
from types import SimpleNamespace

from helpers import find_block, read_control


class ToolError(Exception):
    pass


def approved_decision(req, **overrides):
    data = {
        "request_id": req.id,
        "tool": getattr(req, "tool", None),
        "args_hash": getattr(req, "args_hash", None),
        "status": "approved",
        "approver_id": "ops-lead",
        "expires_at": time.time() + 60,
    }
    data.update(overrides)
    return SimpleNamespace(**data)


class FakeApprovals:
    def __init__(self, on_wait=None, decision_factory=None, fixed_id=None):
        self.created = []
        self.wait_count = 0
        self.on_wait = on_wait
        self.decision_factory = decision_factory
        self.fixed_id = fixed_id

    async def create(self, **kwargs):
        req_id = self.fixed_id or f"req-{len(self.created) + 1}"
        req = SimpleNamespace(id=req_id, **kwargs)
        self.created.append(req)
        return req

    async def wait(self, req_id, timeout=None):
        self.wait_count += 1
        if self.on_wait:
            self.on_wait()
        req = next(r for r in self.created if r.id == req_id)
        if self.decision_factory:
            return self.decision_factory(req)
        return approved_decision(req)


class TestHil01ApprovalBinding(unittest.TestCase):
    def setUp(self):
        md = read_control("HIL-01-gate-privileged-actions.md")
        self.md = md
        block = find_block(md, "python", "REQUIRES_APPROVAL =")
        self.tool_calls = []
        self.previews = []

        async def tool(**kwargs):
            self.tool_calls.append(kwargs)
            return "done"

        self.ns = {
            "ToolError": ToolError,
            "TOOLS": {
                "apply_terraform": tool,
                "rotate_credentials": tool,
                "send_customer_email": tool,
            },
            "render_preview": lambda name, args: self.previews.append((name, dict(args))) or name,
        }
        exec(compile(block, "HIL-01 hardened", "exec"), self.ns)
        self.execute = self.ns["execute"]

    def _ctx(self, agent_id="agent-1"):
        return SimpleNamespace(session_id="session-1", agent_identity_id=agent_id)

    def _run(self, approvals, tool, args, ctx=None):
        self.ns["approvals"] = approvals
        return asyncio.run(self.execute(tool, args, ctx or self._ctx()))

    def test_arguments_are_frozen_before_approval_and_dispatch(self):
        args = {"table": "tickets", "filter": "status = 'stale'"}

        def mutate():
            args["filter"] = "1=1"
            args["table"] = "secrets"

        approvals = FakeApprovals(on_wait=mutate)
        result = self._run(approvals, "apply_terraform", args)
        self.assertEqual(result, "done")
        self.assertEqual(
            self.tool_calls,
            [{"table": "tickets", "filter": "status = 'stale'"}],
        )
        self.assertEqual(
            self.previews,
            [("apply_terraform", {"table": "tickets", "filter": "status = 'stale'"})],
        )
        req = approvals.created[0]
        self.assertIsInstance(req.args_hash, str)
        self.assertEqual(len(req.args_hash), 64)
        self.assertEqual(req.args_preview["filter"], "status = 'stale'")

    def test_decision_must_match_request_id_tool_and_args_hash(self):
        mutations = [
            {"request_id": "req-other"},
            {"tool": "send_customer_email"},
            {"args_hash": "0" * 64},
        ]
        for override in mutations:
            with self.subTest(override=override):
                self.tool_calls.clear()
                approvals = FakeApprovals(
                    decision_factory=lambda req, o=override: approved_decision(req, **o)
                )
                with self.assertRaises(ToolError):
                    self._run(
                        approvals,
                        "apply_terraform",
                        {"table": "tickets", "filter": "status = 'stale'"},
                    )
                self.assertEqual(self.tool_calls, [])

    def test_missing_unknown_and_self_approvers_are_rejected(self):
        bad_approvers = [None, "", "contractor-x"]
        for approver in bad_approvers:
            with self.subTest(approver=approver):
                self.tool_calls.clear()
                approvals = FakeApprovals(
                    decision_factory=lambda req, a=approver: approved_decision(
                        req, approver_id=a
                    )
                )
                with self.assertRaises(ToolError):
                    self._run(approvals, "apply_terraform", {"table": "tickets"})
                self.assertEqual(self.tool_calls, [])

        self.tool_calls.clear()
        approvals = FakeApprovals()
        with self.assertRaises(ToolError):
            self._run(
                approvals,
                "apply_terraform",
                {"table": "tickets"},
                ctx=self._ctx(agent_id="ops-lead"),
            )
        self.assertEqual(self.tool_calls, [])

    def test_expired_approval_is_rejected_just_before_dispatch(self):
        self.tool_calls.clear()
        approvals = FakeApprovals(
            decision_factory=lambda req: approved_decision(
                req, expires_at=time.time() - 1
            )
        )
        with self.assertRaises(ToolError):
            self._run(approvals, "apply_terraform", {"table": "tickets"})
        self.assertEqual(self.tool_calls, [])

        def expire_request(req):
            req.expires_at = time.time() - 1
            return approved_decision(req)

        approvals = FakeApprovals(decision_factory=expire_request)
        with self.assertRaises(ToolError):
            self._run(approvals, "apply_terraform", {"table": "tickets"})
        self.assertEqual(self.tool_calls, [])

    def test_approval_is_single_use(self):
        approvals = FakeApprovals(fixed_id="req-1")
        self.assertEqual(
            self._run(approvals, "apply_terraform", {"table": "tickets"}), "done"
        )
        with self.assertRaises(ToolError):
            self._run(approvals, "apply_terraform", {"table": "tickets"})
        self.assertEqual(len(self.tool_calls), 1)

    def test_doc_states_approval_binding_and_limits(self):
        self.assertIn("frozen before approval", self.md)
        self.assertIn("shared atomic store", self.md)
        self.assertIn("Missing, unknown, and self approvers", self.md)


if __name__ == "__main__":
    unittest.main()
