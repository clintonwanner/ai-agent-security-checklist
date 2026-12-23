import asyncio
import time
import unittest
from types import SimpleNamespace

from helpers import find_block, read_control


class ToolError(Exception):
    pass


class FakeTime:
    def __init__(self, wall=1000.0, mono=100.0):
        self.wall = wall
        self.mono = mono

    def time(self):
        return self.wall

    def monotonic(self):
        return self.mono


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
        block = find_block(md, "python", "READ_ONLY_TOOLS =")
        self.tool_calls = []
        self.previews = []
        self.denials = []

        async def tool(**kwargs):
            self.tool_calls.append(kwargs)
            return "done"

        self.ns = {
            "ToolError": ToolError,
            "TOOLS": {
                "get_ticket": tool,
                "list_tickets": tool,
                "apply_terraform": tool,
                "rotate_credentials": tool,
                "send_customer_email": tool,
            },
            "render_preview": lambda name, args: self.previews.append((name, dict(args))) or name,
            "hil_denials": SimpleNamespace(record=lambda **kw: self.denials.append(kw)),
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
        self.assertEqual(self.denials, [])

    def test_decision_must_match_request_id_tool_and_args_hash(self):
        mutations = [
            {"request_id": "req-other"},
            {"tool": "send_customer_email"},
            {"args_hash": "0" * 64},
        ]
        for override in mutations:
            with self.subTest(override=override):
                self.tool_calls.clear()
                self.denials.clear()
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
                self.assertEqual(len(self.denials), 1)
                self.assertEqual(self.denials[0]["session_id"], "session-1")
                self.assertEqual(self.denials[0]["tool"], "apply_terraform")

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

    def test_monotonic_deadline_rejects_clock_rollback(self):
        fake = FakeTime(wall=1000.0, mono=100.0)
        self.ns["time"] = fake

        def roll_back():
            fake.mono = 500.0
            fake.wall = -9000.0

        approvals = FakeApprovals(
            on_wait=roll_back,
            decision_factory=lambda req: approved_decision(req, expires_at=1300.0),
        )
        with self.assertRaises(ToolError):
            self._run(approvals, "apply_terraform", {"table": "tickets"})
        self.assertEqual(self.tool_calls, [])
        self.assertEqual(self.denials[-1]["reason"], "approval expired")

    def test_service_expiry_rejects_wall_clock_forward_jump(self):
        fake = FakeTime(wall=1000.0, mono=100.0)
        self.ns["time"] = fake

        def jump_forward():
            fake.wall = 5000.0

        approvals = FakeApprovals(on_wait=jump_forward)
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

    def test_default_deny_gates_new_tools_and_unknown_names_raise(self):
        approvals = FakeApprovals()
        self.assertEqual(
            self._run(approvals, "get_ticket", {"id": 1}), "done"
        )
        self.assertEqual(len(approvals.created), 0)
        self.assertEqual(self.tool_calls, [{"id": 1}])

        async def delete_database(**kwargs):
            self.tool_calls.append(kwargs)
            return "deleted"

        self.ns["TOOLS"]["delete_database"] = delete_database
        self.tool_calls.clear()
        approvals = FakeApprovals()
        self.assertEqual(
            self._run(approvals, "delete_database", {"name": "prod"}), "deleted"
        )
        self.assertEqual(len(approvals.created), 1)
        self.assertEqual(self.tool_calls, [{"name": "prod"}])

        for bad_name in ["delete_database ", "apply_terraform ", "not_registered"]:
            with self.subTest(bad_name=bad_name):
                self.tool_calls.clear()
                self.denials.clear()
                approvals = FakeApprovals()
                with self.assertRaises(ToolError):
                    self._run(approvals, bad_name, {"x": 1})
                self.assertEqual(self.tool_calls, [])
                self.assertEqual(approvals.created, [])
                self.assertEqual(self.denials[-1]["reason"], "unknown tool")

    def test_only_json_native_argument_types_are_accepted(self):
        bad_args = [
            {"files": ("a", "b")},
            {1: "a"},
            {"value": {1, 2}},
            {"value": b"bytes"},
            {"value": object()},
            {"value": float("nan")},
            {"value": float("inf")},
        ]
        for args in bad_args:
            with self.subTest(args=args):
                self.tool_calls.clear()
                self.previews.clear()
                self.denials.clear()
                approvals = FakeApprovals()
                with self.assertRaises(ToolError):
                    self._run(approvals, "apply_terraform", args)
                self.assertEqual(approvals.created, [])
                self.assertEqual(self.previews, [])
                self.assertEqual(self.tool_calls, [])
                self.assertEqual(len(self.denials), 1)

        self.tool_calls.clear()
        approvals = FakeApprovals()
        self.assertEqual(
            self._run(approvals, "apply_terraform", {"files": ["a", "b"]}),
            "done",
        )
        self.assertEqual(len(approvals.created), 1)

    def test_every_refusal_emits_denial_event(self):
        self.tool_calls.clear()
        approvals = FakeApprovals(decision_factory=lambda req: None)
        with self.assertRaises(ToolError):
            self._run(approvals, "apply_terraform", {"table": "tickets"})
        self.assertEqual(self.tool_calls, [])
        denial = self.denials[-1]
        self.assertEqual(denial["session_id"], "session-1")
        self.assertEqual(denial["tool"], "apply_terraform")
        self.assertEqual(denial["reason"], "not approved")

    def test_doc_states_default_deny_json_types_monotonic_and_denial_event(self):
        self.assertIn("READ_ONLY_TOOLS", self.md)
        self.assertIn("Default deny", self.md)
        self.assertIn("unknown tool name raises", self.md)
        self.assertIn("JSON-native", self.md)
        self.assertIn("time.monotonic()", self.md)
        self.assertIn("hil_denials", self.md)
        self.assertIn("denial event", self.md)
        self.assertIn("frozen before approval", self.md)
        self.assertIn("shared atomic store", self.md)
        self.assertIn("Missing, unknown, and self approvers", self.md)


if __name__ == "__main__":
    unittest.main()
