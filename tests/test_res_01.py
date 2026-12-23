import threading
import unittest
from types import SimpleNamespace

from helpers import MemoryUsageStore, find_block, read_control


_UNSET = object()


class FakeSwitch:
    def __init__(self, state=_UNSET, error=None):
        if state is _UNSET:
            state = {"global": False, "by_tenant": {}}
        self.state = state
        self.error = error
        self.reads = 0

    def read(self):
        self.reads += 1
        if self.error:
            raise self.error
        return self.state


class TrippingStore(MemoryUsageStore):
    def __init__(self, switch):
        super().__init__()
        self.switch = switch

    def reserve_cost(self, keys, limits, amount):
        ok = super().reserve_cost(keys, limits, amount)
        if ok:
            self.switch.state["global"] = True
        return ok


class FakeTask:
    def __init__(self, task_id, finish_after=1):
        self.id = task_id
        self.finish_after = finish_after
        self.done = False
        self.updates = 0
        self.failure = None

    def update(self, result):
        self.updates += 1
        if self.updates >= self.finish_after:
            self.done = True

    def fail(self, reason):
        self.failure = reason
        self.done = True


class FakeAgent:
    def __init__(self, steps):
        self.steps = list(steps)
        self.calls = 0

    def next_step(self, task):
        self.calls += 1
        return self.steps.pop(0)


def step(cost=0.1, write=False):
    return SimpleNamespace(estimated_cost_usd=cost, is_write=write)


def session(session_id="sess-1", tenant_id="tenant-1"):
    return SimpleNamespace(session_id=session_id, tenant_id=tenant_id)


class TestRes01Limits(unittest.TestCase):
    def setUp(self):
        md = read_control("RES-01-bound-loops-spend-rate.md")
        self.md = md
        hardened = md.split("**Hardened**", 1)[1]
        block = find_block(hardened, "python", "def run_task")
        self.block = block
        self.ns = {}
        exec(compile(block, "RES-01 hardened", "exec"), self.ns)
        self.run_task = self.ns["run_task"]
        self.UsageStore = MemoryUsageStore
        self.BudgetExceeded = self.ns["BudgetExceeded"]
        self.KillSwitchTripped = self.ns["KillSwitchTripped"]
        self.audit = []
        self.executed = []

    def configure(self, steps, results=None, switch=None, on_execute=None):
        self.executed = []
        self.agent = FakeAgent(steps)
        pending = list(results) if results is not None else None

        def execute_once(step_obj):
            self.executed.append(step_obj)
            if on_execute:
                on_execute(step_obj)
            if pending is not None:
                return pending.pop(0)
            return SimpleNamespace(
                failed=False,
                is_retryable=False,
                actual_cost_usd=step_obj.estimated_cost_usd,
            )

        self.ns["agent"] = self.agent
        self.ns["execute_once"] = execute_once
        self.ns["audit_log"] = SimpleNamespace(
            record=lambda *args: self.audit.append(args)
        )
        self.ns["kill_switch_source"] = switch or FakeSwitch()

    def test_cost_reserved_before_call_and_no_overshoot_on_final_step(self):
        store = self.UsageStore()
        store._cost["task:t1"] = 1.99
        self.configure([step(cost=100.0)])
        with self.assertRaises(self.BudgetExceeded):
            self.run_task(FakeTask("t1"), session(), store)
        self.assertEqual(self.executed, [])
        self.assertAlmostEqual(store.spent("task:t1"), 1.99)
        self.assertEqual(self.audit[-1], ("t1", 1, 1.99, "limit"))

    def test_actual_cost_is_reconciled_and_can_stop_final_step(self):
        store = self.UsageStore()
        self.configure(
            [step(cost=1.0)],
            results=[
                SimpleNamespace(
                    failed=False, is_retryable=False, actual_cost_usd=0.25
                )
            ],
        )
        self.run_task(FakeTask("t1"), session(), store)
        self.assertAlmostEqual(store.spent("task:t1"), 0.25)
        self.assertEqual(len(self.executed), 1)
        self.assertEqual(self.audit[-1][-1], "completed")

        store = self.UsageStore()
        self.configure(
            [step(cost=0.10)],
            results=[
                SimpleNamespace(
                    failed=False, is_retryable=False, actual_cost_usd=5.0
                )
            ],
        )
        with self.assertRaises(self.BudgetExceeded):
            self.run_task(FakeTask("t2"), session(), store)
        self.assertEqual(len(self.executed), 1)
        self.assertAlmostEqual(store.spent("task:t2"), 5.0)
        self.assertEqual(self.audit[-1][-1], "limit")

    def test_limits_are_shared_per_session_tenant_and_global(self):
        cases = [
            ("session", (2.0, 1.0, 100.0, 1000.0), None, None),
            ("tenant", (2.0, 10.0, 1.0, 1000.0), "sess-2", None),
            ("global", (2.0, 10.0, 100.0, 1.0), "sess-2", "tenant-2"),
        ]
        for scope, limits, second_session, second_tenant in cases:
            with self.subTest(scope=scope):
                self.ns["COST_LIMITS"] = limits
                store = self.UsageStore()
                self.configure([step(cost=0.75)])
                self.run_task(FakeTask("t1"), session(), store)
                self.assertEqual(len(self.executed), 1)
                second_tenant_id = second_tenant or "tenant-1"
                self.configure([step(cost=0.50)])
                with self.assertRaises(self.BudgetExceeded):
                    self.run_task(
                        FakeTask("t2"),
                        session(
                            session_id=second_session or "sess-1",
                            tenant_id=second_tenant_id,
                        ),
                        store,
                    )
                self.assertEqual(self.audit[-1][-1], "limit")

    def test_atomic_reservation_under_concurrent_threads(self):
        store = self.UsageStore()
        results = []
        lock = threading.Lock()

        def worker():
            ok = store.reserve_cost(["global"], [1.0], 0.75)
            with lock:
                results.append(ok)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(results), 1)
        self.assertEqual(len(results), 8)

    def test_write_rate_limits_are_shared_across_scopes(self):
        cases = [
            ("session", (10, 1, 100, 1000), "sess-1", "tenant-1"),
            ("tenant", (10, 10, 1, 1000), "sess-2", "tenant-1"),
            ("global", (10, 10, 100, 1), "sess-2", "tenant-2"),
        ]
        for scope, limits, second_session, second_tenant in cases:
            with self.subTest(scope=scope):
                self.ns["WRITE_LIMITS"] = limits
                store = self.UsageStore()
                self.configure([step(cost=0.1, write=True)])
                self.run_task(FakeTask("w1"), session(), store)
                self.assertEqual(len(self.executed), 1)
                self.configure([step(cost=0.1, write=True)])
                with self.assertRaises(self.BudgetExceeded):
                    self.run_task(
                        FakeTask("w2"),
                        session(
                            session_id=second_session,
                            tenant_id=second_tenant,
                        ),
                        store,
                    )
                self.assertEqual(len(self.executed), 0)

    def test_write_rate_window_does_not_reset_at_midnight(self):
        self.ns["WRITE_LIMITS"] = (10, 10, 1, 100)
        store = self.UsageStore()
        clock = SimpleNamespace(day="2026-07-01", mono=0.0)
        self.ns["time"] = SimpleNamespace(
            strftime=lambda *_: clock.day,
            gmtime=lambda: None,
            monotonic=lambda: clock.mono,
        )
        self.configure([step(cost=0.1, write=True)])
        self.run_task(FakeTask("w1"), session(), store)
        self.assertEqual(len(self.executed), 1)

        clock.day = "2026-07-02"
        clock.mono = 5.0
        self.configure([step(cost=0.1, write=True)])
        with self.assertRaises(self.BudgetExceeded):
            self.run_task(
                FakeTask("w2"), session("sess-2", "tenant-1"), store
            )
        self.assertEqual(len(self.executed), 0)
        self.assertEqual(self.audit[-1][-1], "limit")

    def test_step_limit_is_shared_across_tasks(self):
        self.ns["STEP_LIMITS"] = (25, 1, 100, 1000)
        store = self.UsageStore()
        self.configure([step(cost=0.1)])
        self.run_task(FakeTask("s1"), session(), store)
        self.configure([step(cost=0.1)])
        with self.assertRaises(self.BudgetExceeded):
            self.run_task(FakeTask("s2"), session(), store)
        self.assertEqual(len(self.executed), 0)

    def test_invalid_cost_values_are_rejected_before_execute(self):
        for bad_estimate in (-1.0, float("nan"), float("inf"), "not-a-number", True):
            with self.subTest(bad_estimate=bad_estimate):
                store = self.UsageStore()
                self.configure([step(cost=bad_estimate)])
                with self.assertRaises(self.BudgetExceeded):
                    self.run_task(FakeTask("bad-cost"), session(), store)
                self.assertEqual(self.executed, [])
                self.assertAlmostEqual(store.spent("task:bad-cost"), 0.0)

        for bad_actual in (-5.0, float("nan"), "not-a-number", True):
            with self.subTest(bad_actual=bad_actual):
                store = self.UsageStore()
                self.configure(
                    [step(cost=0.1)],
                    results=[
                        SimpleNamespace(
                            failed=False,
                            is_retryable=False,
                            actual_cost_usd=bad_actual,
                        )
                    ],
                )
                with self.assertRaises(self.BudgetExceeded):
                    self.run_task(
                        FakeTask("bad-actual"), session(), store
                    )
                self.assertEqual(len(self.executed), 1)
                self.assertAlmostEqual(store.spent("task:bad-actual"), 0.1)
                self.assertEqual(self.audit[-1][-1], "limit")

    def test_failed_call_with_unknown_cost_keeps_estimate(self):
        store = self.UsageStore()
        self.configure(
            [step(cost=0.25)],
            on_execute=lambda step_obj: (_ for _ in ()).throw(
                RuntimeError("tool crashed")
            ),
        )
        with self.assertRaises(RuntimeError):
            self.run_task(FakeTask("t1"), session(), store)
        self.assertAlmostEqual(store.spent("task:t1"), 0.25)
        self.assertAlmostEqual(store.spent("session:sess-1"), 0.25)
        self.assertEqual(self.audit[-1], ("t1", 1, 0.25, "error"))

    def test_reservation_is_released_when_call_never_ran(self):
        switch = FakeSwitch({"global": False, "by_tenant": {}})
        self.configure([step(cost=0.3)], switch=switch)
        store = TrippingStore(switch)
        with self.assertRaises(self.KillSwitchTripped):
            self.run_task(FakeTask("trip"), session(), store)
        self.assertEqual(self.executed, [])
        self.assertAlmostEqual(store.spent("task:trip"), 0.0)
        self.assertAlmostEqual(store.spent("session:sess-1"), 0.0)
        self.assertEqual(set(store._cost.values()), {0.0})
        self.assertEqual(self.audit[-1][-1], "kill-switch")
        self.assertAlmostEqual(self.audit[-1][2], 0.0)

    def test_kill_switch_stops_mid_task_and_respects_tenant(self):
        switch = FakeSwitch({"global": False, "by_tenant": {}})

        def engage_after_first(step_obj):
            if len(self.executed) == 1:
                switch.state["global"] = True

        self.configure(
            [step(cost=0.1), step(cost=0.1)],
            switch=switch,
            on_execute=engage_after_first,
        )
        task = FakeTask("k1", finish_after=2)
        with self.assertRaises(self.KillSwitchTripped):
            self.run_task(task, session(), self.UsageStore())
        self.assertEqual(len(self.executed), 1)
        self.assertEqual(self.agent.calls, 1)
        self.assertGreaterEqual(switch.reads, 3)
        self.assertEqual(self.audit[-1][-1], "kill-switch")

        tenant_switch = FakeSwitch(
            {"global": False, "by_tenant": {"tenant-1": True}}
        )
        self.configure([step(cost=0.1)], switch=tenant_switch)
        with self.assertRaises(self.KillSwitchTripped):
            self.run_task(FakeTask("k2"), session(), self.UsageStore())
        self.assertEqual(self.executed, [])
        self.assertEqual(self.agent.calls, 0)

    def test_kill_switch_fails_closed_when_unreadable_or_malformed(self):
        bad_states = [
            FakeSwitch(error=RuntimeError("config store down")),
            FakeSwitch(None),
            FakeSwitch({"global": "false", "by_tenant": {}}),
            FakeSwitch({"global": False, "by_tenant": []}),
            FakeSwitch({"global": False, "by_tenant": {"tenant-1": "no"}}),
        ]
        for index, switch in enumerate(bad_states):
            with self.subTest(index=index):
                self.configure([step(cost=0.1)], switch=switch)
                with self.assertRaises(self.KillSwitchTripped):
                    self.run_task(
                        FakeTask(f"bad-{index}"), session(), self.UsageStore()
                    )
                self.assertEqual(self.executed, [])
                self.assertEqual(self.agent.calls, 0)

    def test_shared_budgets_start_again_each_day(self):
        store = self.UsageStore()
        clock = SimpleNamespace(day="2026-07-01")
        self.ns["time"] = SimpleNamespace(
            strftime=lambda *_: clock.day,
            gmtime=lambda: None,
            monotonic=lambda: 0.0,
        )
        self.ns["COST_LIMITS"] = (2.0, 10.0, 100.0, 0.15)
        self.configure([step(cost=0.1)])
        self.run_task(FakeTask("t1"), session(), store)
        self.configure([step(cost=0.1)])
        with self.assertRaises(self.BudgetExceeded):
            self.run_task(
                FakeTask("t2"), session("sess-2", "tenant-2"), store
            )
        clock.day = "2026-07-02"
        self.configure([step(cost=0.1)])
        self.run_task(FakeTask("t3"), session("sess-3", "tenant-3"), store)
        self.assertEqual(len(self.executed), 1)

    def test_hardened_example_is_short_and_settles_unknown_cost(self):
        flat = " ".join(self.md.split())
        code_lines = self.block.splitlines()
        self.assertLessEqual(len(code_lines), 100)
        self.assertIn("tests/helpers.py", self.block)
        self.assertIn("keeps the estimate as its charge", flat)
        self.assertIn("reservation released", flat)
        self.assertIn("write-rate keys carry no day", flat)
        self.assertIn("settled on every exit", flat)


if __name__ == "__main__":
    unittest.main()
