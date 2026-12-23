# RES-01 — Loop, spend, and rate limits bound the blast radius of a misbehaving agent

`[Baseline]` · Domain: **RES** — Resilience and abuse

---

## The control

Every agent task runs under an enforced iteration cap, a token/cost budget, and a rate
limit on tool calls — especially writes and outbound calls — set per session, per tenant,
and globally. When any limit is hit, the agent stops, not retries. A kill switch exists,
is documented, and has been exercised in the last quarter.

---

## Why it matters

An agent loop is, mechanically, a program that decides its own next step and can decide to
take another one. Nothing about the architecture guarantees the loop terminates in a
bounded number of steps, a bounded amount of money, or a bounded rate of external calls.
Every other control in this checklist — scoped credentials, input classification, human
gates — assumes the agent takes a *finite* number of actions before something notices. RES-01
is the control that makes that assumption true regardless of what goes wrong elsewhere.

The mechanism to worry about is not exotic. A tool call fails, the agent — reasonably,
following its instructions to accomplish the task — retries. The retry fails the same way,
for the same reason. Nothing in the loop distinguishes "transient, try again" from
"structural, will never succeed," so it retries again. Each retry is a full model
invocation: tokens in, tokens out, dollars spent, and if the failing call is a write, each
attempt may also be a side effect. A single stuck task can burn a budget meant for a day's
traffic in minutes, and it does this while looking, from the outside, like the agent
diligently doing its job.

Denial-of-wallet is the adversarial version of the same mechanism. An attacker does not
need a model exploit to hurt you financially — they need to find an input that makes the
agent do a lot of expensive work per request. A prompt that induces a long chain of tool
calls, a document that causes the agent to re-read and re-summarize itself, a query
crafted to maximize retrieved context: all of these turn one cheap-looking request into an
expensive one, repeated as many times as the attacker cares to send it. Without a per-request
and per-tenant ceiling, the attacker's cost to send the request and your cost to serve it
are wildly asymmetric, and that asymmetry is the entire attack.

Multi-agent systems compound this. When one agent calls another, a runaway loop in the
callee does not stay contained — the caller is waiting on it, possibly retrying its own
call to the caller in turn, and the cost and step count multiply across the chain instead
of adding. A limit enforced only at the outermost agent misses every runaway that starts
one layer down. This is a distinct failure from a single agent's loop, and it needs its own
budget accounting, not an assumption that the outer limit will eventually catch it.

None of this requires the model to be "hacked." It requires only that the loop keep
choosing to continue, which is its default behavior, and that nothing external forces it to
stop. That is why this is Baseline rather than Intermediate or Advanced: it is cheap to
build, it does not depend on understanding any specific attack, and it bounds the damage
from every failure mode in this checklist that you have not yet found — including the ones
you have not thought of yet.

---

## How to test

Executable by a reviewer who did not build the system.

1. **Find the iteration cap.** Locate the code or config that limits how many steps, tool
   calls, or model turns a single task can take. If you cannot find an enforced number —
   not a guideline, an enforced number — that is a finding.
2. **Find the budget enforcement point.** Confirm token and cost budgets exist per session,
   per tenant, and globally, and confirm where they are checked. A budget tracked only in a
   dashboard that a human reviews later is not enforcement; it is a postmortem input.
3. **Check retry logic specifically.** Find every place the system retries a failed tool
   call or model call. Confirm there is a maximum retry count, backoff, and — critically —
   that retries count against the same iteration and cost caps as forward progress. A
   "retry loop" that resets the counter each attempt is not bounded.
4. **Check rate limits on write and outbound calls.** These are the calls with real-world
   or financial consequences. Confirm a per-minute or per-task ceiling exists independent of
   the overall budget, since a fast, cheap loop can still hammer a downstream system.
5. **Trace the multi-agent path, if one exists.** If this agent calls or is called by
   others, confirm budgets and step counts propagate across the call chain rather than
   resetting at each hop. Ask what stops agent A from re-invoking agent B in a cycle.
6. **Find the kill switch and test it.** Locate the mechanism that halts a specific task,
   a tenant, or the whole system on demand. Trigger it in a non-production environment and
   confirm the agent actually stops mid-task — not just that new tasks are refused.
7. **Confirm what happens at the limit.** When a cap is hit, does the agent stop cleanly,
   or does it silently swallow the limit and keep going with degraded behavior? Both need
   to be checked; the second is a common bug in home-grown budget code.

**Evidence to keep:** the enforced limit values and where each is checked in code, the
retry configuration, the kill-switch runbook, and the timestamped record of the last time
it was tested end to end.

---

## Failure scenario

A coding agent is given write access to a ticketing system so it can update ticket status
after resolving issues. A downstream permissions change quietly revokes its write scope on
one ticket queue. The agent finishes its analysis, calls `update_ticket_status`, gets a 403,
and — per its instructions to "ensure the ticket is updated before finishing" — retries.
The 403 is deterministic; every retry fails identically.

There is no retry cap tied to the task's iteration budget, only a generic HTTP client
retry wrapper set to retry indefinitely on 5xx-or-similar with a short fixed delay. The
agent's own reasoning loop treats each failed attempt as new information and tries a
slightly different approach — reformatting the payload, re-authenticating, trying an
adjacent tool — each of which is itself a full model call. Over the following six hours,
unattended overnight, the task consumes the team's entire monthly token budget on a single
stuck ticket, and the retry traffic against the ticketing API trips its own downstream rate
limiter, which then starts rejecting requests from other, unrelated internal tools sharing
that API key.

Nobody attacked anything. No credential was misused beyond its scope. The cost was the
absence of a cap that would have stopped the fifth attempt, let alone the five-hundredth.

---

## Hardened example

**As found** — an agent loop with no enforced ceiling, and a retry wrapper that treats
every failure as retryable:

```python
def run_task(task):
    while not task.done:
        step = agent.next_step(task)
        result = execute_with_retry(step)   # retries forever on failure
        task.update(result)
```

**Hardened**: iteration, cost, and write-rate limits enforced at the loop boundary
for the task, session, tenant, and globally, with reservations and a fail-closed kill
switch:

```python
import math, time
MAX_STEPS, MAX_COST_USD, MAX_WRITE_CALLS_PER_MIN = 25, 2.00, 10
COST_LIMITS = (MAX_COST_USD, 10.00, 100.00, 1000.00)
STEP_LIMITS = (MAX_STEPS, 100, 500, 2000)
WRITE_LIMITS = (MAX_WRITE_CALLS_PER_MIN, 20, 60, 200)

class BudgetExceeded(Exception): pass
class KillSwitchTripped(Exception): pass

# UsageStore interface: take_step, reserve_cost, reconcile_cost, over_cost_limit,
# take_write_slot(keys, limits, now), spent. Working store: tests/helpers.py.
def _keys(task, session, daily=True):
    base = (f"task:{task.id}", f"session:{session.session_id}", f"tenant:{session.tenant_id}")
    if not daily: return (*base, "global")
    day = time.strftime("%Y-%m-%d", time.gmtime())
    return (*base[:2], f"{base[2]}:{day}", f"global:{day}")
def kill_switch_engaged(session):
    try:
        state = kill_switch_source.read()
    except Exception as exc:
        raise KillSwitchTripped("kill switch unreadable") from exc
    if not isinstance(state, dict) or not isinstance(state.get("global"), bool):
        raise KillSwitchTripped("kill switch invalid")
    tenants = state.get("by_tenant", {})
    value = tenants.get(session.tenant_id, False) if isinstance(tenants, dict) else None
    if not isinstance(value, bool):
        raise KillSwitchTripped("kill switch invalid")
    return state["global"] or value
def _cost(value, label):
    try:
        if isinstance(value, bool):
            raise ValueError
        cost = float(value)
    except (TypeError, ValueError):
        raise BudgetExceeded(f"invalid {label}") from None
    if not math.isfinite(cost) or cost < 0:
        raise BudgetExceeded(f"invalid {label}")
    return cost
def run_task(task, session, store):
    keys, write_keys = _keys(task, session), _keys(task, session, daily=False)
    steps, outcome = 0, "error"
    try:
        while not task.done:
            steps += 1
            if kill_switch_engaged(session):
                raise KillSwitchTripped(f"task {task.id}: kill switch")
            if not store.take_step(keys, STEP_LIMITS):
                raise BudgetExceeded(f"task {task.id}: step cap")
            step = agent.next_step(task)
            estimate = _cost(step.estimated_cost_usd, "estimate")
            if step.is_write and not store.take_write_slot(
                    write_keys, WRITE_LIMITS, time.monotonic()):
                raise BudgetExceeded(f"task {task.id}: write rate")
            if not store.reserve_cost(keys, COST_LIMITS, estimate):
                raise BudgetExceeded(f"task {task.id}: cost cap")
            started, charged, settled = False, estimate, False
            try:
                if kill_switch_engaged(session):
                    raise KillSwitchTripped(f"task {task.id}: kill switch")
                started = True
                result = execute_once(step)
                raw = getattr(result, "actual_cost_usd", None)
                actual = estimate if raw is None else _cost(raw, "actual cost")
                charged = actual
                store.reconcile_cost(keys, estimate, actual)
                settled = True
            finally:
                if not settled:  # release if never ran; keep estimate otherwise
                    store.reconcile_cost(keys, estimate, charged if started else 0.0)
            if store.over_cost_limit(keys, COST_LIMITS):
                raise BudgetExceeded(f"task {task.id}: cost cap after actual")
            if result.failed and not result.is_retryable:
                outcome = "failed"
                task.fail(reason=result.error)
                return
            task.update(result)
        outcome = "completed"
    except BudgetExceeded:
        outcome = "limit"
        raise
    except KillSwitchTripped:
        outcome = "kill-switch"
        raise
    finally:
        audit_log.record(task.id, steps, store.spent(keys[0]), outcome)
```

```yaml
kill_switch:
  global: false
  by_tenant: {}
  last_tested: "2026-07-01"
```

What changed, and why each part earns its place:

- **Cost is reserved before the call and settled on every exit.** The loop refuses a
  step when `spent + estimate` exceeds any of the task, session, tenant, or global limit,
  then reserves the estimate before executing. A call that never ran has its reservation
  released. A call that ran with a known actual cost is reconciled to that cost. A call
  that failed or returned no valid actual cost keeps the estimate as its charge, and an
  invalid actual cost still raises `BudgetExceeded`. If the actual cost pushes a scope
  over its limit, the loop raises even on the final step. Without the reservation a
  100-dollar estimate could run against a 2-dollar cap and overshoot.
- **Invalid estimates are rejected before accounting.** A negative, NaN, infinite, or
  non-numeric estimate raises instead of corrupting shared totals; negative, NaN,
  infinite, or non-numeric actual costs raise too, with the estimate retained as the
  charge because the call already ran.
- **Counters are shared, and the store is a short interface over one transactional
  backend.** Opening a new task or session shares the session, tenant, and global counters
  through atomic check-and-increment operations; a working in-memory store lives in
  `tests/helpers.py`, and production must use one shared transactional store so
  concurrent workers cannot both pass a check. Tenant and global budgets start again each
  UTC day, while write-rate keys carry no day so a write window does not reset at
  midnight. `time.monotonic()` is only comparable inside one process; a store shared by
  several hosts must use its own server clock for the write window.
- **Failures are classified as retryable or not.** A 403 is not a network blip; retrying
  it is pure waste. This single change would have stopped the failure scenario at the
  first retry.
- **Write rate limits are separate and apply across tasks per session, tenant, and
  globally.** A cheap loop can still hammer a downstream system, and a fresh task cannot
  bypass the shared write window, including across UTC midnight.
- **The kill switch is read on every pass and again before dispatch, and fails closed.**
  A missing, unreadable, or malformed config raises `KillSwitchTripped` and stops the
  task instead of assuming it is off. A switch that only prevents new tasks does not stop
  one already running, and a trip before dispatch releases the reservation.
- **Audit recording happens on the way out, including error, limit, and kill-switch
  stops.** The record carries the charged spend, including the estimate retained for a
  call whose real cost is unknown, instead of losing cap-hit evidence when an exception
  propagates.
- **`last_tested` is a field, not a comment.** An untested kill switch is a belief, not a
  control.

---

## Common objections

**"Hard caps will cut off legitimate long-running tasks."** Then the cap is a design
input, not an afterthought — size it to the legitimate p99 with headroom, and give the
agent a way to request an explicit extension that a human or a separate policy approves,
rather than letting every task retry unbounded by default.

**"We already have cloud billing alerts."** Billing alerts tell you after the money is
spent, typically with enough lag that a fast loop has already finished doing the damage.
This control stops the spend while it is happening, at the process that is causing it —
alerts and this control are complementary, not substitutes for each other.

**"Our retries have exponential backoff, that's enough."** Backoff slows the rate of a
runaway loop; it does not bound its total cost or duration, and an indefinite retry with
backoff still finishes unbounded, just later. It also does nothing for a failure that is
non-retryable in the first place, which is the more common real-world case.

---

## Framework mapping

- **OWASP Top 10 for Agentic Applications** (final, Dec 2025) — **ASI08 Cascading
  Failures** (primary: unbounded loops and multi-agent chains multiplying cost and step
  count); **ASI10 Rogue Agents** (an agent that continues acting outside intended bounds)
- **OWASP Top 10 for LLM Applications 2025** — **LLM10 Unbounded Consumption** (primary)
- **MITRE ATLAS** — **AML.T0034.002 Agentic Resource Consumption** (primary — "adversaries
  may coerce an agentic AI system into performing computationally expensive tool calls
  that waste resources and consume API budgets," the exact denial-of-wallet mechanism this
  control bounds, whether triggered adversarially or by a stuck retry loop)
- **NIST AI RMF** — **MANAGE 2.4** ("Mechanisms are in place and applied, and
  responsibilities are assigned and understood, to supersede, disengage, or deactivate AI
  systems that demonstrate performance or outcomes inconsistent with intended use") — the
  Core subcategory this control's kill switch requirement operationalizes directly;
  **MEASURE 2.7** ("AI system security and resilience... are evaluated and documented")

---

## Related controls

- **TOOL-01** — narrows what each action can do; RES-01 bounds how many times and how fast
  it can be done
- **OBS-01** — the telemetry this control's budgets and kill switch depend on to trigger
- **HIL-01** — a human gate for actions that should not proceed even within budget
