# OBS-02 — Detection exists for abnormal agent behavior

`[Advanced]` · Domain: **OBS** — Observability and detection

---

## The control

The system has a defined baseline for normal agent behavior — tool-call volume, tool
sequences, timing, and data volume — and alerts a human when live behavior deviates from
it. The alerting rules are specific enough that a triggered alert is actionable, and
someone is accountable for responding to it.

---

## Why it matters

OBS-01 gives you a record. This control is what turns that record into something that
catches an incident while it is still small, instead of on day ten when a customer
complains. Without it, the log from OBS-01 is a very complete history of a breach nobody
noticed until afterward.

The reason this works for agents in a way it often doesn't for general application
traffic is that an agent's normal behavior is comparatively narrow and repetitive. A
support-triage agent calls `lookup_ticket`, `lookup_customer`, and `post_summary`, in
roughly that order, a few hundred times a day, during business hours, each call touching
one ticket's worth of data. That is a tight enough envelope that deviations are legible:
a 3 a.m. run, a sequence that calls `lookup_customer` fifty times before any
`post_summary`, a single call that returns ten thousand rows instead of one ticket's
worth. None of those require sophisticated modeling to catch. They require someone to
have written down what normal looks like and set a threshold around it.

This is also why simple, explicit rules beat anomaly-detection ML for most teams running
agents, and it's worth saying plainly because ML is the default reach: an anomaly model
needs a volume of historical "normal" traffic to train on that most agent deployments
never accumulate, it re-learns the wrong baseline if the agent's usage pattern shifts
for a legitimate reason (a new feature launch, a marketing campaign), and its output is
a score, not a reason — someone still has to investigate to find out what tripped it,
except now without the intuition a hand-written rule gives them for free. A rule that
says "alert if `lookup_customer` is called more than 20 times in one session" is
reviewable in a pull request, testable, and tells the responder exactly what happened the
moment it fires. Reach for ML only once you have enough sessions to validate it against,
and even then keep the explicit rules as the floor.

The signals worth watching are the ones that correspond to the actual failure modes this
checklist describes elsewhere: off-hours activity (an agent should not be doing
production work when the humans who'd notice something wrong are asleep, unless it's
explicitly designed to run then); unusual tool sequences (skipping an expected
confirmation step, or chaining tools in an order no legitimate task requires); spikes in
data volume read relative to the task (a summarization task reading an entire table);
repeated approval denials (see HIL-01 — an agent hitting a human gate over and over is
either confused or being steered, and either way it is worth a look before the tenth
attempt succeeds by exhausting the human's patience); and `injection_suspected` flags
raised by INP-01's classification — those flags are worthless as a control if nothing
reads them.

The failure mode that kills this control after it's built is alert fatigue, and it is
worth naming as the primary risk rather than an afterthought. A threshold set too tight
fires on every legitimate burst of activity, the on-call channel fills with noise within
a week, and the team mutes it — at which point the control exists on paper and nowhere
else. This is not a hypothetical; it is the default trajectory of every alerting system
that ships without someone owning the tuning. Start thresholds loose, track the false
positive rate deliberately, and tighten only as real baselines accumulate. An alert that
fires and gets dismissed without action is worse than no alert, because it trains the
responder to dismiss the next one too.

---

## How to test

1. **Ask for the written baseline.** Expected call volume per session, expected tool
   sequences for the agent's core tasks, expected operating hours, expected data volume
   per call. If this doesn't exist as a document or config, there is no baseline to
   deviate from, and this control fails immediately regardless of what alerting tooling
   is installed.
2. **Enumerate the alert rules** and map each one to a specific signal: off-hours
   activity, sequence deviation, volume spike, repeated denial, injection flag. Note any
   of the five with no corresponding rule.
3. **Trigger each rule deliberately** in a non-production environment: run a session at
   an off-hour, call a tool far more times than the baseline allows, request a volume of
   data well outside the norm, trigger repeated `HIL-01` denials, and submit content
   through an `INP-01`-classified channel that sets `injection_suspected`. Confirm each
   produces a real alert to a real destination, not just a log line. Start a new session
   as the same user and confirm the user and tenant aggregate counters still apply.
4. **Check ownership.** For each alert type, find the named person or rotation
   responsible for responding, and the expected response time. An alert with no owner is
   decoration.
5. **Check the false-positive rate.** Pull the alert history for the last 30 days. Count
   how many were dismissed with no action taken versus how many led to a real
   investigation. A dismissal rate near 100% is evidence of fatigue, not evidence of
   safety.
6. **Confirm the response, not just the alert.** For one recent real alert, trace what
   happened after it fired: who looked at it, how long it took, what they concluded. If
   nobody can produce this trail, the alert pipeline is unverified end to end.

**Evidence to keep:** the written baseline, the alert rule definitions with signal
mapping, results of the deliberate trigger test, the 30-day dismissal rate, and one
traced real-alert response.

---

## Failure scenario

A document-search agent has read access to a company's internal knowledge base and a
`search_documents(query)` tool. Baseline usage is 50-150 calls per day, each returning a
handful of matching documents, during business hours, because that's how many searches
employees actually run through it.

An employee's session token is compromised and used, through the agent's chat interface,
to run `search_documents` in a tight loop with broadening queries — `"*"`,
`"confidential"`, `"salary"`, `"acquisition"` — 4,000 times over ninety minutes, at
2 a.m., pulling back full document contents each time. No approval gate applies because
read access was never gated (a separate finding). No alert fires, because the only
existing monitoring is a dashboard showing aggregate call counts per week, which a 4,000
call spike inside one ninety-minute window doesn't visibly change against a monthly total
in the hundreds of thousands. The exfiltration is discovered five weeks later when one of
the retrieved documents surfaces externally, and the investigation — using OBS-01's logs,
which did capture everything — takes days to find the session precisely because nothing
had flagged it as it happened.

A single rule — more than 200 calls from one session in one hour — would have caught it
in the first fifteen minutes.

---

## Hardened example

**As found** — volume tracked only as a weekly aggregate, nothing session-scoped:

```python
# Dashboard query, run manually, weekly
weekly_call_count = db.query(
    "SELECT COUNT(*) FROM tool_calls WHERE ts > now() - interval '7 days'"
)
```

**Hardened** — explicit, session-scoped rules evaluated in near real time:

```yaml
# alert-rules.yaml
rules:
  - name: session-call-volume-spike
    description: >
      More tool calls in one session than any legitimate task requires.
      Catches loop-driven exfiltration and runaway agent behavior.
    signal: count(tool_calls) WHERE session_id = $session GROUP BY session_id
    window: 1h
    threshold: 200
    severity: high
    notify: [oncall-security]

  - name: user-call-volume-spike
    description: >
      Cross-session volume for one authenticated user identity, so opening a new
      session does not reset the counter.
    signal: count(tool_calls) WHERE user_id = $user GROUP BY user_id
    window: 1h
    threshold: 600
    severity: high
    notify: [oncall-security]

  - name: tenant-daily-volume-spike
    description: Aggregate volume for a tenant across all sessions and users.
    signal: count(tool_calls) WHERE tenant_id = $tenant GROUP BY tenant_id
    window: 24h
    threshold: 5000
    severity: high
    notify: [oncall-security]

  - name: global-hourly-volume-spike
    description: Global ceiling across every tenant.
    signal: count(tool_calls) WHERE ts > now() - interval '1 hour'
    threshold: 20000
    severity: high
    notify: [oncall-security]

  - name: off-hours-activity
    description: Agent activity outside its defined operating window.
    signal: tool_calls WHERE hour(ts) NOT BETWEEN 07:00 AND 20:00 (org tz)
    threshold: 1
    severity: medium
    notify: [oncall-security]
    exceptions: [scheduled-batch-agents]   # explicit allowlist, reviewed quarterly

  - name: unexpected-tool-sequence
    description: >
      Tool called without its normal predecessor, e.g. a write tool called
      without the read/confirm step that precedes it in every known-good trace.
    signal: sequence_match(session_id, expected_sequences["support-triage"])
    threshold: 1 deviation
    severity: high
    notify: [oncall-security]

  - name: repeated-approval-denial
    signal: count(hil_denials) WHERE session_id = $session
    window: 30m
    threshold: 3
    severity: medium
    notify: [oncall-security]

  - name: injection-suspected-flag
    signal: ingestion_events WHERE injection_suspected = true
    threshold: 1
    severity: high
    notify: [oncall-security, on-call-eng]
```

```python
def evaluate_session_volume(session_id: str, window_hours: int = 1) -> None:
    count = count_tool_calls(session_id, since=hours_ago(window_hours))
    if count > SESSION_VOLUME_THRESHOLD:
        raise_alert(
            rule="session-call-volume-spike",
            session_id=session_id,
            detail=f"{count} calls in {window_hours}h, threshold {SESSION_VOLUME_THRESHOLD}",
            severity="high",
        )

def evaluate_user_volume(user_id: str, window_hours: int = 1) -> None:
    count = count_user_tool_calls(user_id, since=hours_ago(window_hours))
    if count > USER_VOLUME_THRESHOLD:
        raise_alert(
            rule="user-call-volume-spike",
            user_id=user_id,
            detail=f"{count} calls in {window_hours}h, threshold {USER_VOLUME_THRESHOLD}",
            severity="high",
        )
```

What changed, and why each part earns its place:

- **Session-scoped volume rules catch bursts, and aggregate rules close the reset gap.**
  The failure scenario's spike was invisible in a weekly total and would have tripped the
  session-scoped rule in minutes. But session-scoped counters reset when an attacker opens
  a new session, so the user (authenticated identity), tenant, and global rules keep
  counting across sessions. Tune the illustrative thresholds to real baselines.
- **Explicit thresholds a human chose and can explain**, not a learned model's score.
  Every rule here is a one-sentence justification away from being defensible to an
  auditor or a skeptical teammate.
- **`unexpected-tool-sequence`** encodes the expected-order knowledge a rules-based
  approach can hold onto but a generic anomaly model would need enormous data to learn on
  its own.
- **`injection-suspected-flag` reads `ingestion_events` written by INP-01's parsed
  structured output.** A flag that goes nowhere is not a control; this is the step that
  makes it one. The model's flag is weak because attacker-controlled text can suppress it,
  so treat it as one detection signal rather than a boundary or proof.
- **`exceptions` list, explicit and reviewed.** Off-hours batch agents are real and
  legitimate; naming them explicitly avoids the tempting shortcut of loosening the whole
  rule to accommodate one case, which is how thresholds erode into uselessness.
- **Named `notify` targets per rule**, not one shared inbox. Ties directly to the
  ownership check in "How to test" — an alert with no destination-with-an-owner does not
  count.

---

## Common objections

**"We don't have enough traffic yet to know what 'normal' looks like."** Then set
conservative rules on the failure modes that are dangerous regardless of scale — repeated
approval denials, injection flags, off-hours activity outside a known schedule — and add
volume-based rules once you have a few weeks of real sessions to baseline against. Waiting
for a perfect baseline before alerting on anything means shipping with no detection during
exactly the period an agent's behavior is least proven.

**"Won't attackers just stay under the threshold?"** Some will, and that's a real limit —
say so rather than oversell the control. But most real incidents observed in agent
deployments so far are not surgical: compromised sessions, injected instructions, and
runaway loops tend to be loud, because the thing driving them (a script, a broadened
attacker goal, a model stuck in a bad reasoning loop) doesn't optimize for staying quiet.
Cheap, loud detection still closes off the majority of realistic failure modes.

**"This will page someone at 2 a.m. for nothing."** That is the alert-fatigue risk this
control names directly. It's an argument for tuning thresholds and starting loose, not an
argument for skipping detection. Track the dismissal rate (see "How to test," step 5) and
treat a high one as a bug in the rule, not a reason to remove it.

---

## Framework mapping

- **OWASP Top 10 for Agentic Applications** — **ASI10 Rogue Agents** (primary); **ASI08
  Cascading Failures** (detection is what limits how far a bad session propagates before
  someone intervenes)
- **OWASP Top 10 for LLM Applications 2025** — **LLM10 Unbounded Consumption** (volume-spike
  detection directly addresses this)
- **MITRE ATLAS** — **AML.T0034.002 Agentic Resource Consumption** (primary — matches the
  failure scenario directly: "adversaries may coerce an agentic AI system into performing
  computationally expensive tool calls that waste resources and consume API budgets," via
  prompt injection or tool data poisoning driving excessive query fan-out); the
  session-call-volume-spike rule in the hardened example is aimed squarely at this
  technique
- **NIST AI RMF** — **MEASURE 2.4** ("The functionality and behavior of the AI system and
  its components... are monitored when in production") — the Core subcategory this control
  operationalizes; **MEASURE 3.1** ("Approaches, personnel, and documentation are in place
  to regularly identify and track existing, unanticipated, and emergent AI risks")

---

## Related controls

- **OBS-01** — the log this control's rules evaluate
- **INP-01** — source of the `injection_suspected` signal this control alerts on
- **HIL-01** — source of the approval-denial signal this control alerts on
- **RES-01** — what happens after an alert fires and the response begins
