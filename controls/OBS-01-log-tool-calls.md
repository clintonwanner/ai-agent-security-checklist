# OBS-01 — Tool calls, arguments, and results are logged well enough to reconstruct an incident

`[Baseline]` · Domain: **OBS** — Observability and detection

---

## The control

Every tool call an agent makes is logged with enough detail — tool name, arguments,
result summary, identity, session ID, and timestamp — that a reviewer with no other
access can reconstruct what the agent did, in what order, and why, after the fact. The
log is retained long enough to matter and cannot be edited by the agent that produced it.

---

## Why it matters

An agent's behavior is not code review. You cannot read the agent's "source" to know
what it will do, because what it does is a function of the model's output on a given
input, which varies. The only artifact that tells you what actually happened is the
record of what it actually called, with what arguments, and what came back. Without that
record, every incident investigation starts from the agent's own transcript — which may
be incomplete, truncated by a context window, or, if the agent was compromised, an
unreliable narrator of its own actions.

The specific fields matter because each answers a different question an investigator
will ask. The tool name and full arguments answer *what was attempted* — and "full" is
load-bearing: a summarized or truncated argument list hides exactly the crafted string
that mattered, like an injected instruction embedded in a filename or a SQL fragment
built from untrusted input. The result summary answers *what happened*, which is not
always inferable from the call — a call can succeed at the API level while returning
data the agent should not have received. The identity and session ID answer *who and
which run* (see IDN-02), without which every other field is an anonymous action. The
timestamp orders events across tools and services that otherwise have no shared clock.
The model's stated reasoning, where the platform exposes it, answers *why* — it is the
only field that reconstructs intent rather than effect, and it is often what turns "the
agent read this file" into "the agent read this file because a prior tool result told it
to," which is the signature of prompt injection.

Retention is not a checkbox. Incidents are rarely noticed the day they happen — the
support agent's overreach, the coding agent's bad commit, the RAG pipeline that leaked a
document, all tend to surface weeks later when someone downstream notices the
consequence. A logging pipeline with a seven-day retention window that gets discovered on
day ten has, for practical purposes, no logs.

Log integrity is the part teams skip. If the agent's own credential can write to, modify,
or delete its action log, the log is not evidence — it is a self-report. An agent that has
been compromised, or is simply following injected instructions to cover its tracks, has
every reason and every means to edit the one record that would reveal it. The log has to
be written by infrastructure the agent's runtime credential cannot reach: a separate
service, an append-only store, a different account.

And this control has a real tension inside it, not a footnote: the same arguments and
results you need for investigation routinely contain the things you least want sitting
in a log — API keys passed as tool arguments, customer PII returned by a lookup,
full document contents. Logging everything verbatim turns your observability pipeline
into a second, less-protected copy of your most sensitive data, with looser access
controls than the systems it is watching. Logging nothing usable turns your incident
response into guesswork. The answer is not to pick one side; it's to log structurally —
capture shape, size, and a redacted or hashed form of sensitive fields, with a
separate, tightly access-controlled path for the rare case investigators need the raw
value.

---

## How to test

1. **Trigger one call per registered tool** in a non-production environment and locate
   the resulting log entry.
2. **Check for all required fields**: tool name, full arguments (or an explicit, reviewed
   redaction of specific sensitive fields — not a blanket summary), a result summary,
   agent identity, session/correlation ID, and timestamp. Note which are present, which
   are missing, and which are silently truncated.
3. **Check for reasoning capture**, if the platform exposes it (e.g., a chain-of-thought
   or planning field before tool selection). Confirm it reaches the log, not just the
   agent's live context.
4. **Verify retention** against a real number: pull the oldest entry currently in the
   store and confirm the gap between it and now meets or exceeds the organization's
   defined investigation window (30/90/365 days — whatever was actually decided, not
   assumed).
5. **Test write access.** Using the agent's own runtime credential, attempt to modify or
   delete an existing log entry. It must fail. If the agent's credential and the log
   store's write credential are the same principal, this is a finding regardless of the
   attempt's outcome.
6. **Audit for secrets in the log.** Search a sample of recent entries for patterns
   consistent with API keys, tokens, or full PII. Anything found is a finding — both
   because it should not be there and because it proves the redaction path is not being
   used.
7. **Reconstruct one real session from logs alone**, with no access to the agent's own
   transcript or platform. Confirm the sequence of tool calls and their outcomes can be
   rebuilt in order.

**Evidence to keep:** sample log entries per tool showing all required fields, the
retention window check, the write-access test result, and the secrets-audit findings.

---

## Failure scenario

A data-analysis agent has a `run_query(sql)` tool against a read replica. Logging was
added late and captures only `{"tool": "run_query", "status": "success", "timestamp":
...}` — no arguments, because an early version of the logger printed full query text
including a hardcoded credential a developer had pasted into a one-off query during
testing, and rather than fix the redaction, the team stripped arguments from the log
entirely.

Three months later, a customer reports that data belonging to a different account
appeared in a report. The support team wants to know: did the agent run a query without
a tenant filter, and if so, on whose instruction. The log shows forty-one successful
`run_query` calls that day. None of them show what was queried. There is no way to
determine which call touched the wrong tenant, whether it was one call or several, or
whether the missing filter came from the agent's own reasoning or from injected content
in a report template it had been asked to summarize. The investigation closes
inconclusive, and the same gap is still there for the next occurrence.

---

## Hardened example

**As found** — status only, arguments dropped after a redaction incident:

```python
def log_tool_call(tool_name, status):
    logger.info(f"{tool_name} {status}")
```

**Hardened** — structured, redacted by field with a keyed HMAC, sent to a store the agent
cannot write to:

```python
import hashlib
import hmac
import json
import os
import time
import boto3

SENSITIVE_ARG_KEYS = {"api_key", "password", "ssn", "credit_card"}
# Loaded by the log-writer process from a secret manager/KMS outside the log
# store and outside the agent's runtime. Never store this key in the logs.
REDACTION_KEY = os.environ["LOG_REDACTION_KEY"].encode()
firehose = boto3.client("firehose")  # agent's own IAM role has no access to this stream

def _redact_value(value) -> str:
    digest = hmac.new(REDACTION_KEY, str(value).encode(), hashlib.sha256).hexdigest()[:16]
    return f"<redacted:hmac-sha256:{digest}>"

def redact(value, key=None):
    """Recursively keep shape for investigation; replace sensitive keys with
    a keyed HMAC marker instead of the value. Nested dicts and lists are handled."""
    if key is not None and str(key).lower() in SENSITIVE_ARG_KEYS:
        return _redact_value(value)
    if isinstance(value, dict):
        return {k: redact(v, k) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value

def log_tool_call(tool_name, args, result, agent_id, session_id, reasoning=None):
    entry = {
        "ts": time.time(),
        "agent_id": agent_id,
        "session_id": session_id,
        "tool": tool_name,
        "args": redact(args),
        "result_summary": {
            "status": result.status,
            "row_count": getattr(result, "row_count", None),
            "bytes": len(result.raw) if hasattr(result, "raw") else None,
        },
        "reasoning": reasoning,
    }
    # Written via the app's logging role, not the agent's own credential.
    # Firehose -> S3, bucket policy denies delete/overwrite to any principal
    # other than the log-writer role; the agent's role is not on the allow list.
    firehose.put_record(
        DeliveryStreamName="agent-tool-call-log",
        Record={"Data": (json.dumps(entry) + "\n").encode()},
    )
```

What changed, and why each part earns its place:

- **Structured fields, not a free-text message.** `agent_id` and `session_id` make every
  entry attributable and correlatable (IDN-02); `result_summary` captures shape (row
  count, byte size) even where the raw payload is not stored, which is often enough to
  spot an anomalous read.
- **Field-level redaction, not blanket suppression, with a keyed HMAC instead of an
  unsalted hash.** Sensitive argument keys are redacted at any nesting depth. An unsalted
  SHA-256 of an SSN or card number is not redaction: the value space is small enough to
  brute-force offline in minutes. HMAC-SHA256 with a key held outside the log store (and
  outside the agent's runtime) still lets an investigator confirm *whether* a given secret
  value was used by comparing markers, without the log ever holding the value or making
  offline guessing practical. Rotate the key per retention epoch so markers cannot be
  correlated across epochs. The tradeoff is key management: if the key leaks, low-entropy
  values are guessable again. If equality checks are not needed, dropping sensitive values
  entirely and logging only the key name and value type is stronger and simpler. Everything
  else stays in full, which is what the earlier incident overcorrected away from.
- **`reasoning` captured when available.** Optional, but if the agent platform exposes a
  planning or rationale field, it is logged — this is the field most likely to reveal an
  injected instruction as the cause of an odd tool call.
- **Delivery via a separate role with a bucket policy that excludes the agent's own
  principal.** The agent can produce log entries; it cannot modify or delete existing
  ones. This is the integrity guarantee — without it, everything else in this file is a
  self-report.

---

## Common objections

**"Full arguments will blow up our log volume and cost."** Structured logging with
field-level redaction is usually smaller than free-text logging done carelessly, because
you control what's verbose. If volume is genuinely a cost problem, sample verbosely on a
percentage of calls and always log result shape and status on the rest — do not solve
cost by dropping the fields that make the log useful.

**"We already log this in our LLM observability platform (LangSmith, Langfuse, etc.)."**
Check whether that platform's storage is reachable and writable by the agent's own
runtime credential, and whether its retention matches your investigation window by
default — many default to 14 or 30 days on free/starter tiers. A great UI over a log the
agent can edit or that expires before anyone looks is not evidence.

**"Redaction rules will miss something eventually."** True, and worth saying plainly.
Treat the sensitive-key list as a maintained artifact, not a one-time list — review it
whenever a new tool is added. It will not be perfect; it needs to be paired with tight
access control on the log store itself so that a missed field is not also a public one.

---

## Framework mapping

- **OWASP Top 10 for Agentic Applications** — **ASI10 Rogue Agents** (detection depends on
  a log the agent cannot shape); **ASI02 Tool Misuse** (reconstructing misuse requires
  argument-level detail)
- **OWASP Top 10 for LLM Applications 2025** — **LLM02 Sensitive Information Disclosure**
  (the redaction tension addressed directly above)
- **CWE-778** Insufficient Logging
- **CWE-532** Insertion of Sensitive Information into Log File
- **NIST AI RMF** — MEASURE function (ongoing monitoring); **MANAGE 4.1** ("Post-deployment
  AI system monitoring plans are implemented, including mechanisms for capturing and
  evaluating input from users and other relevant AI actors, appeal and override,
  decommissioning, incident response, recovery, and change management") — the log this
  control specifies is the substrate MANAGE 4.1's incident response and recovery mechanisms
  run on
- **MITRE ATLAS** — no technique maps cleanly. Logging integrity is a defensive control
  that resists an adversary technique (an attacker with agent influence editing or evading
  its own record) rather than a cataloged attacker action in itself.

---

## Related controls

- **IDN-02** — the identity and session fields this log depends on
- **OBS-02** — detection logic that runs on top of this log
- **HIL-01** — approval decisions should be logged with the same rigor as tool calls
- **DAT-01** — data-handling rules that govern what is safe to place in the log at all
