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
will ask. The tool name and argument fields answer *what was attempted*. A blanket summary or
truncation hides exactly the crafted string that mattered, like an injected instruction
embedded in a filename or a SQL fragment built from untrusted input, so each tool should
name the specific fields that are safe to log verbatim and record a marker or HMAC for
the rest rather than dropping arguments wholesale. The result summary answers *what
happened*, which is not always inferable from the call: a call can succeed at the API
level while returning
data the agent should not have received. The identity and session ID answer *who and
which run* (see IDN-02), without which every other field is an anonymous action. The
timestamp orders events across tools and services that otherwise have no shared clock.
The model's stated reasoning, where the platform exposes it, can answer *why*. It is
often what turns "the agent read this file" into "the agent read this file because a
prior tool result told it to," which is the signature of prompt injection. It is also
free text that can repeat secrets, tool output, or attacker-supplied instructions, so it
does not belong in this log verbatim; record its length or a keyed HMAC, and keep the raw
text, if retained at all, in a separate tightly access-controlled store.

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
2. **Check for all required fields**: tool name, argument detail (an explicit, reviewed
   per-tool allowlist of safe fields logged verbatim, with other fields and key names
   replaced by markers or HMACs, not a blanket summary), a result summary, agent
   identity, session/correlation ID, and timestamp. Note which are present, which are
   missing, and which are silently truncated.
3. **Check reasoning handling**, if the platform exposes reasoning (e.g., a chain-of-thought
   or planning field before tool selection). Confirm the log records only a bounded
   representation such as length or a keyed HMAC, never raw free text that may echo
   secrets or attacker-supplied instructions.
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

**Hardened**: structured, with an allowlist of safe fields per tool and a keyed HMAC for
everything else, sent to a store the agent cannot write to:

```python
import hashlib
import hmac
import json
import os
import time
import boto3

# Only these scalar argument fields are logged verbatim, per tool. Every other
# key name and value, including nested structures, becomes a keyed HMAC.
SAFE_ARG_FIELDS = {
    "run_query": frozenset({"limit"}),
    "read_ticket": frozenset({"ticket_id"}),
}
SAFE_STATUSES = frozenset({"success", "error", "denied"})
# Loaded by the log-writer process from a secret manager/KMS outside the log
# store and outside the agent's runtime. Never store this key in the logs.
REDACTION_KEY = os.environ["LOG_REDACTION_KEY"].encode()
firehose = boto3.client("firehose")  # agent's own IAM role has no access to this stream

def _digest(value) -> str:
    if not isinstance(value, str):
        try:
            value = json.dumps(value, sort_keys=True)
        except TypeError:
            value = repr(value)
    return hmac.new(REDACTION_KEY, value.encode(), hashlib.sha256).hexdigest()[:16]

def _redacted(value) -> str:
    return f"<redacted:hmac-sha256:{_digest(value)}>"

def redact_args(tool_name, args):
    if not isinstance(args, dict):
        return {"value": _redacted(args)}
    safe = SAFE_ARG_FIELDS.get(tool_name, frozenset())
    out = {}
    for key, value in args.items():
        if isinstance(key, str) and key in safe and isinstance(value, (str, int, float, bool)):
            out[key] = value
        else:
            out[f"<redacted-key:{_digest(str(key))}>"] = _redacted(value)
    return out

def log_tool_call(tool_name, args, result, agent_id, session_id, reasoning=None):
    status = getattr(result, "status", None)
    safe_status = isinstance(status, str) and status in SAFE_STATUSES
    row_count = getattr(result, "row_count", None)
    if not (isinstance(row_count, int) and not isinstance(row_count, bool)):
        row_count = None if row_count is None else _redacted(row_count)
    summary = {
        "status": status if safe_status else _redacted(status),
        "row_count": row_count,
        "bytes": len(result.raw) if hasattr(result, "raw") else None,
    }
    exc = getattr(result, "exception", None)
    if exc is not None:
        summary["exception"] = {"len": len(str(exc)), "hmac": _redacted(str(exc))}
    entry = {
        "ts": time.time(),
        "agent_id": agent_id,
        "session_id": session_id,
        "tool": tool_name,
        "args": redact_args(tool_name, args),
        "result_summary": summary,
        "reasoning": None if reasoning is None else {
            "len": len(reasoning), "hmac": _redacted(reasoning)
        },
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
- **Per-tool allowlist with a keyed HMAC for everything else, instead of a denylist of
  sensitive names.** Only the scalar fields named for that tool are logged verbatim. Any
  other argument key, including a secret used as a dictionary key or a header name such as
  `Authorization`, is replaced by a keyed HMAC marker, and so is its value; nested
  structures are replaced as a whole. A denylist fails as soon as a credential arrives
  under a new name, so the default is to log only what was reviewed as safe. An unsalted
  SHA-256 of an SSN or card number is not redaction: the value space is small enough to
  brute-force offline in minutes. HMAC-SHA256 with a key held outside the log store (and
  outside the agent's runtime) still lets an investigator confirm *whether* a given
  secret value was used by comparing markers, without the log ever holding the value or
  making offline guessing practical. Rotate the key per retention epoch so markers cannot
  be correlated across epochs. The tradeoff is key management: if the key leaks,
  low-entropy values are guessable again. If equality checks are not needed, a plain
  `<redacted>` marker is stronger and simpler. Adding a new tool means naming the safe
  fields it may log, not loosening a global list, and a free-text field that can contain
  credentials or customer data does not belong on that list.
- **Free-text reasoning is bounded, not stored raw.** If the agent platform exposes a
  planning or rationale field, the log stores only its length and a keyed HMAC, which
  keeps a correlation handle without writing attacker or model text that may contain
  secrets. If investigators need the full text, put it in a separate, tightly
  access-controlled store, not in this log.
- **Result status and exception text get the same treatment.** Recognized statuses stay
  readable; any other status string becomes an HMAC marker, and exception messages are
  represented by length and HMAC, so error text cannot smuggle a credential into the log.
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

**"New tools will add fields the allowlist does not know."** That is expected, and it is
why the default is safe: an unknown field name or value is replaced by an HMAC, not
logged. Review the small safe-field list together with each tool definition. If an
investigator needs more detail for one incident, use the separate tightly controlled path
rather than widening the log by default. Even so, keep access to the log store tight so
that any mistake in the allowlist is still contained.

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
