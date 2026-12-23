# OBS-01 — Tool calls, arguments, and results are logged well enough to reconstruct an incident

`[Baseline]` · Domain: **OBS** — Observability and detection

---

## The control

Every tool call an agent makes is logged with enough detail to reconstruct what the
agent did, in what order, and what came back: tool name, reviewed safe argument fields
or a marker, a call ID, result summary, identity, session ID, and timestamp. Arguments
outside the reviewed safe fields cannot be read from this log; their full text goes to
a separate tightly access-controlled store under the entry's call ID. The log is
retained long enough to matter and cannot be edited by the agent that produced it.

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
2. **Check for all required fields**: tool name (logged verbatim only for a
   registered tool), argument detail (reviewed per-tool safe fields with a validator
   each; values that fail validation, other fields, and key names become markers or
   HMACs, not a blanket summary), a call ID, a result summary, authenticated agent,
   user, tenant, and session IDs, and timestamp. Note which are present, which are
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
7. **Reconstruct one real session from this log alone**, with no access to the agent's
   own transcript or platform. Confirm the sequence of tool calls, their safe argument
   fields, and their outcomes can be rebuilt in order. Confirm each entry carries a call
   ID, and state plainly that arguments outside the allowlist cannot be read from this
   log: full argument text is retrieved only from the separate restricted store by that
   call ID.

**Evidence to keep:** sample log entries per tool showing all required fields, the
retention window check, the write-access test result, and the secrets-audit findings.

---

## Failure scenario

A data-analysis agent has a `run_query(sql)` tool against a read replica. Logging was
added late and captures only `{"tool": "run_query", "status": "success", "timestamp":
...}`: no arguments and no call ID, because an early version of the logger printed full
query text including a hardcoded credential a developer had pasted into a one-off query
during testing, and rather than fix the redaction, the team stripped arguments from the
log entirely.

Three months later, a customer reports that data belonging to a different account
appeared in a report. The support team wants to know: did the agent run a query without
a tenant filter, and if so, on whose instruction. The log shows forty-one successful
`run_query` calls that day. None of them show what was queried, and there is no call ID
to look up full argument text in the separate restricted store. There is no way to
determine which call touched the wrong tenant, whether it was one call or several, or
whether the missing filter came from the agent's own reasoning or from injected content
in a report template it had been asked to summarize. The investigation closes
inconclusive, and the same gap is still there for the next occurrence.

The hardened log below is narrower than it looks, on purpose: it shows the sequence,
identities, allowlisted fields, call IDs, statuses, and result shapes. The SQL text itself
is not readable here because `sql` is not on the safe-field list; recovering it means
looking up the call ID in the separate restricted store.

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
import hashlib, hmac, json, os, re, time, uuid, boto3

# Per-tool safe fields, each with a validator. Values that fail validation
# are replaced by a keyed HMAC like every other argument.
SAFE_ARG_FIELDS = {
    "run_query": {"limit": lambda v: type(v) is int and 0 <= v <= 1000},
    "read_ticket": {"ticket_id": lambda v: isinstance(v, str) and
        re.fullmatch(r"TICKET-[0-9]{1,10}", v) is not None},
}
REGISTERED_TOOLS = frozenset(SAFE_ARG_FIELDS)
SAFE_STATUSES = frozenset({"success", "error", "denied"})
SAFE_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
# Loaded by the separate log-writer process from a secret manager outside the
# agent runtime. Rotate both key and key ID per retention epoch.
REDACTION_KEY = os.environ["LOG_REDACTION_KEY"].encode()
REDACTION_KEY_ID = os.environ.get("LOG_REDACTION_KEY_ID", "k1")
# This module runs in the log-writer service, not the agent runtime; that
# service's role, not the agent's, has firehose:PutRecord on the stream.
firehose = boto3.client("firehose")

def _digest(value) -> str:
    try:
        raw = (value.encode("utf-8", "backslashreplace") if isinstance(value, str)
               else json.dumps(value, sort_keys=True, ensure_ascii=True,
                               default=repr).encode("ascii", "backslashreplace"))
    except Exception:
        raw = f"<unserializable:{type(value).__name__}>".encode()
    return hmac.new(REDACTION_KEY, raw, hashlib.sha256).hexdigest()[:16]

def _redacted(value) -> str:
    return f"<redacted:hmac-sha256:{REDACTION_KEY_ID}:{_digest(value)}>"

def _safe_id(value):
    return value if isinstance(value, str) and SAFE_ID.fullmatch(value) else _redacted(value)

def redact_args(tool_name, args):
    if not isinstance(args, dict):
        return {"value": _redacted(args)}
    validators = SAFE_ARG_FIELDS.get(tool_name, {}) if isinstance(tool_name, str) else {}
    out = {}
    for key, value in args.items():
        check = validators.get(key) if isinstance(key, str) else None
        if check is not None and check(value):
            out[key] = value
        else:
            out[f"<redacted-key:{_digest(str(key))}>"] = _redacted(value)
    return out

def _summary(result):
    status = getattr(result, "status", None)
    row_count = getattr(result, "row_count", None)
    raw = getattr(result, "raw", None)
    summary = {
        "status": status if isinstance(status, str) and status in SAFE_STATUSES else _redacted(status),
        "row_count": row_count if type(row_count) is int else (None if row_count is None else _redacted(row_count)),
        "bytes": len(raw) if isinstance(raw, (bytes, bytearray, str)) else (None if raw is None else _redacted(raw)),
    }
    exc = getattr(result, "exception", None)
    if exc is not None:
        try:
            text = str(exc)
        except Exception:
            text = f"<unprintable {type(exc).__name__}>"
        summary["exception"] = {"len": len(text), "hmac": _redacted(text)}
    return summary

def log_tool_call(tool_name, args, result, session, reasoning=None):
    # agent_id, session_id, user_id, and tenant_id come from the authenticated
    # runtime session, never from tool arguments.
    call_id, ts = uuid.uuid4().hex, time.time()
    try:
        safe_tool = (tool_name if isinstance(tool_name, str) and tool_name in REGISTERED_TOOLS
                     else _redacted(tool_name))
        reasoning_entry = None
        if reasoning is not None:
            try:
                length = len(reasoning)
            except Exception:
                length = None
            reasoning_entry = {"len": length, "hmac": _redacted(reasoning)}
        entry = {
            "call_id": call_id,  # links to raw argument text in the restricted store
            "ts": ts,
            "agent_id": _safe_id(session.agent_id),
            "session_id": _safe_id(session.session_id),
            "user_id": _safe_id(session.user_id),
            "tenant_id": _safe_id(session.tenant_id),
            "tool": safe_tool,
            "args": redact_args(tool_name, args),
            "result_summary": _summary(result),
            "reasoning": reasoning_entry,
        }
        data = (json.dumps(entry, ensure_ascii=True, default=repr) + "\n").encode("ascii")
    except Exception as exc:
        # Never raise or drop the call on a formatting failure; emit a minimal marker.
        data = (json.dumps({"call_id": call_id, "ts": ts,
                            "error": f"log-format-error:{type(exc).__name__}"}) + "\n").encode("ascii")
    firehose.put_record(DeliveryStreamName="agent-tool-call-log", Record={"Data": data})
```

What changed, and why each part earns its place:

- **Structured identity fields come from the authenticated runtime, never from tool
  arguments.** `agent_id`, `session_id`, `user_id`, and `tenant_id` make every entry
  attributable and correlate calls across sessions for OBS-02 (IDN-02). The IDs are
  shape-checked and a value that fails becomes an HMAC marker. `result_summary`
  captures shape (row count, byte size) even where the raw payload is not stored, which
  is often enough to spot an anomalous read.
- **Per-tool safe fields with validators, and a keyed HMAC for everything else.**
  Only a field named for that tool whose value passes its validator is logged verbatim:
  `limit` must be an integer in 0 through 1000, and `ticket_id` must match `TICKET-`
  followed by 1 to 10 digits. A value that fails validation, any other argument key (including a secret
  used as a dictionary key or a header name such as `Authorization`), and any nested
  structure is replaced by a keyed HMAC marker. A tool name is logged verbatim only if
  it is registered; an unregistered name becomes an HMAC marker too. A denylist fails as
  soon as a credential arrives under a new name, so the default is to log only what was
  reviewed as safe and validated. An unsalted SHA-256 of an SSN or card number is not
  redaction: the value space is small enough to brute-force offline in minutes.
  HMAC-SHA256 with a key held outside the log store (and outside the agent's runtime)
  still lets an investigator confirm *whether* a given secret value was used by
  comparing markers, without the log ever holding the value or making offline guessing
  practical. Each marker carries a key ID, and the key and key ID rotate per retention
  epoch, so old markers cannot be recomputed without the old key and a reviewer can see
  which key produced a marker. The tradeoff is key management: if the key leaks,
  low-entropy values are guessable again. If equality checks are not needed, a plain
  `<redacted>` marker is stronger and simpler. Adding a new tool means adding its
  validated safe fields, not loosening a global list, and a free-text field that can
  contain credentials or customer data does not belong on that list.
- **Arguments outside the safe fields cannot be read from this log.** They appear only
  as keyed HMAC markers. The application writes the full argument text to a separate
  tightly access-controlled store under the entry's `call_id`, and the entry carries
  that ID so an approved investigator can link the two. This log alone reconstructs the
  sequence, identities, safe fields, status, and result shape; recovering raw SQL,
  filters, or other argument text requires the restricted store.
- **Free-text reasoning is bounded, not stored raw.** If the agent platform exposes a
  planning or rationale field, the log stores only its length and a keyed HMAC, which
  keeps a correlation handle without writing attacker or model text that may contain
  secrets. If investigators need the full text, put it in the separate tightly
  access-controlled store under the same call ID, not in this log.
- **Building an entry is failure-tolerant.** Odd values such as lone
  surrogates, circular structures, missing result fields, or non-byte `raw` values are
  summarized or HMAC'd rather than raising. If building or serializing the entry still
  fails, the logger sends a minimal record with `call_id`, `ts`, and an error marker
  instead of losing the call or crashing the caller. A delivery failure is not handled
  here: `put_record` raises, and the deployment must decide whether to retry, buffer, or
  stop the agent.
- **Result status and exception text get the same treatment.** Recognized statuses stay
  readable; any other status string becomes an HMAC marker, and exception messages are
  represented by length and HMAC, so error text cannot smuggle a credential into the log.
- **Delivery via a separate writer role and a bucket policy that excludes the agent's own
  principal.** This module runs in a separate log-writer service outside the agent
  runtime, and that service's role (not the agent's) has `firehose:PutRecord`; the
  bucket policy denies overwrite and delete to every other principal. The agent can
  cause log entries; it cannot modify or delete existing ones. The writer role and
  bucket policy are deployment configuration not shown here. Without this separation,
  everything else in this file is a self-report.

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
investigator needs more detail for one incident, use the entry's `call_id` to look it up
in the separate tightly controlled store rather than widening the log by default. Even so, keep access to the log store tight so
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
