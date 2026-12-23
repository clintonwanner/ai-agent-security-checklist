# IDN-02 — Agent actions are attributable to a distinct identity in downstream logs

`[Intermediate]` · Domain: **IDN** — Agent identity and blast radius

---

## The control

Every action an agent takes leaves a record, in the system it acted on, that identifies
it as agent activity: which agent, which run or session, and on whose behalf. A reviewer
reading the downstream log alone — not the agent's own transcript — can answer all three
without guessing.

---

## Why it matters

IDN-01 gets the agent a credential of its own. That stops the credential from being
*shared*. It does not guarantee the credential is *legible* once it shows up in a log
somewhere else.

A distinct IAM role, service account, or API token produces a distinct principal ID in
CloudTrail, in a database's connection log, in a git commit. That is necessary for
attribution. It is not sufficient. Most downstream systems were not built with agents in
mind, and they record only what they have always recorded: a principal and an action. If
the same role runs three different agents, or the same agent runs many concurrent
sessions on behalf of different users or tickets, the principal ID alone collapses all of
them into one line. The log is technically attributable to "the agent" and useless for
figuring out *which invocation*.

This is the gap that turns an incident review into a guessing exercise. A row appears in
an audit trail: `agent-role-prod` deleted a record at 03:14. Which task was that? Which
user's request triggered it? Was it the agent responding to a legitimate ticket, or to
injected instructions retrieved from one? If the only correlating value is the shared
role name, the investigator is stuck reconstructing the answer from timing coincidences
and hope. If a session or correlation ID rode along on every call and was written into the
downstream system's own log — not just the agent's internal trace — the same row resolves
in one query.

The correlation ID has to survive the trip. An agent's internal logging can capture
session IDs beautifully and it still does not help if those IDs stop at the agent's own
boundary and never reach the git commit, the database row, the ticket comment, or the
cloud API call the agent actually made. Attribution is a property of the *downstream*
system's record, not of the agent's own instrumentation. If the only place the session ID
lives is a log the agent itself writes, a compromised or malfunctioning agent can also be
the one deciding what that log says.

This matters most exactly when it is needed most: during an incident, under time
pressure, when the question is "was this us or was this the thing we're now worried
about," and the answer has to come from a system the agent does not control.

---

## How to test

1. **Trigger a real action per tool.** For each registered tool that writes, mutates
   state, or calls an external system, run it once in a non-production environment.
2. **Go to the downstream system, not the agent's transcript.** Open the actual log:
   CloudTrail event, database audit log, git commit, ticket system activity feed, message
   posted to a channel.
3. **Check for three fields in that downstream record**, not inferred from timing: an
   identity distinguishable from other agents and from humans; a session or run
   correlation ID; and — where the agent acts for a user or triggering event — a reference
   to who or what it was acting on behalf of.
4. **Run two concurrent sessions of the same agent** against the same downstream system.
   Confirm the two sets of actions are distinguishable from each other in that system's
   log, not just distinguishable from a human's.
5. **Pick one downstream row at random and reconstruct the task.** Using only that log
   entry and systems it points to (not the agent's own transcript store), determine what
   task the agent was doing and why. If this requires asking someone who remembers, it
   failed.
6. **Check ID propagation across a multi-hop action.** If the agent calls tool A which
   calls service B which writes to system C, confirm the same correlation ID (or a
   traceable chain of IDs) appears in C's log, not just A's.

**Evidence to keep:** sample downstream log entries per tool showing the identity,
correlation ID, and on-behalf-of reference, and the reconstruction from step 5.

---

## Failure scenario

A code-review agent has its own IAM role and its own git identity,
`agent-review-bot <bot@company.internal>` — IDN-01 is satisfied. It runs one session per
pull request, fanned out across many PRs concurrently during business hours.

A commit lands on `main` from `agent-review-bot` that auto-fixes a lint violation by
rewriting a validation function, and the rewrite silently weakens a check. It is caught two
weeks later. The git log shows the author. It does not show which PR session produced the
commit, which human's PR triggered the run, or what the agent's stated reasoning for the
change was — the bot identity is shared across every concurrent session with no
per-run correlation value anywhere in the commit metadata.

Reconstructing the incident means grepping the agent platform's internal run history for
anything touching that file, around that time, hoping retention still covers it. A
session ID in the commit trailer would have made this a single lookup.

---

## Hardened example

**As found** — a distinct identity, but no correlation once the commit lands:

```bash
git -c user.name="agent-review-bot" \
    -c user.email="bot@company.internal" \
    commit -m "fix: tighten input validation"
```

**Hardened** — identity plus a correlation ID that survives in the downstream record:

```bash
git -c user.name="agent-review-bot" \
    -c user.email="bot@company.internal" \
    commit -m "$(cat <<EOF
fix: tighten input validation

Agent-Session: run_8f2a1c9e-pr4821
Agent-Task: review-and-fix
On-Behalf-Of: pr#4821 (opened by jdoe)
Triggered-By: automated CI lint failure
EOF
)"
```

The same pattern applied to a cloud API call, where the correlation ID travels in a field
the downstream service actually logs, not just in the request payload:

```python
import boto3
from botocore.config import Config

session = boto3.Session(profile_name="agent-review-bot")
user_agent_extra = (
    f"agent-session={run_id} agent-task=review-and-fix on-behalf-of=pr:{pr_number}"
)
s3 = session.client("s3", config=Config(user_agent_extra=user_agent_extra))

s3.put_object(
    Bucket="build-artifacts",
    Key=f"reports/{report_id}.json",
    Body=payload,
    Metadata={
        "agent-session-id": run_id,
        "agent-task": "review-and-fix",
        "on-behalf-of": f"pr:{pr_number}",
    },
)
```

What changed, and why each part earns its place:

- **`Agent-Session` / `agent-session-id`.** One value per run, generated at the start of
  the session and threaded through every tool call it makes. This is the field that turns
  "the bot did something" into "this specific run did this specific thing."
- **`On-Behalf-Of`.** Names the human or triggering event, not just the agent. Attribution
  usually needs to answer "whose request was this," not only "which bot."
- **Written into the commit trailer, S3 object metadata, and the client user-agent
  suffix, not just an internal log.** Git trailers and S3 object metadata are persisted by
  the downstream system and can be queried without access to the agent platform. S3 object
  metadata does not appear in CloudTrail S3 data events, so the client is also configured
  with `Config(user_agent_extra=...)`; CloudTrail records that suffix in the event's
  `userAgent` field for every call made through the client. A downstream system that
  receives the user agent must still persist or forward it to its own audit log, and
  callers must keep the embedded values short and sanitized.
- **`Triggered-By`.** Distinguishes "a human asked for this" from "the agent decided this
  on its own from an automated signal" — relevant when the automated signal turns out to
  have been attacker-controlled.

---

## Common objections

**"IDN-01 already gives us a distinct credential, isn't that attribution?"** It is
necessary and not sufficient. A distinct principal tells you *which agent*. It does not
tell you *which run*, or *on whose behalf*, once that agent has more than one session
active — which is the normal case for anything beyond a single-user prototype.

**"We log all of this in our agent platform already."** Good, but check where. If the
correlation lives only in a log the agent platform controls and the agent itself can
write to, it is not independent evidence during an incident, and it disappears the moment
someone asks a question the platform's retention window can't answer. The downstream
system's own record is the one that matters because the agent doesn't own it.

**"Adding metadata to every call is a lot of plumbing."** It is one value, generated once
per session and threaded through a shared client wrapper — not per-call logic. Most SDKs
have a place for it already: git trailers, S3/GCS object metadata, HTTP headers, structured
log fields. The plumbing cost is paid once; the absence is paid during every incident
afterward.

---

## Framework mapping

- **OWASP Top 10 for Agentic Applications** — **ASI03 Identity & Privilege Abuse**
  (attribution is what makes privilege abuse detectable after the fact); **ASI10 Rogue
  Agents** (a distinct, correlatable identity is the prerequisite for identifying which
  agent instance went rogue)
- **OWASP Top 10 for LLM Applications 2025** — **LLM06 Excessive Agency**
- **NIST AI RMF** — MEASURE function (traceability of system behavior), MANAGE function
  (incident response depends on this). No RMF 1.0 Core subcategory names per-session
  correlation or downstream-log attribution specifically; the closest text (MEASURE 2.4,
  "functionality and behavior... monitored when in production") addresses monitoring
  generally, not the identity/correlation-ID granularity this control requires. Left at
  function level rather than forcing a subcategory fit.
- **MITRE ATLAS** — no technique maps cleanly. ATLAS models what an adversary does
  (AML.T0053 AI Agent Tool Invocation, AML.T0074 Masquerading), not what a defender's
  downstream logs must capture to attribute it afterward — that is the gap this control
  fills, not an attacker technique in its own right.

---

## Related controls

- **IDN-01** — a distinct credential is the prerequisite this control builds on
- **OBS-01** — the logging pipeline that must capture and retain this attribution data
- **HIL-01** — approval records need the same on-behalf-of linkage to be auditable
