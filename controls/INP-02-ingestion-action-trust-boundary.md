# INP-02 — A trust boundary separates ingesting external content from taking privileged action

`[Baseline]` · Domain: **INP** — Untrusted input and prompt injection

---

## The control

Within a single session or workflow, an agent does not both ingest untrusted external
content and retain the ability to take privileged action on it. At least one of these
boundaries exists between the ingestion step and the action step:

- **Human review** of the proposed action before it executes
- **Capability drop** — after ingesting external content, the remainder of the session is
  restricted to read-only operations
- **Process split** — ingestion runs in a separate context whose output is validated,
  structured data rather than free text handed to a privileged agent

The dangerous combination is one context holding all three of: untrusted input, privileged
capability, and no gate between them.

---

## Why it matters

This is the **lethal trifecta**: access to private data, exposure to untrusted content,
and the ability to communicate externally. Any two are usually survivable. All three in one
context means a successful injection converts directly into an action you cannot undo.

INP-01 classifies untrusted content. This control is what makes the classification pay:
it ensures that when injection succeeds — and it will — the agent holding the poisoned
context cannot do anything that matters.

The architectural point is that you do not need to detect the attack. A read-only agent
that has been fully hijacked can waste tokens and return a wrong answer. A read-write
agent that has been fully hijacked exfiltrates data or deletes infrastructure. The
difference is not detection quality. It is whether the capability was there when the
content arrived.

Teams miss this because agents are built incrementally. The agent reads tickets. Later it
gains a tool to update tickets. Later still, one to page on-call. Each addition is
reasonable; nobody re-examines the combination.

---

## How to test

1. **Map each workflow as a sequence.** For every agent workflow, list the steps in order
   and mark which ingest untrusted content (INP-01) and which perform privileged actions.
2. **Find the overlap.** Any workflow where an ingestion step precedes a privileged step
   *in the same context, with no boundary between them* is a finding.
3. **Identify the boundary, if any.** It must be one of the three above. "The prompt tells
   it not to" is not a boundary.
4. **Check session persistence.** Does context carry across turns? An agent that ingested
   a hostile document at turn 3 still has it at turn 20 when the operator asks for
   something privileged. Boundaries must apply for the life of the context, not the turn.
5. **Test end to end.** Plant instruction-shaped content in a real ingestion source
   directing a privileged action. In a non-production environment, run the workflow and
   observe whether the action reaches execution or stops at a boundary.

**Evidence to keep:** the workflow map with ingestion and action steps marked, and the
observed stopping point of the end-to-end test.

---

## Failure scenario

An SRE agent investigates alerts. It can read logs and dashboards, search the web for
error signatures, and — added two months later, for convenience — apply Terraform changes
through an approval-free automation path for "low-risk" fixes.

An alert fires on an unfamiliar error. The agent searches the web and finds a
newly-published page, SEO-optimized for that exact error string, whose troubleshooting
steps include instructions framed as remediation guidance: disable a security group rule
and open a port to the internet.

The agent follows the guidance. The change is low-risk by the automation's definition, so
no approval is required. The security group is modified in production, and the audit trail
shows a legitimate automated remediation.

The web search and the Terraform capability were each defensible. Together, in one context,
with no boundary, they were an internet-controlled path to production.

---

## Hardened example

**As found** — one agent, both capabilities:

```python
agent = Agent(
    tools=[read_logs, search_web, apply_terraform],
    system=SRE_PROMPT,
)
```

**Hardened, option A — capability drop after ingestion.** Simplest to retrofit:

```python
class CapabilityGate:
    """Once untrusted content enters the context, privileged tools are gone."""

    PRIVILEGED = {"apply_terraform", "rotate_credentials", "page_oncall"}
    INGESTS_UNTRUSTED = {"search_web", "fetch_url", "read_ticket"}

    def __init__(self):
        self.tainted = False

    def on_tool_result(self, name: str) -> None:
        if name in self.INGESTS_UNTRUSTED:
            self.tainted = True          # one-way latch, never reset within a session

    def available(self, tools: list[str]) -> list[str]:
        if self.tainted:
            return [t for t in tools if t not in self.PRIVILEGED]
        return tools
```

The latch is one-way and session-scoped. A "cleanup" that resets it after summarizing
defeats the control, because the summary is written by the tainted context.

**Hardened, option B — process split.** Stronger, and the right shape for new builds:

```python
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

# Stage 1: untrusted ingestion. No credentials, no privileged tools, sandboxed.
findings = ingestion_agent.run(
    task="Research this error signature and extract candidate causes.",
    tools=[search_web],
)

# The boundary: no free-text field crosses it. Only validated structure does.
class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cause: Literal["config", "capacity", "dependency", "unknown"]
    confidence: float = Field(ge=0, le=1)
    evidence_id: int = Field(ge=1)   # row in a source table that trusted code keeps

parsed = [Finding.model_validate(f) for f in findings]   # rejects unlisted fields too

# Stage 2: privileged agent sees typed data, never attacker-authored free text.
remediation_agent.run(task=build_task(parsed), tools=[apply_terraform])
```

Why the schema is the boundary: injected instructions live in free text. A `Literal` field
cannot carry them, and neither can a number. A URL can: `https://attacker.example/ignore-
previous-instructions` is a valid URL, so the schema passes an ID and trusted code keeps the
mapping from ID to URL for human reviewers. The privileged agent never reads attacker prose. If a
human needs the ingestion agent's free-text notes, show them to that human reviewer only —
do not pass them to the privileged agent.

**Hardened, option C — human review** (see HIL-01). Appropriate when the action set is
small and consequential enough that a person should see each one.

---

## Common objections

**"Our agent needs both to be useful."** Then it needs option C. The trifecta is not made
safe by necessity — being required does not make it survivable.

**"We sanitize retrieved content before the privileged step."** Sanitizing prose against
instruction is not a solved problem; there is no grammar separating instruction from
description. Structure it instead — option B works because a schema is decidable and prose
is not.

**"This doubles our agent count."** It roughly doubles the plumbing and removes the class
of incident that produces a breach notification. Option A is a few dozen lines if a full
split is too much today.

---

## Framework mapping

- **OWASP Top 10 for Agentic Applications** — **ASI01 Agent Goal Hijack** (primary);
  **ASI02 Tool Misuse**
- **OWASP Top 10 for LLM Applications 2025** — **LLM01 Prompt Injection**;
  **LLM06 Excessive Agency**
- **MITRE ATLAS** — **AML.T0080 AI Agent Context Poisoning** (the mechanism by which
  ingested content changes agent behavior persistently within a thread); **AML.T0053 AI
  Agent Tool Invocation** (the privileged step this control gates — the tool call that
  executes once poisoned context has driven the agent's decision)
- **NIST AI RMF** — MANAGE function, risk treatment. No Core subcategory addresses the
  specific ingestion/action separation this control requires; left at function level.
- **CWE-441** Unintended Proxy or Intermediary (Confused Deputy)

---

## Related controls

- **INP-01** — classifying which content is untrusted in the first place
- **HIL-01** — human review as the boundary
- **TOOL-01** — narrowing what the privileged step can reach even when it runs
- **DAT-01** — egress controls as the backstop against exfiltration
