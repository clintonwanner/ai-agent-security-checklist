# AI Agent Security Checklist

A practical control checklist for teams shipping LLM agents — the kind with tool access,
credentials, and the ability to take real actions on real systems.

Most AI security guidance stops at the model. This checklist starts where the damage
actually happens: an agent with a token, a tool, and untrusted text in its context window.

Every control states what to check, why it matters, how to test it, and an illustrative
hardened example in configuration or code. The examples are illustrative, and the ones that
can run offline are tested by the files under `tests/`. It is written to be used during a
design review or a pre-launch check, not read once and forgotten.

**Status: draft.** 16 controls published across 10 of 12 domains. TEN (multi-tenant
isolation) and A2A (multi-agent communication) have no controls yet — flagged in the domain
table below. See [Contributing](CONTRIBUTING.md).

---

## How to use this

**If you are shipping an agent in the next month:** work the `[Baseline]` controls in
domains TOOL, IDN, and HIL first. Those three cover the failure modes that turn a prompt
injection into an incident rather than an annoyance.

**If you are answering an enterprise security questionnaire:** the framework mapping on
each control gives you something to cite.

**If you are reviewing someone else's system:** the "How to test" section of each control
is written to be executable by someone who did not build the thing.

---

## Tests

The illustrative examples that can run offline have tests under `tests/`. Run them from the
repository root with:

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

The tests need Python 3 with the `pydantic` and `PyYAML` packages (pydantic validates
the INP-01 and INP-02 schemas; PyYAML parses the DAT-01, DAT-02, OBS-02, and SUP-01
configuration). They use only fictional data and reserved example domains, and make no
network calls; the npm supply-chain test runs `npm` against a temporary local package
with `--offline`.

---

## Domains

| ID | Domain | Covers |
|---|---|---|
| **INP** | Untrusted input and prompt injection | Where attacker-controlled text reaches the model; indirect injection via retrieved documents, web content, and tool output |
| **TOOL** | Tool and action authorization | What the agent can invoke, under whose authority, with what arguments, and what validates them |
| **IDN** | Agent identity and blast radius | Credentials the agent holds, what they reach, and what an attacker gets by controlling the agent |
| **DAT** | Data flow, retention, and provider boundaries | What leaves your trust boundary, what the provider retains, what the contract actually permits |
| **TEN** *(no controls yet)* | Multi-tenant isolation | Whether one customer's data or context can reach another through embeddings, caches, shared indices, or agent memory |
| **MEM** | Agent memory and context integrity | Persistent memory, conversation history, and retrieved context as an attack surface that outlives the session |
| **OUT** | Output handling and downstream trust | Where model output is rendered, executed, or trusted by another system |
| **A2A** *(no controls yet)* | Multi-agent communication and delegation | Trust between agents, message authenticity, and authority that expands as it is delegated |
| **HIL** | Human-in-the-loop and approval gates | Which actions require approval, whether that gate is enforceable, and whether the human can actually evaluate what they are approving |
| **OBS** | Observability and detection | Whether you could reconstruct what an agent did, and whether you would notice abuse |
| **SUP** | Supply chain | Models, prompts, MCP servers, plugins, and tool definitions as dependencies |
| **RES** | Resilience and abuse | Rate limiting, loop containment, cascading failure, and cost-based denial of wallet |

Each control is tagged `[Baseline]`, `[Intermediate]`, or `[Advanced]` so a small team
knows where to start.

---

## Controls

### Baseline — start here if you ship in the next month

- [TOOL-01 — Agent credentials are scoped to the tools the agent actually uses](controls/TOOL-01-least-privilege-tool-credentials.md)
- [TOOL-02 — Tool arguments are validated in code, and the model never supplies the target](controls/TOOL-02-validate-tool-arguments.md)
- [IDN-01 — The agent does not share a credential with a human or an application](controls/IDN-01-no-shared-credentials.md)
- [INP-01 — All content from outside the agent's workspace is treated as adversarial](controls/INP-01-external-content-is-adversarial.md)
- [INP-02 — A trust boundary separates ingesting external content from taking privileged action](controls/INP-02-ingestion-action-trust-boundary.md)
- [HIL-01 — Production writes and infrastructure changes are gated on human approval](controls/HIL-01-gate-privileged-actions.md)
- [OBS-01 — Tool calls, arguments, and results are logged well enough to reconstruct an incident](controls/OBS-01-log-tool-calls.md)
- [RES-01 — Loop, spend, and rate limits bound the blast radius of a misbehaving agent](controls/RES-01-bound-loops-spend-rate.md)
- [OUT-01 — Model output is never rendered or executed downstream without contextual encoding](controls/OUT-01-output-handling.md)

### Intermediate — once agents handle real customer data or write operations

- [IDN-02 — Agent actions are attributable to a distinct identity in downstream logs](controls/IDN-02-agent-action-attribution.md)
- [HIL-02 — The approval gate presents enough context for the human to actually judge it](controls/HIL-02-meaningful-approval.md)
- [DAT-01 — Network egress is restricted where the agent touches sensitive data](controls/DAT-01-restrict-egress.md)
- [DAT-02 — Model provider retention and training terms are verified against your data classification](controls/DAT-02-provider-retention-terms.md)
- [MEM-01 — Persistent memory writes are scoped and attributable, and poisoned entries can be expired](controls/MEM-01-scope-memory-writes.md)
- [SUP-01 — MCP servers and tool definitions are inventoried and approved before they are reachable](controls/SUP-01-inventory-approve-mcp-servers.md)

### Advanced — high blast radius, regulated data, or autonomous action without review

- [OBS-02 — Detection exists for abnormal agent behavior](controls/OBS-02-detect-abnormal-agent-behavior.md)

### Coming — TEN and A2A domains have no controls yet

---

## Framework mapping

Each control maps to public frameworks so findings can be cited in questionnaires and
audit conversations. The framework mappings target the OWASP Top 10 for LLM Applications
2025 list and are pending an update to the 2026 list. Check mappings against the current
published version of each framework before citing them in an audit — an unverified mapping
is worse than no mapping, because someone will quote it to an auditor.

**This checklist is organized by what you review, not by what can go wrong.** OWASP already
maintains the authoritative risk taxonomies and does it better than a restatement would.
The gap this fills is the step after: standing in front of a system with tools, credentials,
and a memory store, and knowing what to check and what the fix looks like. Domains follow
the architecture; every control cites the risks it mitigates.

### Primary sources

- **OWASP Top 10 for Agentic Applications** (ASI01–ASI10, final, December 2025) — the
  agent-specific risk taxonomy
- **OWASP Top 10 for LLM Applications 2025** (LLM01–LLM10) — model-layer risks
- **OWASP: A Practical Guide for Secure MCP Server Development** (February 2026) and
  **CheatSheet — Securely Using Third-Party MCP Servers** (v1.0, November 2025)
- **MITRE ATLAS** — adversary tactics and techniques against AI systems
- **NIST AI Risk Management Framework** — governance and risk treatment
- Cloud provider least-privilege documentation (AWS IAM, GCP IAM, Azure RBAC)

### Domain to risk mapping

| Domain | OWASP Agentic | OWASP LLM 2025 |
|---|---|---|
| INP | ASI01 Agent Goal Hijack | LLM01 Prompt Injection |
| TOOL | ASI02 Tool Misuse | LLM06 Excessive Agency |
| IDN | ASI03 Identity & Privilege Abuse | LLM06 Excessive Agency |
| DAT | ASI01 Agent Goal Hijack | LLM02 Sensitive Information Disclosure |
| TEN | — | LLM08 Vector and Embedding Weaknesses |
| MEM | ASI06 Memory & Context Poisoning | LLM04 Data and Model Poisoning |
| OUT | ASI05 Unexpected Code Execution | LLM05 Improper Output Handling |
| A2A | ASI07 Insecure Inter-Agent Communication | — |
| HIL | ASI09 Human-Agent Trust Exploitation | — |
| OBS | ASI10 Rogue Agents | — |
| SUP | ASI04 Agentic Supply Chain Vulnerabilities | LLM03 Supply Chain |
| RES | ASI08 Cascading Failures | LLM10 Unbounded Consumption |

---

## Who wrote this

[Wanner Labs](https://wannerlabs.com) — an independent security practice focused on AI
systems. Written by a security director who also builds agentic systems in production.
The examples are illustrative, not production configuration; the runnable ones are tested
by the files under `tests/`.

If your team is shipping agents and wants a structured review, [get in
touch](https://wannerlabs.com/#contact).

---

## License

Checklist content: [CC BY 4.0](LICENSE) — use it, fork it, adapt it commercially, just
keep the attribution. Code and configuration examples: MIT.
