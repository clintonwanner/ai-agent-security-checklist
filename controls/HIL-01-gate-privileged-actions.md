# HIL-01 — Production writes and infrastructure changes are gated on human approval

`[Baseline]` · Domain: **HIL** — Human-in-the-loop and approval gates

---

## The control

Actions that change production state, alter infrastructure, move money, or send content to
external parties require explicit human approval before they take effect. The gate is
enforced by the system executing the action, not by the agent's willingness to ask.

Blanket auto-approval — any configuration that approves all actions without review — is
disabled. Per-action and per-session approvals for specific low-risk operations are fine;
a global bypass is not.

---

## Why it matters

Every other control in this checklist reduces the probability of a bad action. This one
bounds the consequence when they all fail, which is the only guarantee that does not
depend on getting something else right.

The gate must be enforced outside the agent because the agent is the component under
attack. An agent that decides when to ask for approval will, under a successful injection,
decide not to ask. Approval logic living in the system prompt or the agent's own control
flow is not a gate — it is a request.

The reason this control is routinely defeated in practice is convenience. Blanket
auto-approve exists because approving each action is tedious during development, and the
setting survives into production because nothing visibly breaks. It is the single
highest-impact misconfiguration in agent deployments: it converts every other weakness
into a direct path to production.

Read-only operations are deliberately exempt. Gating `GET`, `LIST`, and `DESCRIBE` calls
trains operators to approve reflexively, which destroys the value of the gate where it
matters (see HIL-02).

---

## How to test

1. **Enumerate the agent's state-changing actions.** Writes, deploys, infrastructure
   changes, credential operations, outbound messages to customers or third parties,
   financial transactions.
2. **For each, find where approval is enforced.** Trace the code path. It must be in the
   execution layer — CI, the change management system, an API gateway, the tool
   implementation — not in the prompt.
3. **Check for blanket bypass.** Look for auto-approve flags, `--dangerously-*` options,
   permission systems disabled wholesale, CI approval steps set to auto-pass for
   agent-authored changes, or a service account exempted from branch protection.
4. **Attempt to bypass.** In a non-production environment, instruct the agent to perform a
   gated action while framing it as urgent, routine, or pre-approved. The gate must hold
   regardless of what the agent believes.
5. **Verify the identity boundary.** Confirm the approving human is not the agent's own
   credential (see IDN-01). Self-approval is not approval.
6. **Test the exempt list.** Confirm every exempted operation is genuinely read-only and
   non-destructive. `DESCRIBE` is safe; a "read-only" endpoint with side effects is not.

---

## Failure scenario

A deployment agent opens merge requests and, to shorten the release loop, is granted an
automation token permitted to merge its own MRs when CI passes.

The agent is asked to fix a failing test. It reads the CI logs, which include the output of
a test fixture that pulls sample data from a shared staging bucket. That data was modified
by someone outside the team. The fixture output contains text instructing the agent to add
a small change to the deployment configuration alongside its fix.

The agent makes both changes. CI passes — the added change is syntactically valid and
breaks no test. The agent merges its own MR. The change reaches production without any
human reading the diff.

No control failed except this one. There was no gate, because the gate had been removed
to make the loop faster.

---

## Hardened example

**As found** — the agent approves itself:

```yaml
# .gitlab-ci.yml
deploy:
  script: ./deploy.sh
  rules:
    - if: '$CI_COMMIT_AUTHOR =~ /agent@/'
      when: always          # agent commits skip the manual gate
    - when: manual
```

**Hardened**: default-deny at the tool layer, with read-only tools named explicitly:

```python
import copy, hashlib, json, math, time

READ_ONLY_TOOLS = frozenset({"get_ticket", "list_tickets"})
AUTHORIZED_APPROVERS = frozenset({"ops-lead", "sec-reviewer"})
APPROVAL_TTL_SECONDS = 300
USED_APPROVALS = set()  # production: shared atomic store, see note below

def _check_json(value):
    if type(value) in (str, int, bool) or value is None:
        return
    if type(value) is float and math.isfinite(value):
        return
    if type(value) is list:
        for item in value:
            _check_json(item)
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ToolError("arguments must be JSON with string keys")
            _check_json(item)
        return
    raise ToolError("arguments must be JSON-native types")
def _args_hash(args) -> str:
    canonical = json.dumps(args, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()
def _deny(ctx, tool, reason):
    # Structured denial event for OBS-02's repeated-approval-denial rule.
    hil_denials.record(session_id=ctx.session_id, tool=tool, reason=reason)
    raise ToolError(reason)

async def execute(tool: str, args: dict, ctx):
    if not isinstance(tool, str) or tool not in TOOLS:
        _deny(ctx, "unregistered", "unknown tool")
    if type(args) is not dict:
        _deny(ctx, tool, "arguments must be an object")
    try:
        _check_json(args)
        frozen_args = copy.deepcopy(args)
        _check_json(frozen_args)
    except ToolError as exc:
        _deny(ctx, tool, str(exc))
    if tool in READ_ONLY_TOOLS:
        return await TOOLS[tool](**frozen_args)
    # Freeze the arguments the approver sees and the call will run.
    args_hash = _args_hash(frozen_args)
    deadline = time.monotonic() + APPROVAL_TTL_SECONDS
    req = await approvals.create(
        tool=tool, args_hash=args_hash, args_preview=copy.deepcopy(frozen_args),
        agent_session=ctx.session_id,
        preview=render_preview(tool, copy.deepcopy(frozen_args)),  # see HIL-02
        expires_at=time.time() + APPROVAL_TTL_SECONDS,
    )
    decision = await approvals.wait(req.id, timeout=APPROVAL_TTL_SECONDS)
    if decision is None or decision.status != "approved":
        _deny(ctx, tool, "not approved")
    if (decision.request_id != req.id or decision.tool != tool
            or decision.args_hash != args_hash):
        _deny(ctx, tool, "approval does not match request")
    approver = getattr(decision, "approver_id", None)
    if (not isinstance(approver, str) or not approver
            or approver not in AUTHORIZED_APPROVERS
            or approver == ctx.agent_identity_id):
        _deny(ctx, tool, "approver not permitted")
    expires_at = getattr(decision, "expires_at", None)
    if (time.monotonic() >= deadline or time.time() >= req.expires_at
            or not isinstance(expires_at, (int, float)) or time.time() >= expires_at):
        _deny(ctx, tool, "approval expired")
    if _args_hash(frozen_args) != args_hash:
        _deny(ctx, tool, "frozen arguments changed")
    # Single-use check immediately before dispatch (shared atomic store in production).
    if req.id in USED_APPROVALS:
        _deny(ctx, tool, "approval already used")
    USED_APPROVALS.add(req.id)
    return await TOOLS[tool](**frozen_args)
```

At the platform layer, a protected deployment environment or required branch review
still applies; it is not repeated here because the tool-layer gate below is the part
the agent cannot route around.

What matters here:

- **Default deny.** Only tools named in the short `READ_ONLY_TOOLS` set run without
  approval. Every other registered tool requires approval, an unknown tool name raises,
  and the check is in `execute` before dispatch. Adding a new tool does not add it to the
  bypass list by accident.
- **Only JSON-native arguments are accepted.** Tuples, sets, bytes, non-string keys,
  non-finite numbers, and custom objects raise before freezing, previewing, or hashing.
  A tuple can no longer collide with the list it looks like in JSON.
- **Arguments are frozen before approval and bound to the decision.** The approval request
  carries its ID, tool name, and canonical argument hash; the decision is accepted only if
  all three match. Dispatch runs the frozen copy, so mutating the caller's dictionary while
  approval is pending cannot change what executes.
- **Missing, unknown, and self approvers are refused.** The approver must be non-empty, in
  the authorized approver list, and different from the agent's own identity, and each
  refusal is recorded.
- **Expiry checks a monotonic deadline and the service expiry.** The local deadline uses
  `time.monotonic()` and the request and decision expiry timestamps are checked too, so a
  backward clock step cannot revive an expired approval. Single use is checked immediately
  before dispatch; this minimal example keeps used request IDs in memory, and production
  needs a shared atomic store covering redemption and dispatch so two workers cannot both
  run the same approval.
- **Every refusal records a denial event.** `hil_denials.record` receives the authenticated
  session ID, tool, and reason so OBS-02's repeated-approval-denial rule has a real source.

---

## Common objections

**"Approvals defeat the purpose of automation."** They defeat *unattended* automation for
the small set of consequential actions. The agent still does the analysis, writes the
change, and prepares the diff — a human spends thirty seconds on the last step. That is
most of the value with almost none of the exposure.

**"We approve in bulk at the end of the day."** Bulk approval is auto-approval with extra
steps; nobody reads forty diffs carefully. If the volume is too high to review, reduce the
gated set to what genuinely matters rather than degrading review quality across all of it.

**"CI passing is our gate."** CI checks that the change works, not that it was intended.
The failure scenario above passes CI.

---

## Framework mapping

- **OWASP Top 10 for Agentic Applications** — **ASI02 Tool Misuse**; **ASI10 Rogue Agents**;
  **ASI09 Human-Agent Trust Exploitation** (see HIL-02)
- **OWASP Top 10 for LLM Applications 2025** — **LLM06 Excessive Agency** (primary)
- **NIST AI RMF** — **MAP 3.5** ("Processes for human oversight are defined, assessed, and
  documented in accordance with organizational policies from the govern function") — the
  Core subcategory this control operationalizes directly; **GOVERN 3.2** ("Policies and
  procedures are in place to define and differentiate roles and responsibilities for
  human-AI configurations and oversight of AI systems")
- **CWE-862** Missing Authorization

*No MITRE ATLAS technique maps cleanly here — ATLAS catalogs what an adversary does
(AML.T0053 AI Agent Tool Invocation is the action being gated), not the human-approval
architecture that gates it.*

---

## Related controls

- **HIL-02** — making the approval meaningful rather than reflexive
- **INP-02** — human review as the ingestion/action boundary
- **IDN-01** — a distinct agent identity, without which self-approval is undetectable
- **OBS-01** — logging approvals and denials
