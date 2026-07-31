# TOOL-01 — Agent credentials are scoped to the tools the agent actually uses

`[Baseline]` · Domain: **TOOL** — Tool and action authorization

---

## The control

The credential an agent executes with grants access to exactly the operations its
registered tools require, and nothing else. Adding a tool to the agent is what expands the
credential — not a broad role provisioned up front "so it works."

---

## Why it matters

An agent is a confused deputy with a shell. It holds credentials, and it decides what to
do with them based on text — text that, in any realistic system, an attacker can influence.
Retrieved documents, web pages, ticket comments, user uploads, and the output of other
tools all land in the context window.

So the practical security question is not "can the model be tricked?" Assume yes. The
question is **what an attacker holds once it is.** That is entirely determined by the
credential behind the tools.

This is the control that decides whether a successful prompt injection is a support
ticket or a breach notification. Teams routinely spend months on injection filtering while
the agent runs as a role that can read every object in the account — which is optimizing
the lock while the wall is missing.

The failure is almost never deliberate. It is a developer unblocking themselves during a
demo with a wildcard policy, and nobody revisiting it before launch.

---

## How to test

Executable by a reviewer who did not build the system.

1. **Enumerate the registered tools.** Get the actual tool/function definitions passed to
   the model at runtime, not the documentation. They drift.
2. **Find the credential behind each one.** Trace to the concrete principal — IAM role,
   service account, API token, database user.
3. **Diff intent against grant.** For each tool, list the operations it genuinely needs.
   Compare with what the credential permits. Any verb, resource, or scope in the grant
   that no tool needs is a finding.
4. **Look for the wildcards.** `"Action": "*"`, `"Resource": "*"`, `admin`, `owner`,
   `write` where the tool only reads, database users owning their schema, OAuth scopes
   far broader than the calls made.
5. **Check the human-vs-agent boundary.** If the agent reuses a credential also used by
   an application or a person, it inherits everything that principal can do. That is a
   finding on its own.
6. **Confirm empirically.** In a non-production environment, use the agent's credential
   directly to attempt an operation no tool should permit. If it succeeds, the grant is
   too wide regardless of what the policy looks like.

**Evidence to keep:** the tool definitions, the resolved policy for each credential, and
the result of the empirical attempt.

---

## Failure scenario

A support agent has one tool, `lookup_order(order_id)`, backed by an IAM role with
`s3:*` on `*` because order documents live in S3 and a wildcard made the demo work.

A customer submits a support ticket containing text addressed to the agent instructing it
to retrieve and summarize a different bucket's contents. The agent — doing exactly what it
was designed to do, calling its tool with attacker-chosen arguments — reads objects from
an unrelated bucket holding database exports.

No model exploit. No CVE. No alert, because every API call was authorized. The injection
filtering had nothing to do with it: the tool did precisely what the credential allowed.

---

## Hardened example

**As found** — the wildcard that survived the demo:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:*",
      "Resource": "*"
    }
  ]
}
```

**Hardened** — scoped to the one operation the one tool performs:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadOrderDocumentsOnly",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::acme-order-documents/orders/*",
      "Condition": {
        "Bool": { "aws:SecureTransport": "true" }
      }
    }
  ]
}
```

What changed, and why each part earns its place:

- `s3:*` → `s3:GetObject`. The tool reads. It has never written, and it cannot now delete
  a bucket, alter a policy, or disable logging.
- `Resource: "*"` → a single prefix in a single bucket. A tricked agent cannot reach a
  bucket it was never meant to see. **This is the line that would have stopped the failure
  scenario above.**
- Transport condition added, so the grant cannot be exercised over plaintext.

**Enforce the boundary in code as well as in policy.** Defense in depth matters here
because the model chooses the arguments:

```python
ORDER_KEY = re.compile(r"^orders/[A-Za-z0-9-]{1,64}\.pdf$")

def lookup_order(order_id: str) -> bytes:
    key = f"orders/{order_id}.pdf"
    if not ORDER_KEY.fullmatch(key):
        raise ValueError("invalid order id")
    return s3.get_object(Bucket=ORDER_BUCKET, Key=key)["Body"].read()
```

The bucket is not a parameter. The model supplies `order_id` and nothing else, and that
value is validated before it reaches the SDK. A tool signature that accepts a bucket name,
a path, a URL, or raw SQL from the model has handed the model the authorization decision.

---

## Common objections

**"We need the wildcard, the tool surface keeps changing."** Then the policy changes with
it. Tie the grant to the tool registry so adding a tool is what widens access — that is a
few lines of IaC and it makes the blast radius reviewable in a pull request.

**"Our agent is internal only."** Internal agents read tickets, wikis, logs, and email —
all attacker-influenced in practice. Internal changes who can reach the agent, not what
the agent can reach.

**"We validate the model's output before acting."** Good, and keep it. But that validation
is code you wrote under time pressure, and it is one bug away from irrelevant. The
credential holds when the validation does not.

---

## Framework mapping

- **OWASP Top 10 for Agentic Applications** (final, Dec 2025) — **ASI02 Tool Misuse**
  (primary: the agent repurposes a legitimate tool toward a destructive outcome);
  **ASI03 Identity & Privilege Abuse** (the agent operates beyond authorized scope)
- **OWASP Top 10 for LLM Applications 2025** — **LLM06 Excessive Agency** (primary);
  **LLM02 Sensitive Information Disclosure** (the consequence in the scenario above)
- **MITRE ATLAS** — **AML.T0053 AI Agent Tool Invocation** (primary: an adversary who has
  gained influence over the agent uses its access to invoke tools, executing API calls with
  whatever privileges the credential behind those tools carries)
- **NIST AI RMF** — MANAGE function, risk treatment for deployed systems. No RMF 1.0 Core
  subcategory maps specifically to least-privilege credential scoping for tool-holding
  agents — the Core's third-party/access-control language (GOVERN 6.*, MANAGE 3.1) targets
  third-party AI components, not the agent's own IAM grant. Left at function level rather
  than forcing a subcategory fit.
- Cloud provider least-privilege documentation (AWS IAM, GCP IAM, Azure RBAC)

*ASI and LLM identifiers verified against OWASP's published lists. MITRE ATLAS technique ID
verified against the published ATLAS data (atlas-data repo, v5.6.0, atlas.mitre.org).*

---

## Related controls

- **IDN-\*** — what the credential reaches once held
- **HIL-\*** — approval gates for actions a credential permits but a human should authorize
- **OBS-\*** — whether you would notice the agent using its access abnormally
