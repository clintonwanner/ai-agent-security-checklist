# DAT-02 — Model provider retention and training terms are verified against your data classification

`[Intermediate]` · Domain: **DAT** — Data flow, retention, and provider boundaries

---

## The control

Before an agent sends a given class of data to a model provider's API, someone has
checked the provider's current retention and training terms against your own data
classification policy — for that specific account tier and endpoint — and the result is
documented, not assumed.

---

## Why it matters

Calling a model API means data leaves your trust boundary and enters a system you do not
operate. What happens to it there is governed entirely by contract, not by your
architecture diagram. Two teams can call the same underlying model and have completely
different exposure, because one is on a consumer product tier and the other is on an
enterprise or API tier with different terms attached — same weights, different promises.

The distinction that matters most is whether a request can be used to train or improve
the provider's models. Consumer chat products have historically defaulted to "yes, unless
you opt out," while API and enterprise tiers more often default to "no, not used for
training" as a contractual term. These defaults change, tiers get renamed, and opt-out
settings get reset by product changes. A setting checked at integration time six months
ago is not evidence of the setting today.

Retention is a separate axis from training. A provider can commit to never training on
your data while still retaining request and response logs for some period — for abuse
monitoring, debugging, or legal compliance — and that retained copy is itself a second
place your data now lives, with its own access controls, breach exposure, and legal
discovery surface. Zero-data-retention arrangements exist for some providers and some
endpoints, but they are typically not the default: they require a specific agreement,
apply to specific products or API paths, and can exclude certain features like
server-side caching or safety tooling that necessarily inspects content.

Your data's path rarely ends at the provider you contracted with. Subprocessors —
infrastructure hosts, evaluation vendors, fine-tuning partners — may also touch it under
the provider's own downstream agreements. Regional processing commitments (data stays in
a named region, or does not) are a separate, explicit contractual claim; a provider having
a data center in a region is not the same as a commitment that your requests are routed
and stored only there.

None of this is discoverable from a pricing page or a blog post. Marketing pages describe
the best case and are not the operative document. The enforceable terms are in the data
processing agreement, the enterprise addendum, or the specific order form your
organization signed — and those are the only things you can point to later if a regulator
or a customer asks what happened to their data.

---

## How to test

Executable by a reviewer who did not build the system.

1. **Identify every model provider endpoint the agent calls**, including ones reached
   indirectly through a gateway, orchestration framework, or third-party agent platform —
   these can silently route through a provider nobody on the team evaluated directly.
2. **Identify the account tier and product** actually in use for each — consumer,
   developer/API, or enterprise — since terms differ by tier even within the same
   provider, and confirm which one production traffic runs under (not which one was used
   for the prototype).
3. **Locate the operative contract**: data processing agreement, enterprise terms
   addendum, or order form — not the public terms-of-service page and not a support
   article. If no one can produce this document, that is a finding.
4. **Check training use.** Does the contract state your data is not used to train or
   improve the provider's models? Is that the default, or does it require an opt-out or a
   specific setting — and has that setting been verified in the live account, not just
   assumed from the contract?
5. **Check retention.** How long are requests and responses retained, by whom, and for
   what stated purpose (abuse monitoring, debugging, legal hold)? Is there a
   zero-data-retention option, and if so, does it apply to the specific endpoint and
   features (for example, prompt caching) actually in use?
6. **Check subprocessors and region.** Does the contract list subprocessors with access to
   your data? Is there an explicit regional processing commitment, or only a regional
   hosting option with no contractual guarantee that all processing stays there?
7. **Classify the data actually sent.** Get a real sample of what the agent sends in
   production — not the intended payload — and classify it (PII, PHI, cardholder data,
   trade secret, public). Agents frequently include more context than the developer
   intended: full documents, prior turns, tool outputs.
8. **Match classification to terms.** For each data class in step 7, confirm the terms
   from steps 4–6 meet your organization's policy for that class. Regulated data (PII,
   PHI, cardholder data) usually requires a signed agreement covering the applicable
   regulation (for example a BAA for PHI) before it can be sent at all — confirm that
   agreement exists and names this specific use, not a different product.

**Evidence to keep:** the operative contract or DPA, the account tier confirmation, the
production data sample and its classification, and the written match (or mismatch)
against policy. Date-stamp it — these terms change, and this check has a shelf life.

---

## Failure scenario

A healthcare scheduling startup builds an agent that reads patient messages to triage
appointment requests, using an API key created by an engineer during a hackathon under
the company's personal developer account rather than a company enterprise agreement. The
integration works, ships to production, and nobody revisits the account it runs under.

Eighteen months later, a security review asks for the data processing agreement covering
this integration. There isn't one — the traffic has been running under a personal
developer-tier account whose terms were never designed for regulated health data, no
business associate agreement is in place, and the account's default settings permit the
provider to retain requests for a stated abuse-monitoring window. Patient message content,
including symptom descriptions, has been flowing through an account with no HIPAA-covering
agreement for the entire eighteen months. The fix is not a code change — it is a
retroactive breach assessment, because the exposure already happened on every request sent.

---

## Hardened example

**As found** — a config that reveals nothing about which tier or terms apply, because it
was written to make the integration work, not to make the boundary reviewable:

```yaml
model_provider:
  api_key: ${MODEL_API_KEY}
  endpoint: https://api.provider.example.com/v1/messages
```

**Hardened** — the account tier, contractual basis, and data-handling constraints are
explicit and enforced in code, not left to be inferred from which key happens to be in
the secret store:

```yaml
model_provider:
  api_key: ${MODEL_API_KEY_ENTERPRISE}          # enterprise tier only — verified DPA on file, dated 2026-02
  endpoint: https://api.provider.example.com/v1/messages
  account_tier: enterprise
  contract_ref: "DPA-2026-014"                    # points to the signed agreement, not the ToS URL
  zero_data_retention: true                        # confirmed applies to this endpoint
  training_opt_out: contractual                    # not a togglable setting — a contract term
  allowed_data_classes: ["internal", "pii_general"] # PHI explicitly excluded until BAA-2026-003 is confirmed active
```

```python
import re

provider = config["model_provider"]
ALLOWED_CLASSES = set(provider["allowed_data_classes"])
PHI_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b|\bpatient\b", re.IGNORECASE)
PII_PATTERN = re.compile(r"\b[\w.+-]+@[\w.-]+\.\w+\b|\b\d{3}-\d{3}-\d{4}\b")

def classify_payload(payload: str) -> str:
    # Simple server-side classifier for illustration, not a full DLP product.
    if PHI_PATTERN.search(payload):
        return "phi"
    if PII_PATTERN.search(payload):
        return "pii_general"
    return "internal"

def call_model(payload: str, session) -> str:
    # The class comes from the authenticated server-side session, never from
    # model or tool arguments.
    data_class = session.data_class
    if data_class not in ALLOWED_CLASSES:
        raise PermissionError(
            f"data class '{data_class}' is not covered by contract_ref "
            f"{provider['contract_ref']}; route through the BAA-covered endpoint instead"
        )
    detected = classify_payload(payload)
    if detected != data_class:
        raise PermissionError(
            f"payload classified as '{detected}' does not match session class '{data_class}'"
        )
    return client.messages.create(model=MODEL, messages=[{"role": "user", "content": payload}])
```

What changed, and why each part earns its place:

- The key is named and scoped to a tier (`MODEL_API_KEY_ENTERPRISE`), not a generic
  `MODEL_API_KEY` that could silently point at whatever account someone set up first.
  Anyone auditing secrets can tell which contract governs the traffic without asking.
- `contract_ref` ties the config to an actual signed document, so "what terms apply here"
  is answerable by pulling a file, not by re-deriving it from memory or a sales call.
- `allowed_data_classes` is enforced in code, not just documented, and the class is
  taken from the authenticated server-side session rather than from a model or tool
  argument. The payload is re-checked server-side against a simple classifier (a regex
  illustration, not a full DLP product) and rejected when its detected class differs from
  the session class. This is not a complete PHI guard: a caller with an allowed session
  class can still send unpatterned PHI, such as a diagnosis, date of birth, or medical
  record number, that the regex misses. Regulated data needs a real DLP or classification
  service, and a session class that excludes it, before relying on this check.
- `zero_data_retention` and `training_opt_out` are recorded as verified facts about the
  contract, not settings the code merely hopes are true — the verification (step 4–6 in
  the test procedure) is what populates these fields, on a schedule, not once at
  integration time.

---

## Common objections

**"We're on the enterprise tier, so we're covered."** Enterprise tier is a prerequisite
for good terms, not proof of them. Confirm the specific commitments (training, retention,
region, subprocessors) in the actual agreement — enterprise contracts vary by what was
negotiated.

**"Checking this for every provider we use is a lot of overhead."** Do it once per
provider per tier, date-stamped, and re-check on a fixed interval (annually, or on any
contract renewal) rather than per integration. The overhead is the same order as any other
vendor security review — this is that review, applied to a vendor now sitting inside your
agent's data path.

**"Our data is already public / low-sensitivity, does this apply?"** The control scales
with data classification — a public-data agent has little to check here. The point of
step 7 (classify what's actually sent) is to confirm that's still true in production,
since agents tend to accumulate more context in their payloads than the original design
intended.

---

## Framework mapping

- **OWASP Top 10 for LLM Applications 2025** — **LLM02 Sensitive Information Disclosure**
  (primary — data leaving the trust boundary under unverified terms); **LLM03 Supply
  Chain** (the provider and its subprocessors as part of the dependency chain)
- **NIST AI RMF** — **GOVERN 6.1** ("Policies and procedures are in place that address AI
  risks associated with third-party entities, including risks of infringement of a
  third-party's intellectual property or other rights") — the Core subcategory this control
  operationalizes directly against a model provider as the third party; **GOVERN 6.2**
  ("Contingency processes are in place to handle failures or incidents in third-party data
  or AI systems deemed to be high-risk"); **MANAGE 3.1** ("AI risks and benefits from
  third-party resources are regularly monitored, and risk controls are applied and
  documented") — matches the control's requirement that verification be dated and re-checked
  on an interval, not done once
- **MITRE ATLAS** — no technique maps cleanly. Contract and data-processing-terms review is
  a governance control against a provider's stated policy, not an adversary technique ATLAS
  catalogs; the nearest ATLAS category (AI Supply Chain Compromise, AML.T0010) concerns a
  provider or dependency being actively compromised, not a provider's retention/training
  terms being unfavorable or unverified.

*Terms described here are categories to verify, not current commitments from any named
vendor — provider policies change and must be checked against your own live agreement.*

---

## Related controls

- **DAT-01** — what leaves your boundary through an uncontrolled network path, as opposed
  to the sanctioned provider call this control governs
- **SUP-01** — the provider and its subprocessors as part of your supply chain
- **IDN-01 / IDN-02** — the credential used to authenticate the provider call
