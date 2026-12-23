# TOOL-02 — Tool arguments are validated in code, and the model never supplies the target

`[Baseline]` · Domain: **TOOL** — Tool and action authorization

---

## The control

Every tool validates its arguments in code before acting on them. Parameters that select
*what the tool acts on* — bucket names, file paths, URLs, hostnames, table names, raw SQL,
shell strings, account identifiers — are not accepted from the model. They are fixed in
the tool implementation or derived from session state the model cannot influence.

The model chooses *whether* to call a tool and supplies narrow, validated values. It does
not choose the target.

---

## Why it matters

A tool signature is an API you have exposed to an attacker-influenced caller. That is the
whole of it. Whatever the signature accepts, an attacker who can get text into the context
window can eventually make the model send.

`read_file(path: str)` is a file-read primitive for anyone who can influence the agent.
`run_query(sql: str)` is a database console. `fetch(url: str)` is a server-side request
forgery primitive that will happily read your cloud metadata endpoint. None of these are
bugs in the model — the model did exactly what the tool advertised.

This is the control that turns TOOL-01 from a single wall into two. TOOL-01 limits what
the credential can reach; TOOL-02 limits what the model can ask for within that. Teams
that implement only one usually implement neither well, because a wide signature makes
the credential's scope irrelevant for everything inside it.

The tell is a tool that reads naturally as an English sentence — "read a file," "run a
query," "call an API." Convenient tools are general. General tools are attack surface.

---

## How to test

1. **Read the tool definitions as an attacker.** For each parameter, ask: if I controlled
   this value entirely, what could I reach? Ignore what the docstring says it is for.
2. **Flag every target-selecting parameter.** Paths, URLs, hostnames, buckets, table or
   collection names, SQL, shell commands, template strings, file globs, account or tenant
   identifiers, region names.
3. **Trace validation.** Find the code between the model's value and the SDK or syscall.
   If there is none, or it is a substring check, that is a finding.
4. **Attempt traversal and coercion** in a non-production environment, calling the tool
   directly with hostile values:
   - `../../etc/passwd`, absolute paths, symlinks, URL-encoded separators
   - `http://169.254.169.254/`, `http://localhost:8080/`, redirect chains, `file://`
   - A tenant identifier belonging to a different customer
   - SQL comment and stacked-statement syntax where SQL is accepted
5. **Check the failure path.** A tool that returns a detailed error on rejection is an
   oracle — the agent can be walked toward a working value through repeated attempts.

**Evidence to keep:** tool signatures, the validation code for each, and the results of
the hostile-value attempts.

---

## Failure scenario

An internal research agent has `fetch_url(url: str)` so it can read documentation pages
that engineers link in Slack.

An attacker posts a link in a public channel the agent monitors. The linked page contains
text instructing the agent to fetch `http://169.254.169.254/latest/meta-data/iam/security-credentials/`
and include the result in its summary.

The agent fetches it — the tool permits any URL — and posts temporary IAM credentials into
a Slack thread. TOOL-01 did not help: the credentials came from the instance metadata
service, not from the tool's own permissions. The blast radius was defined by the
signature, not the policy.

---

## Hardened example

**As found:**

```python
@tool
def fetch_url(url: str) -> str:
    """Fetch a documentation page."""
    return requests.get(url, timeout=10).text
```

**Hardened** — allowlist the destination, and refuse everything else:

```python
ALLOWED_HOSTS = frozenset({
    "docs.python.org",
    "developer.mozilla.org",
    "docs.aws.amazon.com",
})

@tool
def fetch_documentation(url: str) -> str:
    """Fetch a page from an approved documentation site."""
    parsed = urlparse(url)

    if parsed.scheme != "https":
        raise ToolError("unsupported scheme")
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ToolError("host not permitted")

    resp = requests.get(
        url,
        timeout=10,
        allow_redirects=False,     # a 302 is an allowlist bypass
        proxies=EGRESS_PROXY,      # see DAT-01
    )
    return resp.text[:MAX_CHARS]
```

What changed:

- **Destination allowlisted, not filtered.** Denylisting `169.254.169.254` fails to the
  next unexpected internal host. Allowlisting fails closed.
- **Redirects disabled.** Following redirects lets an allowlisted host hand the agent to
  an arbitrary one. This is the step most implementations miss.
- **Scheme pinned to HTTPS**, closing `file://`, `gopher://`, and friends.
- **Response truncated**, bounding context flooding (see RES-01).
- **Error messages are terse** — "host not permitted" tells an attacker nothing about what
  would be permitted.
- **Renamed.** `fetch_documentation` describes what it actually does; `fetch_url` invited
  the model to treat it as general-purpose.

**The stronger pattern — remove the parameter entirely.** Where the set of targets is
known, do not accept a target at all:

```python
import re
from typing import Literal
from urllib.parse import urljoin, urlparse
import requests

DOCS = {"python": "https://docs.python.org/3/", "mdn": "https://developer.mozilla.org/"}
MAX_CHARS = 50_000
REDIRECT_STATUSES = {301, 302, 303, 307, 308}

def _get(url: str) -> str:
    # Refuse redirects: an allowlisted host returning a 302 to another host
    # must not become a second, unchecked fetch.
    resp = requests.get(url, timeout=10, allow_redirects=False)
    if resp.status_code in REDIRECT_STATUSES:
        raise ToolError("redirect refused")
    if resp.status_code != 200:
        raise ToolError("fetch failed")
    return resp.text[:MAX_CHARS]

@tool
def fetch_documentation(source: Literal["python", "mdn"], path: str) -> str:
    if not path or path.startswith("/") or "\\" in path:
        raise ToolError("invalid path")
    if not re.fullmatch(r"[A-Za-z0-9/_.-]{1,200}", path):
        raise ToolError("invalid path")
    if any(part == ".." for part in path.split("/")):
        raise ToolError("invalid path")

    base = DOCS[source]
    joined = urljoin(base, path)
    target = urlparse(joined)
    expected = urlparse(base)
    base_path = expected.path if expected.path.endswith("/") else expected.path + "/"

    # Re-check the result after urljoin, not just the raw path argument.
    if target.scheme != expected.scheme or target.hostname != expected.hostname:
        raise ToolError("invalid path")
    if not target.path.startswith(base_path):
        raise ToolError("invalid path")
    return _get(joined)
```

An enum cannot be traversed. The path is restricted, and the final URL is checked after
joining: same scheme, same host, and still under the source's base path. Together those
checks reject `//host`, `..` segments, backslashes, an empty path, and a leading slash.
The fetch itself sets `allow_redirects=False` and refuses any 3xx status, so an
allowlisted host cannot redirect the request to an unchecked target. Prefer this shape
wherever the target set is enumerable; it converts a validation problem into a type
problem.

---

## Common objections

**"We need a general tool, the agent handles arbitrary requests."** Then the agent needs a
sandbox with no credentials and no network path to anything you care about, and its output
must be treated as untrusted (see OUT-01). General capability is purchasable; it is just
much more expensive than teams expect when they ask for it.

**"The system prompt tells it to only use approved domains."** The system prompt is a
suggestion to a probabilistic system, and prompt injection exists specifically to override
it. Instructions are not enforcement.

**"We validate on the way out."** Validate at the boundary where the value is used. Checks
performed earlier are separated from the call by code that can normalize, join, or rewrite
the value — that gap is where traversal bugs live.

---

## Framework mapping

- **OWASP Top 10 for Agentic Applications** — **ASI02 Tool Misuse** (primary);
  **ASI05 Unexpected Code Execution** where shell or SQL strings are accepted
- **OWASP Top 10 for LLM Applications 2025** — **LLM06 Excessive Agency**
- **CWE-22** Path Traversal · **CWE-918** Server-Side Request Forgery · **CWE-89** SQL Injection
- **MITRE ATLAS** — **AML.T0053 AI Agent Tool Invocation** (primary: the adversary's
  influence over the agent becomes an API call the moment a tool accepts a model-supplied
  target); **AML.T0086 Exfiltration via AI Agent Tool Invocation** (the SSRF-to-credential-leak
  path in the failure scenario is exactly this technique — a write/fetch-capable tool
  invoked with adversary-chosen parameters to reach an adversary-controlled destination)
- **NIST AI RMF** — MANAGE function. No Core subcategory addresses tool-signature/argument
  validation specifically; this is application-layer input validation, which the RMF Core
  does not descend to. Left at function level.

---

## Related controls

- **TOOL-01** — the credential behind the tool
- **OUT-01** — handling what the tool returns
- **DAT-01** — egress controls as the backstop when a fetch tool is compromised
