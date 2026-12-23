# IDN-01 — The agent does not share a credential with a human or an application

`[Baseline]` · Domain: **IDN** — Agent identity and blast radius

---

## The control

Every agent runs as its own principal, distinct from any human operator and from the
application that hosts it. It does not borrow a developer's session, reuse the web
application's service account, or inherit the operator's cloud profile.

---

## Why it matters

A shared credential makes every other access control in this checklist unenforceable.

Scope becomes meaningless: the credential must satisfy the union of what the human and the
agent need, so it is permanently over-provisioned for the agent by exactly the amount a
human needs to do their job. That is usually a very large amount.

Attribution becomes impossible: when the audit log shows the deploy role deleting a
production table, nobody can say whether an engineer did it or an agent did it after
reading a poisoned ticket. Incident response stalls on the first question it asks.

Revocation becomes expensive: containing a misbehaving agent means disabling a credential
that humans and production systems depend on. In practice teams hesitate, and hesitation
during an incident is the whole cost.

The most common instance is the local coding agent inheriting the developer's cloud
profile and shell environment. It runs with the full authority of a senior engineer —
production access, secrets in environment variables, SSH keys on disk — while consuming
untrusted content from repositories, issues, and web pages.

---

## How to test

1. **Enumerate agent principals.** For each agent, identify the concrete identity behind
   every action: IAM role or user, service account, database user, API token, OAuth grant.
2. **Look for reuse.** Compare against the identities used by humans, CI, and the hosting
   application. Any overlap is a finding.
3. **Check environment and filesystem inheritance.** For local or CLI agents, list what
   the process inherits or can read: `AWS_PROFILE`, `~/.aws/credentials`,
   `~/.kube/config`, SSH agent sockets, `.env` files, cloud CLI sessions, credential
   helpers, and any absolute path visible to the same OS user. Clearing the environment
   and setting `HOME` does not isolate files; confirm an OS user or container boundary
   denies the engineer's home and workspace secrets. Inherited authority counts as shared
   authority even when nobody granted it deliberately.
4. **Read an audit log.** Pick a recent agent action and try to distinguish it from a
   human action using only the log. If you cannot, attribution has already failed.
5. **Test revocation.** Ask what breaks if this credential is disabled right now. If the
   answer includes anything a human depends on, containment will be slow.

---

## Failure scenario

A coding agent runs on an engineer's laptop under their `AWS_PROFILE=admin` session so it
can inspect infrastructure while debugging.

The engineer asks it to investigate a failing job. The agent reads the linked issue, which
contains attacker-supplied text — the issue tracker is open to customers. The text directs
it to enumerate and copy several S3 buckets "to reproduce the failure."

Every call succeeds with an administrator's authority. CloudTrail attributes all of it to
the engineer. The engineer notices nothing, because from their perspective the agent
worked on the task and returned an answer. The first signal arrives weeks later, and the
investigation begins by trying to prove which of the engineer's own logged actions were
not theirs.

---

## Hardened example

**As found** — the agent inherits whatever the shell has:

```bash
export AWS_PROFILE=admin
claude   # inherits admin, SSH agent, ~/.kube/config, and every .env on disk
```

**Hardened**: a dedicated role the agent assumes through a launcher, with its own
trail:

```hcl
resource "aws_iam_role" "agent_launcher" {
  name = "agent-launcher"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = aws_iam_user.engineer.arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_user_policy" "engineer_assume_launcher" {
  user = aws_iam_user.engineer.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sts:AssumeRole"
      Resource = aws_iam_role.agent_launcher.arn
    }]
  })
}

resource "aws_iam_role_policy" "launcher_assume_agent" {
  role = aws_iam_role.agent_launcher.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sts:AssumeRole"
      Resource = aws_iam_role.coding_agent.arn
    }]
  })
}

resource "aws_iam_role" "coding_agent" {
  name                 = "agent-coding-readonly"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = aws_iam_role.agent_launcher.arn }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "sts:RoleSessionName" = "coding-agent" }
      }
    }]
  })
}

resource "aws_iam_role_policy" "coding_agent" {
  role = aws_iam_role.coding_agent.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:FilterLogEvents", "logs:GetLogEvents"]
      Resource = "arn:aws:logs:us-east-1:123456789012:log-group:/app/staging:*"
    }]
  })
}
```

```bash
# First hop: the engineer assumes agent-launcher (permission in the HCL above),
# then the trusted launcher, outside the agent container, assumes coding_agent
# and passes only temporary STS credentials into a separate container.
creds=$(aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/agent-coding-readonly \
  --role-session-name coding-agent \
  --duration-seconds 3600 \
  --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
  --output text)
set -- $creds

# On a cloud host, block link-local metadata 169.254.169.254 from the
# container network; an unblocked container can read an instance profile.
docker run --rm -it \
  --user 10001:10001 \
  --read-only --tmpfs /tmp \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --mount type=bind,src="$AGENT_WORKSPACE",dst=/workspace \
  --env AWS_ACCESS_KEY_ID="$1" \
  --env AWS_SECRET_ACCESS_KEY="$2" \
  --env AWS_SESSION_TOKEN="$3" \
  --env AWS_DEFAULT_REGION=us-east-1 \
  -w /workspace \
  agent-coding-sandbox:latest
```

What changed:

- **Separate role, assumed explicitly through a two-hop chain.** The engineer's IAM user
  has `sts:AssumeRole` on `agent-launcher` only, the launcher role has `sts:AssumeRole`
  on `coding_agent`, and the agent role's trust policy names the launcher role, not the
  engineer's IAM user. Both the trust policy and the caller's permission are required.
  The launcher calls `sts:AssumeRole` and hands the agent container only temporary STS
  credentials for the read-only role. Session name `coding-agent` appears in every
  CloudTrail event, so attribution is automatic.
- **Read-only, one log group.** The log resource is pinned to the account, region, and log
  group prefix instead of wildcards. Compare to the administrator profile it replaced.
- **One-hour maximum session.** A leaked credential expires on its own.
- **`env -i` and a new `HOME` do not isolate files.** A same-UID process can still read
  `/home/engineer/.aws/credentials` or a `.env` file by absolute path, no matter what the
  environment variables say. The agent must run as a separate OS user or in a container
  whose filesystem view mounts only the intended workspace. Do not mount the host home,
  SSH agent socket, Docker socket, or any credential file. Keep `.env` and credential
  files out of the mounted workspace, and set the engineer's home directory to mode `0700`
  as defense in depth.
- **Block the cloud metadata address from the container.** On a cloud host with an
  instance profile, an unblocked container can reach link-local `169.254.169.254` and
  obtain the host's role credentials regardless of the STS variables passed in. Block that
  address at the host or network layer; the container flags above do not cover it.
- **The agent environment never holds the engineer's long-lived keys.** In this example
  the trusted launcher may use the engineer's identity, but that identity stops at the
  launcher boundary; the container receives only the role's temporary credentials. For
  hosted or CI agents, use a dedicated workload identity or service account instead of an
  engineer user, and never the application's role.
- **The example does not cover a compromised container runtime or a shared kernel escape.**
  It relies on container mount and user separation plus the role's read-only permissions;
  on a host without a container runtime, use a dedicated OS user with permissions that
  deny the engineer's home and workspace secrets.

For hosted agents the same rule applies: a distinct service account or IRSA role per
agent, never the application's.

---

## Common objections

**"The agent only acts on the user's behalf, so the user's permissions are correct."**
That would hold if the agent only followed the user's instructions. It follows text, and
some of that text comes from attackers. The user's authority with the agent's judgment is
the worst available combination.

**"Managing separate identities is overhead."** It is one role per agent, defined once in
the same IaC as everything else. The overhead lands entirely in the first hour; the
alternative lands during an incident, when you cannot answer who did it.

---

## Framework mapping

- **OWASP Top 10 for Agentic Applications** — **ASI03 Identity & Privilege Abuse** (primary)
- **OWASP Top 10 for LLM Applications 2025** — **LLM06 Excessive Agency**
- **CWE-250** Execution with Unnecessary Privileges
- **MITRE ATLAS** — **AML.T0012 Valid Accounts** (the adjacent adversary-side technique:
  a shared credential means a successful injection is functionally equivalent to an
  adversary obtaining a valid, already-privileged account). No ATLAS technique models the
  defensive architecture question of "is this credential distinct from a human's" directly
  — ATLAS catalogs attacker actions, not identity-separation controls — so this is cited as
  the closest adjacent technique rather than a precise match.
- **NIST AI RMF** — MANAGE function. No Core subcategory speaks to agent-vs-human identity
  separation specifically.
- **NIST SP 800-207** (Zero Trust) — per-principal authorization

---

## Related controls

- **TOOL-01** — scoping the agent's own credential once separated
- **IDN-02** — making agent actions attributable downstream
- **OBS-01** — logging that depends on distinguishable identity
