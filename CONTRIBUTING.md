# Contributing

Corrections, sharper failure scenarios, and examples from other stacks are all welcome —
particularly if you have seen a control fail in a way this repo describes badly.

## The bar for a control

A control ships only if it has all six:

1. **A testable statement.** "Agent credentials are scoped to the tools the agent uses" —
   something a reviewer can pass or fail. Not "follow least privilege."
2. **A reason that survives pushback.** Explain the mechanism, not the maxim. If the
   rationale is "it's a best practice," it is not ready.
3. **A test a stranger can run.** Written for someone who did not build the system and
   cannot ask the person who did.
4. **A concrete failure scenario.** Specific inputs and specific consequences. No
   "an attacker could potentially compromise the system."
5. **A hardened example in real syntax.** Actual policy, config, or code. Every change in
   the example is explained. Pseudocode does not count.
6. **A verified framework mapping.** Checked against the framework's current published
   version. An unverified mapping is worse than none — someone will quote it to an auditor.

## What gets rejected

- Model-layer-only guidance with no agent, tool, or credential involved
- Controls that restate a framework without adding a test or an example
- Vendor-specific advice that only works with one product
- Anything requiring a purchase to implement

## Style

Plain language. Short sentences. Second person. State the mechanism before the remedy.
No hype about AI risk — the reader already believes there is a problem or they would not
be here.

## Tiers

- `[Baseline]` — a team shipping to production in a month should have this
- `[Intermediate]` — expected once agents handle real customer data or write operations
- `[Advanced]` — high blast radius, regulated data, or autonomous action without review
