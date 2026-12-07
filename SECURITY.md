# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub Security Advisories:
[open a private report](https://github.com/Saivignesh-1177/llm-injection-firewall/security/advisories/new)
(Security tab, then "Report a vulnerability"). Do not open a public issue for a suspected vulnerability.

A useful report has the commit or release you tested, the steps or input file that reproduce the problem,
and what you observed.

## Scope

This repository is a dependency-free prompt-injection firewall. It is a portfolio project, not a hosted service.

In scope:

- Code in `pifw/`: crafted input that crashes the scanner or makes it hang (for example catastrophic regex backtracking).
- A canary token that leaks without being reported, or a way to make the eval gate pass when it should fail.

Out of scope:

- A prompt that slips past the rules is useful, but the rule set is public and pattern-based by design, so an ordinary issue with the sample is fine for that.

## What to expect

- An acknowledgement within 5 business days.
- A first assessment within 14 days, with a severity and a plan.
- A fix, or a written decision to accept the risk, published as a GitHub Security Advisory. You are credited
  unless you ask not to be.

Only the `main` branch and the latest release are supported. There is no bug bounty.
