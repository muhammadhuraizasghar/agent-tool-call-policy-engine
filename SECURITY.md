# Security Policy

This project evaluates LLM agent tool calls against allow, deny, and
require-approval policies before execution. A policy bypass is therefore a
security issue, not an ordinary bug: it can let an agent run a tool call the
operator explicitly meant to block.

## Reporting a vulnerability

Please report suspected bypasses privately through GitHub Security
Advisories for this repository (Security tab, then "Report a vulnerability")
instead of opening a public issue. Include:

- the policy file or rule that should have matched, reduced to the smallest
  example that still reproduces the bypass;
- the tool call that was allowed, with any real credentials, tokens, or
  personal data removed;
- the decision and audit-log line the engine produced, and the decision you
  expected.

Do not test against systems you do not own, and do not include live secrets
in a report. If a secret was exposed while reproducing an issue, rotate it
first and say so in the report.

## Scope

In scope: rule matching, dangerous-argument patterns, per-rule rate limits,
the fail-closed default, and audit-log integrity. Out of scope: the safety
of a policy an operator wrote themselves, and the behaviour of downstream
tools after a call was legitimately allowed.

## Supported versions

Only the latest release on the `main` branch receives security fixes. Fixes
land with a regression test that reproduces the bypass before the fix.
