# Design

## Problem

LLM agents that can call tools (shell, filesystem, email, database, APIs) turn model mistakes into real-world actions. Prompt instructions like "never delete files" are advisory. Teams need a deterministic enforcement layer between the model proposing a call and the runtime executing it.

## Architecture

```
agent proposes call ──> policy engine ──> allow ─────────────> execute tool
                              │    └────> require-approval ─> human decides
                              │    └────> deny ─────────────> return reason to agent
                              └─────────> JSONL audit log (every decision)
```

Three integration modes share one core (`policy` package):

1. **Library** — embed `policy.Engine` in a Go agent runtime.
2. **CLI** — `eval` for shell/CI gating via exit codes, `demo` for trying a policy.
3. **HTTP service** — `POST /evaluate` for runtimes in any language; deny returns HTTP 403 with the decision body.

## Decision semantics

- Rules evaluate in file order; first match decides. Order is part of the policy and reviewable in diffs.
- `arg_deny_patterns` are checked before a rule's action, so dangerous argument values deny even inside an allow rule, and cannot fall through to a later permissive rule for the same tool.
- `arg_patterns` must all match for a rule to apply; a call that matches no rule gets the policy `default`, which defaults to `deny`.
- Rate limits apply to allowed calls, sliding one-minute window per rule. A rate-limited call is denied with an explicit reason the agent can act on.

## Why not a model-based judge?

A second model grading tool calls is slower, non-deterministic, and itself prompt-injectable through tool arguments. Declarative rules are microseconds, reproducible, and auditable. The two compose: use this engine for hard boundaries, and a judge for fuzzy quality checks inside those boundaries.

## Audit log

Append-only JSONL, one decision per line: timestamp, tool, agent_id, action, rule, reason. It answers "why was this call allowed or blocked" after the fact and feeds monitoring for denial spikes, which usually mean a misbehaving agent or a policy that needs tuning.

## Future work

- Hot policy reload with version stamping in decisions.
- Per-agent rate limits and budgets.
- Semantic argument checks (path canonicalization, SQL parsing) as optional rule types.
- Approval webhook integration for require-approval decisions.
