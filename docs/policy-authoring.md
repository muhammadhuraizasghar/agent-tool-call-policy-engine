# Authoring policies that fail closed

A policy file is a safety boundary, so this guide covers the mistakes
that quietly weaken one, and what the engine does about each.

## Field names are checked strictly

Parsing rejects unknown fields at every level. A rule written with
`arg_deny_pattern` (singular) instead of `arg_deny_patterns` is a load
error naming the offending line, not a rule that loads with its deny
patterns silently dropped. The same applies to a misspelled
`max_calls_per_minute` or a top-level `defaults`. A file containing a
second YAML document is also rejected, so rules cannot hide in a
document the loader never reads. An empty or comment-only file is the
one exception: it loads as an empty policy, which defaults to deny.

## Order is the semantics

Rules are checked in file order and the first matching rule decides.
Put narrow rules before broad ones: a `shell.exec` allow rule gated by
`arg_patterns` must come before the `shell.exec` require-approval rule,
or the approval rule matches first and the allowlist never applies.
Within a rule, `arg_deny_patterns` are checked before `arg_patterns`,
so a dangerous argument denies even when the call otherwise matches an
allow rule. Deny patterns only fire when the named argument is present;
if an argument is optional, add a rule for its absence or make the tool
schema require it.

## Defaults and rate limits

Omitting `default` means deny. Set `default: allow` only when every
tool the agent can reach already has an explicit rule, because any new
tool then becomes callable the day it is added. `max_calls_per_minute`
applies to allow rules only and uses a sliding one-minute window per
rule, shared across agents; calls denied by the limit do not consume
quota. Require-approval rules are not rate limited, since a human is
already in the loop.

## Testing a policy before shipping it

Evaluate representative calls with the CLI and check the exit code
(0 allow, 2 deny, 3 require-approval, 1 error), which makes the same
checks usable as a CI gate:

    policyengine eval -policy policy.yaml \
      -call '{"tool":"shell.exec","arguments":{"command":"rm -rf /"}}'
    echo $?   # expect 2

Keep one allowed, one denied, and one approval call per rule in your
test set, and re-run them whenever rule order changes. The audit log
(`-audit decisions.jsonl`) records the matched rule and reason for
every decision, which is the fastest way to see why a call was decided
the way it was. See `examples/ci-gate-policy.yaml` for a policy shaped
for exactly this use.
