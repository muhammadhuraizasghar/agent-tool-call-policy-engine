# Rate limits and the audit log in operation

Two parts of the engine only show their behaviour over time: the
per-rule rate limiter and the JSONL audit log. This note covers what
operators need to know about both. For writing the rules themselves,
see [policy-authoring.md](policy-authoring.md).

## Rate limits

`max_calls_per_minute` on a rule caps how many matching calls per
rolling minute receive that rule's decision:

- The window is a sliding 60 seconds per rule, not a fixed clock
  minute. A call stops counting exactly 60 seconds after it was made,
  so there is no burst allowance at minute boundaries.
- The limit applies to `allow` and `require-approval` rules. For
  approval rules it protects the reviewers: an agent looping on
  `email.send` gets rate-limit denies instead of flooding the human
  queue. It has no effect on `deny` rules, which refuse the call
  anyway.
- Calls past the limit are denied with a reason naming the rule and
  the limit, and that deny is written to the audit log like any other
  decision. A denied-over-limit call does not consume a slot, so the
  window drains from the last admitted call.
- Deny-pattern hits are decided before rate limiting and never consume
  a slot. Repeated dangerous calls therefore cannot lock out legitimate
  ones, and they stay visible in the audit log at full volume.
- Counters live in memory in one process. Restarting the service
  resets every window, and running several replicas gives each replica
  its own limit. If you need a fleet-wide cap, put the limiter in your
  gateway or a shared store and treat this one as a per-process
  backstop.

Sizing guidance: set the limit from the agent's legitimate burst, not
its average. A coding agent may read fifty files in a few seconds and
then think for a minute; a limit near the average would deny normal
work, while a limit a few times the observed burst still stops a
runaway loop quickly.

## Audit log

With `-audit decisions.jsonl` (serve mode defaults to that path), every
decision is appended as one JSON object per line: timestamp (UTC),
tool, agent id when supplied, deciding rule, action, and reason.

- The file is opened append-only with `0600` permissions and is never
  truncated on restart, so history survives deploys. Rotate it with
  your usual log tooling; the engine keeps writing to the path it
  opened, so use copy-truncate rotation or restart after a rename.
- Reasons are deterministic: when several deny patterns match the same
  call, the alphabetically first argument is always the one reported,
  so identical calls produce identical log lines and diffs stay clean.
- Audit write failures never change a decision. If the disk fills, the
  engine keeps deciding and the log silently stops growing, so alert
  on log growth and disk space in production rather than assuming a
  quiet log means a quiet agent.
- The log records the decision and its reason, not the full argument
  values. That keeps secrets out of the log by default; if you need
  argument-level forensics, capture them in the caller, with your own
  redaction, keyed by timestamp and agent id.

A quick incident check is one grep away:

```bash
grep '"action":"deny"' decisions.jsonl | tail
grep 'rate limit' decisions.jsonl | wc -l
```
