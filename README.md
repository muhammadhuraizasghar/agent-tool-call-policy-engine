# agent-tool-call-policy-engine

Evaluate LLM agent tool calls against declarative safety, permission, and rate-limit policies before execution, with an auditable decision log.

Agents with real tools fail dangerously: a model proposes `rm -rf /`, reads `../../etc/passwd`, or emails the wrong person, and the framework executes it. This engine sits between the model and execution. Every proposed tool call is checked against a YAML policy and returns one of three decisions: **allow**, **deny**, or **require-approval**, with the rule that decided and a human-readable reason. Every decision can be appended to a JSONL audit log.

## Quick start

```bash
go run ./cmd/policyengine demo
```

```
fs.read      allow              rule=read-workspace-files   reading workspace files is safe
fs.read      deny               rule=read-workspace-files   argument "path" matches deny pattern "\.\./|/etc/|/root/|\.ssh|\.env"
shell.exec   deny               rule=shell-safe-commands    argument "command" matches deny pattern "rm\s+-rf|sudo|..."
shell.exec   allow              rule=shell-safe-commands    allowlisted read-only and build commands
email.send   require-approval   rule=email-needs-approval   outbound email is irreversible
db.query     deny               rule=db-readonly            argument "sql" matches deny pattern "(?i)\b(drop|delete|truncate|alter)\b"
```

Evaluate one call (exit code 0 allow, 2 deny, 3 require-approval, so it works as a shell/CI gate):

```bash
go run ./cmd/policyengine eval -call '{"tool":"shell.exec","arguments":{"command":"rm -rf /"}}'
```

Run as an HTTP service your agent runtime calls before executing any tool:

```bash
go run ./cmd/policyengine serve -policy examples/policy.yaml -addr :8080
curl -X POST localhost:8080/evaluate \
  -d '{"tool":"fs.read","arguments":{"path":"README.md"},"agent_id":"agent-1"}'
```

Docker: `docker build -t policyengine . && docker run -p 8080:8080 policyengine`

## Policy format

Rules are checked in order; the first match decides. Dangerous argument patterns (`arg_deny_patterns`) deny immediately, before any allow. No match falls back to `default`, which is `deny` when omitted: the engine fails closed.

```yaml
version: 1
default: deny
rules:
  - name: read-workspace-files
    tool: fs.read
    action: allow
    reason: reading workspace files is safe
    arg_deny_patterns:
      path: '\.\./|/etc/|/root/|\.ssh|\.env'
    max_calls_per_minute: 120

  - name: shell-safe-commands
    tool: shell.exec
    action: allow
    arg_patterns:
      command: '^(ls|cat|pwd|go test|go build|git status)\b'
    arg_deny_patterns:
      command: 'rm\s+-rf|sudo|curl.*\|\s*sh|chmod\s+777'
    max_calls_per_minute: 30

  - name: email-needs-approval
    tool: email.send
    action: require-approval
    reason: outbound email is irreversible
```

Tool names support `*` globs (`email.*`, `*`). Argument patterns are regular expressions matched against the argument's string form, so numbers, booleans and nested JSON values are matched as text too; integral numbers render in plain decimal form (`1000000`, not `1e+06`), so patterns can be written the way the value reads in JSON. Rate limits use a sliding one-minute window per rule and apply to `require-approval` rules as well as `allow` rules, so an agent cannot flood the human reviewers; calls past the limit are denied. Operating notes for rate limits and the audit log are in [`docs/rate-limits-and-audit-log.md`](docs/rate-limits-and-audit-log.md), and rule-writing guidance is in [`docs/policy-authoring.md`](docs/policy-authoring.md).

A complete example covering filesystem, shell, email, and database tools is in [`examples/policy.yaml`](examples/policy.yaml).

## Use as a library

```go
engine, err := policy.LoadFile("examples/policy.yaml")
if err != nil { log.Fatal(err) }

decision := engine.Evaluate(policy.Call{
    Tool:      "shell.exec",
    Arguments: map[string]any{"command": "go test ./..."},
    AgentID:   "agent-1",
})
if decision.Action != policy.Allow {
    // deny, or route require-approval to a human
}
```

Attach an audit log with `engine.WithAudit(auditLog)`; each decision is appended as one JSON line with timestamp, tool, agent, rule, and reason.

## Performance

Measured on the development VM (Go 1.23, 4 CPUs), `go test -bench=.`:

| Path | Latency | Allocations |
|---|---|---|
| Allow decision | ~1.3 µs/op | 120 B, 4 allocs |
| Deny-pattern decision | ~0.8 µs/op | 112 B, 4 allocs |

Policy checks add microseconds, not milliseconds, so they can run on every tool call.

## Tests

```bash
go test ./...
```

Table-driven tests cover allow/deny/require-approval paths, path traversal, dangerous commands, glob matching, rate-limit windows for both allow and require-approval rules, deterministic deny reasons when several patterns hit, non-string argument matching, policy validation errors (including padded rule, tool and argument names), padded tool names in calls, numeric argument patterns, stray CLI arguments, fail-closed default, and the audit log format, append-on-reopen behaviour and file permissions.

## Design decisions

- **Fail closed.** Unknown tools and unmatched calls are denied unless the policy says otherwise.
- **Deny patterns before allow.** A dangerous argument value cannot be rescued by a later permissive rule.
- **Deterministic, no model in the loop.** The same call always gets the same decision, which makes policies reviewable in pull requests and decisions reproducible in audits.
- **Decisions, not execution.** The engine never runs tools; the caller enforces the decision. See [`docs/design.md`](docs/design.md).

## Limitations

- Argument matching is regex over string forms; it does not parse shell syntax, SQL, or paths semantically. Treat it as a guardrail layer, not a sandbox. Run untrusted tools in a real sandbox as well.
- Rate limits are in-memory per process; distributed deployments need a shared limiter.
- Policies are loaded at startup; hot reload is future work.

## License

PolyForm Noncommercial License 1.0.0. Free for personal, research, educational, and other non-commercial use. Commercial use is forbidden without prior written permission. See [LICENSE](LICENSE).

Project document: [docs/agent-tool-call-policy-engine.pdf](docs/agent-tool-call-policy-engine.pdf)
