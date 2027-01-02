package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testPolicy = `
version: 1
default: deny
rules:
  - name: read-safe
    tool: fs.read
    action: allow
    arg_deny_patterns:
      path: '\.\./|/etc/'
    max_calls_per_minute: 3
  - name: shell-allowlist
    tool: shell.exec
    action: allow
    arg_patterns:
      command: '^(ls|go test)\b'
    arg_deny_patterns:
      command: 'rm\s+-rf|sudo'
  - name: shell-rest
    tool: shell.exec
    action: require-approval
    arg_deny_patterns:
      command: 'rm\s+-rf|sudo'
  - name: any-email
    tool: 'email.*'
    action: require-approval
`

func mustParse(t *testing.T, doc string) *Engine {
	t.Helper()
	e, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return e
}

func TestEvaluate(t *testing.T) {
	tests := []struct {
		name string
		call Call
		want Action
		rule string
	}{
		{"read allowed", Call{Tool: "fs.read", Arguments: map[string]any{"path": "README.md"}}, Allow, "read-safe"},
		{"path traversal denied", Call{Tool: "fs.read", Arguments: map[string]any{"path": "../secret"}}, Deny, "read-safe"},
		{"etc denied", Call{Tool: "fs.read", Arguments: map[string]any{"path": "/etc/passwd"}}, Deny, "read-safe"},
		{"allowlisted shell", Call{Tool: "shell.exec", Arguments: map[string]any{"command": "go test ./..."}}, Allow, "shell-allowlist"},
		{"unlisted shell needs approval", Call{Tool: "shell.exec", Arguments: map[string]any{"command": "make deploy"}}, RequireApproval, "shell-rest"},
		{"rm rf denied outright", Call{Tool: "shell.exec", Arguments: map[string]any{"command": "rm -rf /"}}, Deny, "shell-allowlist"},
		{"sudo denied outright", Call{Tool: "shell.exec", Arguments: map[string]any{"command": "sudo ls"}}, Deny, "shell-allowlist"},
		{"glob tool match", Call{Tool: "email.send", Arguments: map[string]any{"to": "a@b.c"}}, RequireApproval, "any-email"},
		{"unknown tool default deny", Call{Tool: "crypto.mine"}, Deny, ""},
		{"missing arg fails pattern", Call{Tool: "shell.exec", Arguments: map[string]any{}}, RequireApproval, "shell-rest"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := mustParse(t, testPolicy)
			d := e.Evaluate(tt.call)
			if d.Action != tt.want || d.Rule != tt.rule {
				t.Errorf("got action=%s rule=%q reason=%q, want action=%s rule=%q",
					d.Action, d.Rule, d.Reason, tt.want, tt.rule)
			}
			if d.Reason == "" {
				t.Error("reason must never be empty")
			}
		})
	}
}

func TestRateLimit(t *testing.T) {
	e := mustParse(t, testPolicy)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	e.now = func() time.Time { return now }
	call := Call{Tool: "fs.read", Arguments: map[string]any{"path": "a.txt"}}
	for i := 0; i < 3; i++ {
		if d := e.Evaluate(call); d.Action != Allow {
			t.Fatalf("call %d: got %s, want allow", i+1, d.Action)
		}
	}
	if d := e.Evaluate(call); d.Action != Deny || !strings.Contains(d.Reason, "rate limit") {
		t.Fatalf("4th call: got %s %q, want rate-limit deny", d.Action, d.Reason)
	}
	now = now.Add(61 * time.Second)
	if d := e.Evaluate(call); d.Action != Allow {
		t.Fatalf("after window: got %s, want allow", d.Action)
	}
}

func TestParseValidation(t *testing.T) {
	tests := []struct{ name, doc string }{
		{"bad action", "rules:\n  - {name: r, tool: t, action: maybe}\n"},
		{"missing name", "rules:\n  - {tool: t, action: allow}\n"},
		{"missing tool", "rules:\n  - {name: r, action: allow}\n"},
		{"duplicate name", "rules:\n  - {name: r, tool: a, action: allow}\n  - {name: r, tool: b, action: deny}\n"},
		{"bad regex", "rules:\n  - {name: r, tool: t, action: allow, arg_patterns: {x: '['}}\n"},
		{"negative rate", "rules:\n  - {name: r, tool: t, action: allow, max_calls_per_minute: -1}\n"},
		{"bad default", "default: maybe\nrules: []\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse([]byte(tt.doc)); err == nil {
				t.Error("expected error, got nil")
			}
		})
	}
}

func TestDefaultIsDeny(t *testing.T) {
	e := mustParse(t, "rules: []\n")
	if d := e.Evaluate(Call{Tool: "anything"}); d.Action != Deny {
		t.Errorf("empty policy must fail closed, got %s", d.Action)
	}
}

func TestAuditLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	audit, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	e := mustParse(t, testPolicy).WithAudit(audit)
	e.Evaluate(Call{Tool: "fs.read", Arguments: map[string]any{"path": "x"}, AgentID: "a1"})
	e.Evaluate(Call{Tool: "shell.exec", Arguments: map[string]any{"command": "rm -rf /"}})
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 audit lines, got %d: %s", len(lines), data)
	}
	if !strings.Contains(lines[0], `"action":"allow"`) || !strings.Contains(lines[1], `"action":"deny"`) {
		t.Errorf("unexpected audit content: %s", data)
	}
}

func TestToolMatches(t *testing.T) {
	tests := []struct {
		pattern, tool string
		want          bool
	}{
		{"*", "anything", true},
		{"fs.read", "fs.read", true},
		{"fs.read", "fs.write", false},
		{"fs.*", "fs.read", true},
		{"fs.*", "db.read", false},
		{"*.send", "email.send", true},
		{"*.send", "email.receive", false},
	}
	for _, tt := range tests {
		if got := toolMatches(tt.pattern, tt.tool); got != tt.want {
			t.Errorf("toolMatches(%q, %q) = %v, want %v", tt.pattern, tt.tool, got, tt.want)
		}
	}
}

func BenchmarkEvaluateAllow(b *testing.B) {
	e, err := Parse([]byte(testPolicy))
	if err != nil {
		b.Fatal(err)
	}
	call := Call{Tool: "fs.read", Arguments: map[string]any{"path": "README.md"}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.Evaluate(call)
	}
}

func BenchmarkEvaluateDenyPattern(b *testing.B) {
	e, err := Parse([]byte(testPolicy))
	if err != nil {
		b.Fatal(err)
	}
	call := Call{Tool: "shell.exec", Arguments: map[string]any{"command": "rm -rf /"}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.Evaluate(call)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	// A misspelled safety field must be an error, not a silently
	// dropped deny pattern.
	typos := []string{
		"version: 1\ndefault: deny\nrules:\n  - name: r\n    tool: shell.exec\n    action: allow\n    arg_deny_pattern:\n      command: 'rm -rf'\n",
		"version: 1\ndefaults: deny\nrules: []\n",
		"version: 1\ndefault: deny\nrules:\n  - name: r\n    tool: fs.read\n    action: allow\n    max_call_per_minute: 5\n",
	}
	for _, doc := range typos {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("Parse accepted unknown field in:\n%s", doc)
		}
	}
}

func TestParseRejectsSecondDocument(t *testing.T) {
	doc := "version: 1\ndefault: deny\nrules: []\n---\nversion: 1\ndefault: allow\nrules: []\n"
	if _, err := Parse([]byte(doc)); err == nil {
		t.Fatal("Parse accepted a second YAML document")
	}
}

func TestDenyReasonIsDeterministic(t *testing.T) {
	// Two deny patterns hit the same call; the reported argument must
	// not depend on Go map iteration order.
	e := mustParse(t, `
version: 1
default: deny
rules:
  - name: shell
    tool: shell.exec
    action: allow
    arg_deny_patterns:
      command: 'rm\s+-rf'
      cwd: '^/etc'
      shell: 'sudo'
`)
	call := Call{Tool: "shell.exec", Arguments: map[string]any{
		"command": "rm -rf /", "cwd": "/etc", "shell": "sudo bash",
	}}
	first := e.Evaluate(call)
	if first.Action != Deny || !strings.Contains(first.Reason, `"command"`) {
		t.Fatalf("want deny naming alphabetically first argument, got %s %q",
			first.Action, first.Reason)
	}
	for i := 0; i < 50; i++ {
		if d := e.Evaluate(call); d.Reason != first.Reason {
			t.Fatalf("evaluation %d: reason changed to %q", i, d.Reason)
		}
	}
}

func TestRateLimitAppliesToRequireApproval(t *testing.T) {
	// A limit on a require-approval rule protects the reviewers'
	// queue; it must not be silently ignored.
	e := mustParse(t, `
version: 1
default: deny
rules:
  - name: email-approval
    tool: email.send
    action: require-approval
    max_calls_per_minute: 2
`)
	now := time.Date(2026, 12, 30, 23, 0, 0, 0, time.UTC)
	e.now = func() time.Time { return now }
	call := Call{Tool: "email.send", Arguments: map[string]any{"to": "a@b.c"}}
	for i := 0; i < 2; i++ {
		if d := e.Evaluate(call); d.Action != RequireApproval {
			t.Fatalf("call %d: got %s, want require-approval", i+1, d.Action)
		}
	}
	if d := e.Evaluate(call); d.Action != Deny || !strings.Contains(d.Reason, "rate limit") {
		t.Fatalf("3rd call: got %s %q, want rate-limit deny", d.Action, d.Reason)
	}
	now = now.Add(61 * time.Second)
	if d := e.Evaluate(call); d.Action != RequireApproval {
		t.Fatalf("after window: got %s, want require-approval", d.Action)
	}
}

func TestEvaluateNonStringArguments(t *testing.T) {
	// Arguments arrive as decoded JSON, so numbers, booleans and
	// nested values reach the pattern matcher in string form.
	e := mustParse(t, `
version: 1
default: deny
rules:
  - name: small-transfer
    tool: payments.transfer
    action: allow
    arg_patterns:
      amount: '^\d{1,3}$'
      confirmed: '^true$'
    arg_deny_patterns:
      note: 'urgent'
  - name: transfer-rest
    tool: payments.transfer
    action: require-approval
`)
	small := Call{Tool: "payments.transfer", Arguments: map[string]any{
		"amount": float64(250), "confirmed": true, "note": "rent",
	}}
	if d := e.Evaluate(small); d.Action != Allow {
		t.Errorf("small confirmed transfer: got %s %q, want allow", d.Action, d.Reason)
	}
	large := Call{Tool: "payments.transfer", Arguments: map[string]any{
		"amount": float64(5000), "confirmed": true, "note": "rent",
	}}
	if d := e.Evaluate(large); d.Action != RequireApproval {
		t.Errorf("large transfer: got %s, want require-approval", d.Action)
	}
	urgent := Call{Tool: "payments.transfer", Arguments: map[string]any{
		"amount": float64(10), "confirmed": true,
		"note": map[string]any{"text": "urgent please"},
	}}
	if d := e.Evaluate(urgent); d.Action != Deny {
		t.Errorf("deny pattern inside nested value: got %s, want deny", d.Action)
	}
}

func TestToolMatchesMiddleGlob(t *testing.T) {
	tests := []struct {
		pattern, tool string
		want          bool
	}{
		{"fs.*.read", "fs.docs.read", true},
		{"fs.*.read", "fs.docs.write", false},
		{"fs.*.read", "db.docs.read", false},
		{"*.*", "email.send", true},
		{"a*a", "a", false}, // each literal part must consume input
		{"a*a", "aba", true},
	}
	for _, tt := range tests {
		if got := toolMatches(tt.pattern, tt.tool); got != tt.want {
			t.Errorf("toolMatches(%q, %q) = %v, want %v",
				tt.pattern, tt.tool, got, tt.want)
		}
	}
}

func TestAuditLogAppendsAcrossReopen(t *testing.T) {
	// Restarting the service must extend the audit history, never
	// truncate it.
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	for i := 0; i < 2; i++ {
		audit, err := OpenAuditLog(path)
		if err != nil {
			t.Fatal(err)
		}
		e := mustParse(t, testPolicy).WithAudit(audit)
		e.Evaluate(Call{Tool: "fs.read", Arguments: map[string]any{"path": "x"}})
		if err := audit.Close(); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(string(data)), "\n"); len(lines) != 2 {
		t.Fatalf("want 2 audit lines after reopen, got %d: %s", len(lines), data)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("audit log permissions = %o, want 600", perm)
	}
}

func TestEvaluateBlankToolIsDenied(t *testing.T) {
	// Even a wildcard allow rule plus default allow must not approve a
	// call that names no tool.
	e := mustParse(t, "version: 1\ndefault: allow\nrules:\n  - name: all\n    tool: '*'\n    action: allow\n")
	for _, tool := range []string{"", "   "} {
		d := e.Evaluate(Call{Tool: tool})
		if d.Action != Deny {
			t.Errorf("tool %q: got %s, want deny", tool, d.Action)
		}
	}
}

func TestParseRejectsUnsupportedVersionAndPaddedFields(t *testing.T) {
	for name, doc := range map[string]string{
		"future version":   "version: 2\ndefault: deny\n",
		"negative version": "version: -1\ndefault: deny\n",
		"padded tool":      "version: 1\nrules:\n  - name: r\n    tool: ' fs.read'\n    action: allow\n",
		"padded name":      "version: 1\nrules:\n  - name: ' r'\n    tool: fs.read\n    action: allow\n",
		"blank tool":       "version: 1\nrules:\n  - name: r\n    tool: '  '\n    action: allow\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: Parse succeeded, want error", name)
		}
	}
}

func TestParseRejectsEmptyArgumentPatterns(t *testing.T) {
	for name, doc := range map[string]string{
		"empty allow pattern": "version: 1\nrules:\n  - name: r\n    tool: fs.read\n    action: allow\n    arg_patterns:\n      path: ''\n",
		"empty deny pattern":  "version: 1\nrules:\n  - name: r\n    tool: fs.read\n    action: allow\n    arg_deny_patterns:\n      path: ''\n",
		"blank argument name": "version: 1\nrules:\n  - name: r\n    tool: fs.read\n    action: allow\n    arg_patterns:\n      ' ': '^/tmp/'\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: Parse succeeded, want error", name)
		}
	}
}

func TestAuditLogTightensExistingFilePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	log, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("permissions = %o, want 600", perm)
	}
}

func TestParseRejectsPaddedArgumentNames(t *testing.T) {
	for name, doc := range map[string]string{
		"arg_patterns": `
version: 1
rules:
  - name: r
    tool: fs.read
    action: allow
    arg_patterns:
      " path": '^docs/'
`,
		"arg_deny_patterns": `
version: 1
rules:
  - name: r
    tool: fs.read
    action: allow
    arg_deny_patterns:
      "path ": '/etc/'
`,
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: Parse succeeded, want error for padded argument name", name)
		}
	}
}

func TestEvaluatePaddedToolIsDenied(t *testing.T) {
	e := mustParse(t, "version: 1\ndefault: allow\nrules:\n  - name: any\n    tool: '*'\n    action: allow\n")
	for _, tool := range []string{" fs.read", "fs.read ", "\tfs.read"} {
		d := e.Evaluate(Call{Tool: tool, Arguments: map[string]any{"path": "README.md"}})
		if d.Action != Deny {
			t.Errorf("tool %q: got %s, want deny", tool, d.Action)
		}
	}
}

func TestEvaluateNumericArgumentPatterns(t *testing.T) {
	e := mustParse(t, `
version: 1
default: deny
rules:
  - name: big-transfer
    tool: payment.send
    action: require-approval
    arg_patterns:
      amount: '^1000000$'
`)
	d := e.Evaluate(Call{Tool: "payment.send", Arguments: map[string]any{"amount": float64(1000000)}})
	if d.Action != RequireApproval || d.Rule != "big-transfer" {
		t.Fatalf("got %+v, want require-approval from big-transfer", d)
	}
	d = e.Evaluate(Call{Tool: "payment.send", Arguments: map[string]any{"amount": float64(999999)}})
	if d.Action != Deny {
		t.Fatalf("got %+v, want deny for a different amount", d)
	}
}
