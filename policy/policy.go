// Package policy evaluates LLM agent tool calls against declarative
// safety, permission, and rate-limit policies before execution.
//
// An Engine is safe for concurrent use. Evaluation is deterministic:
// rules are checked in file order, the first matching rule decides,
// and every decision can be written to an append-only JSONL audit log.
package policy

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Action is the decision outcome for a tool call.
type Action string

const (
	Allow           Action = "allow"
	Deny            Action = "deny"
	RequireApproval Action = "require-approval"
)

// Rule is one declarative policy rule. Empty match fields match anything.
type Rule struct {
	Name string `yaml:"name"`
	// Tool is an exact tool name, a glob with * wildcards, or "*".
	Tool string `yaml:"tool"`
	// Action taken when the rule matches.
	Action Action `yaml:"action"`
	// Reason is returned with the decision and written to the audit log.
	Reason string `yaml:"reason"`
	// ArgPatterns maps argument names to regular expressions the
	// argument's string form must match for the rule to apply.
	ArgPatterns map[string]string `yaml:"arg_patterns"`
	// ArgDenyPatterns maps argument names to regular expressions that,
	// when matched, make the rule apply as a deny regardless of Action.
	// Use it for dangerous argument values such as "rm -rf" or "..".
	ArgDenyPatterns map[string]string `yaml:"arg_deny_patterns"`
	// MaxCallsPerMinute, when > 0, rate-limits matching allow and
	// require-approval decisions; calls past the limit are denied.
	// It has no effect on deny rules, which already refuse the call.
	MaxCallsPerMinute int `yaml:"max_calls_per_minute"`

	argRes     map[string]*regexp.Regexp
	argDenyRes map[string]*regexp.Regexp
}

// File is the on-disk policy document.
type File struct {
	Version int    `yaml:"version"`
	Default Action `yaml:"default"`
	Rules   []Rule `yaml:"rules"`
}

// Call is one proposed tool invocation from an agent.
type Call struct {
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
	AgentID   string         `json:"agent_id,omitempty"`
}

// Decision is the engine's verdict for a Call.
type Decision struct {
	Action    Action    `json:"action"`
	Rule      string    `json:"rule,omitempty"`
	Reason    string    `json:"reason"`
	Tool      string    `json:"tool"`
	AgentID   string    `json:"agent_id,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// Engine evaluates calls against a loaded policy.
type Engine struct {
	file  File
	audit *AuditLog
	now   func() time.Time

	mu      sync.Mutex
	windows map[string][]time.Time // rule name -> recent allowed call times
}

// LoadFile reads and validates a YAML policy file.
func LoadFile(path string) (*Engine, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse validates a YAML policy document and returns an Engine.
func Parse(data []byte) (*Engine, error) {
	var f File
	// Strict decoding: an unknown field is almost always a typo, and a
	// typo in a safety field (arg_deny_pattern for arg_deny_patterns)
	// must fail loudly instead of silently dropping the protection.
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && err != io.EOF {
		// io.EOF means an empty or comment-only file: keep the old
		// behaviour of an empty policy, which defaults to deny below.
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	// A second YAML document would be silently ignored by a single
	// Decode; reject it so no rules hide in an unread document.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("parse policy: multiple YAML documents are not allowed")
		}
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	// Only version 1 semantics are implemented; a future version must
	// fail loudly instead of being evaluated with v1 rules. Version 0
	// means the field was omitted (empty-file behaviour above).
	if f.Version != 0 && f.Version != 1 {
		return nil, fmt.Errorf("unsupported policy version %d (want 1)", f.Version)
	}
	if f.Default == "" {
		f.Default = Deny // fail closed
	}
	if err := validAction(f.Default); err != nil {
		return nil, fmt.Errorf("default: %w", err)
	}
	seen := map[string]bool{}
	for i := range f.Rules {
		r := &f.Rules[i]
		if strings.TrimSpace(r.Name) == "" {
			return nil, fmt.Errorf("rule %d: name is required", i)
		}
		if r.Name != strings.TrimSpace(r.Name) {
			return nil, fmt.Errorf("rule %q: name must not have surrounding whitespace", r.Name)
		}
		if seen[r.Name] {
			return nil, fmt.Errorf("rule %q: duplicate name", r.Name)
		}
		seen[r.Name] = true
		if strings.TrimSpace(r.Tool) == "" {
			return nil, fmt.Errorf("rule %q: tool is required", r.Name)
		}
		// " fs.read" would load fine and then never match, silently
		// disabling the rule; reject it at load time instead.
		if r.Tool != strings.TrimSpace(r.Tool) {
			return nil, fmt.Errorf("rule %q: tool must not have surrounding whitespace", r.Name)
		}
		if err := validAction(r.Action); err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.Name, err)
		}
		if r.MaxCallsPerMinute < 0 {
			return nil, fmt.Errorf("rule %q: max_calls_per_minute must be >= 0", r.Name)
		}
		var err error
		if r.argRes, err = compileAll(r.ArgPatterns); err != nil {
			return nil, fmt.Errorf("rule %q arg_patterns: %w", r.Name, err)
		}
		if r.argDenyRes, err = compileAll(r.ArgDenyPatterns); err != nil {
			return nil, fmt.Errorf("rule %q arg_deny_patterns: %w", r.Name, err)
		}
	}
	return &Engine{file: f, now: time.Now, windows: map[string][]time.Time{}}, nil
}

// WithAudit attaches a JSONL audit log; every decision is appended.
func (e *Engine) WithAudit(a *AuditLog) *Engine {
	e.audit = a
	return e
}

func validAction(a Action) error {
	switch a {
	case Allow, Deny, RequireApproval:
		return nil
	}
	return fmt.Errorf("invalid action %q (want allow, deny, or require-approval)", a)
}

func compileAll(patterns map[string]string) (map[string]*regexp.Regexp, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	out := make(map[string]*regexp.Regexp, len(patterns))
	for arg, pattern := range patterns {
		// An empty pattern compiles and matches every value: in
		// arg_patterns it turns a gated allow into an ungated one,
		// and in arg_deny_patterns it denies every call carrying the
		// argument. Both are config typos, not intent.
		if strings.TrimSpace(arg) == "" {
			return nil, fmt.Errorf("argument name must not be blank")
		}
		// " path" never equals the call's "path" argument, so a padded
		// name silently disables the pattern it was meant to enforce.
		if arg != strings.TrimSpace(arg) {
			return nil, fmt.Errorf("argument %q: name must not have surrounding whitespace", arg)
		}
		if pattern == "" {
			return nil, fmt.Errorf("argument %q: pattern must not be empty", arg)
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("argument %q: %w", arg, err)
		}
		out[arg] = re
	}
	return out, nil
}

// Evaluate decides whether call may execute. It never executes anything.
func (e *Engine) Evaluate(call Call) Decision {
	now := e.now().UTC()
	d := Decision{Tool: call.Tool, AgentID: call.AgentID, Timestamp: now}

	// A blank tool name is a malformed call, not a wildcard match: a
	// "*" allow rule (or a default allow) would otherwise approve a
	// call that names no tool at all. The HTTP handler checks this,
	// but library and CLI callers bypassed that guard.
	if strings.TrimSpace(call.Tool) == "" {
		d.Action = Deny
		d.Reason = "tool name is required"
		e.record(d)
		return d
	}
	// A padded name (" fs.read") matches no exact rule, so it falls
	// through to a wildcard allow or the default instead of the rule
	// written for that tool. Treat it as malformed, like a blank name.
	if call.Tool != strings.TrimSpace(call.Tool) {
		d.Action = Deny
		d.Reason = "tool name must not have surrounding whitespace"
		e.record(d)
		return d
	}

	matched := false
	for i := range e.file.Rules {
		r := &e.file.Rules[i]
		if !toolMatches(r.Tool, call.Tool) {
			continue
		}
		// Dangerous argument values deny immediately, before allow rules.
		if arg, pattern, hit := matchAny(r.argDenyRes, call.Arguments); hit {
			d.Action, d.Rule = Deny, r.Name
			d.Reason = fmt.Sprintf("argument %q matches deny pattern %q", arg, pattern)
			e.record(d)
			return d
		}
		if !matchAll(r.argRes, call.Arguments) {
			continue
		}
		matched = true
		d.Action, d.Rule, d.Reason = r.Action, r.Name, r.Reason
		if d.Reason == "" {
			d.Reason = fmt.Sprintf("matched rule %q", r.Name)
		}
		// Rate limits guard approval queues as well as execution: an
		// agent spamming require-approval calls can flood the human
		// reviewers even though nothing runs unattended.
		if r.Action != Deny && r.MaxCallsPerMinute > 0 && !e.takeToken(r, now) {
			d.Action = Deny
			d.Reason = fmt.Sprintf("rate limit exceeded: %d calls/minute for rule %q", r.MaxCallsPerMinute, r.Name)
		}
		break
	}
	if !matched {
		d.Action = e.file.Default
		d.Reason = fmt.Sprintf("no rule matched; default action %q applies", e.file.Default)
	}
	e.record(d)
	return d
}

// takeToken records an allowed call in the rule's sliding 1-minute
// window and reports whether it fits within the limit.
func (e *Engine) takeToken(r *Rule, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	cutoff := now.Add(-time.Minute)
	kept := e.windows[r.Name][:0]
	for _, t := range e.windows[r.Name] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= r.MaxCallsPerMinute {
		e.windows[r.Name] = kept
		return false
	}
	e.windows[r.Name] = append(kept, now)
	return true
}

func (e *Engine) record(d Decision) {
	if e.audit != nil {
		// Audit failures must not change the decision; the caller can
		// monitor the log file. Errors are intentionally swallowed here
		// and surfaced by AuditLog.Write for direct users.
		_ = e.audit.Write(d)
	}
}

// toolMatches supports exact names and * globs, e.g. "fs.*" or "*".
func toolMatches(pattern, tool string) bool {
	if pattern == "*" || pattern == tool {
		return true
	}
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return false
	}
	rest := tool
	for i, part := range parts {
		if part == "" {
			continue
		}
		idx := strings.Index(rest, part)
		if idx < 0 || (i == 0 && idx != 0) {
			return false
		}
		rest = rest[idx+len(part):]
	}
	last := parts[len(parts)-1]
	return last == "" || strings.HasSuffix(tool, last)
}

func argString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	case float64:
		// JSON numbers decode as float64, and %v renders 1000000 as
		// 1e+06, so a pattern written as ^1000000$ never matches the
		// value the policy author meant. Render integral values plainly.
		if t == math.Trunc(t) && math.Abs(t) < 1e15 {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprintf("%v", t)
	}
}

func matchAll(res map[string]*regexp.Regexp, args map[string]any) bool {
	for arg, re := range res {
		v, ok := args[arg]
		if !ok || !re.MatchString(argString(v)) {
			return false
		}
	}
	return true
}

func matchAny(res map[string]*regexp.Regexp, args map[string]any) (string, string, bool) {
	// Sorted argument names: when several deny patterns hit, the one
	// reported in the reason and audit log must be the same on every
	// evaluation. Map iteration order would make identical calls
	// produce different reasons run to run.
	names := make([]string, 0, len(res))
	for arg := range res {
		names = append(names, arg)
	}
	sort.Strings(names)
	for _, arg := range names {
		re := res[arg]
		if v, ok := args[arg]; ok && re.MatchString(argString(v)) {
			return arg, re.String(), true
		}
	}
	return "", "", false
}
