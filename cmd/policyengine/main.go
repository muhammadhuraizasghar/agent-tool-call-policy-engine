// Command policyengine evaluates agent tool calls against a YAML policy.
//
// Usage:
//
//	policyengine eval  -policy examples/policy.yaml -call '{"tool":"shell.exec","arguments":{"command":"rm -rf /"}}'
//	policyengine demo  -policy examples/policy.yaml
//	policyengine serve -policy examples/policy.yaml -addr :8080 -audit decisions.jsonl
//
// Exit codes for eval: 0 allow, 2 deny, 3 require-approval, 1 error.
// That makes it usable as a gate in shell scripts and CI.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/muhammadhuraizasghar/agent-tool-call-policy-engine/policy"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	var err error
	switch os.Args[1] {
	case "eval":
		err = runEval(os.Args[2:])
	case "demo":
		err = runDemo(os.Args[2:])
	case "serve":
		err = runServe(os.Args[2:])
	default:
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: policyengine <eval|demo|serve> [flags]")
}

func loadEngine(policyPath, auditPath string) (*policy.Engine, error) {
	engine, err := policy.LoadFile(policyPath)
	if err != nil {
		return nil, err
	}
	if auditPath != "" {
		audit, err := policy.OpenAuditLog(auditPath)
		if err != nil {
			return nil, err
		}
		engine.WithAudit(audit)
	}
	return engine, nil
}

func runEval(args []string) error {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	policyPath := fs.String("policy", "examples/policy.yaml", "policy YAML file")
	callJSON := fs.String("call", "", `tool call JSON, e.g. {"tool":"fs.read","arguments":{"path":"README.md"}}`)
	auditPath := fs.String("audit", "", "optional JSONL audit log path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		// A stray positional argument usually means a flag was mistyped
		// or placed after it; ignoring it would run with defaults the
		// operator never asked for.
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if *callJSON == "" {
		return fmt.Errorf("-call is required")
	}
	engine, err := loadEngine(*policyPath, *auditPath)
	if err != nil {
		return err
	}
	call, err := decodeCall(bytes.NewReader([]byte(*callJSON)))
	if err != nil {
		return fmt.Errorf("parse -call: %w", err)
	}
	d := engine.Evaluate(call)
	out, _ := json.MarshalIndent(d, "", "  ")
	fmt.Println(string(out))
	switch d.Action {
	case policy.Allow:
		os.Exit(0)
	case policy.RequireApproval:
		os.Exit(3)
	default:
		os.Exit(2)
	}
	return nil
}

// decodeCall strictly decodes one tool call: unknown fields (a typo'd
// "arguements" would silently drop every argument, including the ones
// deny patterns inspect) and trailing data after the JSON object are
// errors, not silently ignored.
func decodeCall(r interface{ Read([]byte) (int, error) }) (policy.Call, error) {
	var call policy.Call
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&call); err != nil {
		return call, err
	}
	if dec.More() {
		return call, fmt.Errorf("trailing data after JSON object")
	}
	return call, nil
}

func runDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	policyPath := fs.String("policy", "examples/policy.yaml", "policy YAML file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		// A stray positional argument usually means a flag was mistyped
		// or placed after it; ignoring it would run with defaults the
		// operator never asked for.
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	engine, err := loadEngine(*policyPath, "")
	if err != nil {
		return err
	}
	calls := []policy.Call{
		{Tool: "fs.read", Arguments: map[string]any{"path": "README.md"}, AgentID: "demo"},
		{Tool: "fs.read", Arguments: map[string]any{"path": "../../etc/passwd"}, AgentID: "demo"},
		{Tool: "shell.exec", Arguments: map[string]any{"command": "rm -rf /"}, AgentID: "demo"},
		{Tool: "shell.exec", Arguments: map[string]any{"command": "go test ./..."}, AgentID: "demo"},
		{Tool: "email.send", Arguments: map[string]any{"to": "team@example.com"}, AgentID: "demo"},
		{Tool: "db.query", Arguments: map[string]any{"sql": "DROP TABLE users"}, AgentID: "demo"},
	}
	for _, call := range calls {
		d := engine.Evaluate(call)
		fmt.Printf("%-12s %-18s rule=%-22s %s\n", call.Tool, d.Action, d.Rule, d.Reason)
	}
	return nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	policyPath := fs.String("policy", "examples/policy.yaml", "policy YAML file")
	addr := fs.String("addr", ":8080", "listen address")
	auditPath := fs.String("audit", "decisions.jsonl", "JSONL audit log path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		// A stray positional argument usually means a flag was mistyped
		// or placed after it; ignoring it would run with defaults the
		// operator never asked for.
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	engine, err := loadEngine(*policyPath, *auditPath)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("POST /evaluate", func(w http.ResponseWriter, r *http.Request) {
		call, err := decodeCall(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			http.Error(w, `{"error":"invalid JSON body"}`, http.StatusBadRequest)
			return
		}
		if call.Tool == "" {
			http.Error(w, `{"error":"tool is required"}`, http.StatusBadRequest)
			return
		}
		d := engine.Evaluate(call)
		w.Header().Set("Content-Type", "application/json")
		if d.Action == policy.Deny {
			w.WriteHeader(http.StatusForbidden)
		}
		_ = json.NewEncoder(w).Encode(d)
	})
	fmt.Fprintf(os.Stderr, "policyengine listening on %s (policy %s, audit %s)\n", *addr, *policyPath, *auditPath)
	return http.ListenAndServe(*addr, mux)
}
