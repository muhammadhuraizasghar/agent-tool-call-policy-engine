package main

import (
	"strings"
	"testing"
)

func TestDecodeCallStrict(t *testing.T) {
	call, err := decodeCall(strings.NewReader(
		`{"tool":"fs.read","arguments":{"path":"README.md"}}`))
	if err != nil || call.Tool != "fs.read" {
		t.Fatalf("valid call: %v %+v", err, call)
	}
	for name, body := range map[string]string{
		"typo field drops arguments": `{"tool":"fs.read","arguements":{"path":"/etc/passwd"}}`,
		"trailing object":            `{"tool":"fs.read"} {"tool":"shell.exec"}`,
		"not json":                   `fs.read`,
	} {
		if _, err := decodeCall(strings.NewReader(body)); err == nil {
			t.Errorf("%s: decodeCall succeeded, want error", name)
		}
	}
}
