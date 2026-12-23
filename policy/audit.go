package policy

import (
	"encoding/json"
	"os"
	"sync"
)

// AuditLog is an append-only JSONL log of decisions. One JSON object
// per line, so it can be tailed, grepped, and shipped to a SIEM.
type AuditLog struct {
	mu  sync.Mutex
	f   *os.File
	enc *json.Encoder
}

// OpenAuditLog opens (creating if needed) the audit log at path.
func OpenAuditLog(path string) (*AuditLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &AuditLog{f: f, enc: json.NewEncoder(f)}, nil
}

// Write appends one decision as a JSON line.
func (a *AuditLog) Write(d Decision) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.enc.Encode(d)
}

// Close closes the underlying file.
func (a *AuditLog) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.f.Close()
}
