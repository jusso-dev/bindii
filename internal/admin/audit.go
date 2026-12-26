package admin

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/internal/logging"
)

// AuditRecord is one mutating admin call.
type AuditRecord struct {
	// ID pairs a call's "attempt" record with its outcome record.
	ID     uint64         `json:"id,omitempty"`
	Time   time.Time      `json:"time"`
	Caller string         `json:"caller"` // socket uid, or token over TCP, plus the remote address
	Op     string         `json:"op"`
	Change map[string]any `json:"change"`
	Result string         `json:"result"` // ok, or the error
}

// AuditLog appends JSON lines to a file opened append-only with mode
// 0600. Every record is written with a single write call and synced, so
// records are never interleaved or lost on a crash after the reply.
type AuditLog struct {
	mu   sync.Mutex
	f    *os.File
	torn bool // the file ends within a record
}

// OpenAudit opens (creating) the audit log.
func OpenAudit(path string) (*AuditLog, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- operator configured path
	if err != nil {
		return nil, err
	}
	// An existing file keeps its content but not looser permissions.
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	return &AuditLog{f: f, torn: logging.EndsMidLine(path)}, nil
}

// Write appends a record.
func (a *AuditLog) Write(r AuditRecord) error {
	if a == nil {
		return nil
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.torn {
		b = append([]byte("\n"), b...)
	}
	if n, err := a.f.Write(b); err != nil {
		a.torn = a.torn || n > 0
		return fmt.Errorf("audit log: %w", err)
	}
	a.torn = false
	return a.f.Sync()
}

// Close closes the log.
func (a *AuditLog) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.f.Close()
}
