package admin

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A full disk or a crash can cut a record short. The next one must not become
// part of it: both would be lost to whoever reads the log.
func TestAuditRecordAfterATornOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte("{\"id\":1,\"op\":\"decision.add\"}\n{\"id\":2,\"op\":\"deci"), 0o600); err != nil {
		t.Fatal(err)
	}
	for id := uint64(3); id < 5; id++ { // also across a restart
		a, err := OpenAudit(path)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := a.Write(AuditRecord{ID: id, Time: time.Now(), Op: "rollout.resume", Result: "ok"}); err != nil {
				t.Fatal(err)
			}
		}
		_ = a.Close()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ids []uint64
	for line := range bytes.Lines(b) {
		var r AuditRecord
		if json.Unmarshal(line, &r) == nil {
			ids = append(ids, r.ID)
		}
	}
	if len(ids) != 5 {
		t.Fatalf("readable records: %v, want 1 and 3, 3, 4, 4\n%s", ids, b)
	}
}
