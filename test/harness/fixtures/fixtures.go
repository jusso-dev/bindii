// Package fixtures holds sanitised benign sessions for the replay actor.
package fixtures

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
)

//go:embed sessions.jsonl
var sessions []byte

// Step is one request in a session.
type Step struct {
	Method string `json:"m"`
	Path   string `json:"p"`
	Body   string `json:"b,omitempty"` // JSON body
	Form   string `json:"f,omitempty"` // form body
	Think  int    `json:"t"`           // milliseconds before this step
}

// Session is one recorded benign session.
type Session struct {
	Name  string `json:"name"`
	Steps []Step `json:"steps"`
}

// Sessions parses the embedded fixtures.
func Sessions() ([]Session, error) {
	var out []Session
	sc := bufio.NewScanner(bytes.NewReader(sessions))
	for n := 1; sc.Scan(); n++ {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var s Session
		if err := json.Unmarshal(sc.Bytes(), &s); err != nil {
			return nil, fmt.Errorf("sessions.jsonl line %d: %w", n, err)
		}
		if s.Name == "" || len(s.Steps) == 0 {
			return nil, fmt.Errorf("sessions.jsonl line %d: a session needs a name and steps", n)
		}
		out = append(out, s)
	}
	return out, sc.Err()
}
