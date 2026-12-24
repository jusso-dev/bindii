package observe

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
	"unicode/utf8"
)

// No field a client controls may start another record or break a format.
func FuzzDecisionRecordIsOneLine(f *testing.F) {
	f.Add("/a", "curl/8", "scenario", "reason")
	f.Add("/\n{\"action\":\"allow\"}", "a|b\\c=d\x1b[2J", "x\r\ny", "\xff\u2028")
	f.Fuzz(func(t *testing.T, path, ua, scenario, reason string) {
		e := DecisionEvent{Time: time.Unix(1_800_000_000, 0), Kind: "detection", Action: "block", Outcome: "enforced", Path: path, UserAgent: ua,
			Scenario: scenario, Method: path, JA4: ua, Reasons: []string{reason}, ClientIP: "203.0.113.1"}
		for _, format := range []string{"json", "ecs", "cef"} {
			line := bytes.TrimSuffix(FormatDecision(format, e, "1.0"), []byte("\n"))
			if bytes.ContainsAny(line, "\n\r\x00\x1b") || !utf8.Valid(line) {
				t.Fatalf("%s: raw control characters: %q", format, line)
			}
			if format == "cef" {
				continue
			}
			var v map[string]any
			if err := json.Unmarshal(line, &v); err != nil {
				t.Fatalf("%s: %v: %q", format, err, line)
			}
		}
	})
}
