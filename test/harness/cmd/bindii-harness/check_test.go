package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/jusso-dev/bindii/test/harness/report"
)

// recompute overwrites report.json, and must keep what only the run knew.
func TestRecomputeKeepsInspectionCounters(t *testing.T) {
	dir := t.TempDir()
	r := report.Report{Profile: "ci", Mode: "shadow", Duration: "1m0s", InspectedRequests: 5000, InspectionBudgetExceeded: 42}
	b, _ := json.Marshal(r)
	for name, body := range map[string][]byte{"report.json": b, "labels.json": []byte("[]"), "requests.jsonl": nil, "decisions.log": nil} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if code := realMain([]string{"recompute", "--dir", dir}, io.Discard, io.Discard); code != 0 {
		t.Fatalf("exit %d", code)
	}
	b, _ = os.ReadFile(filepath.Join(dir, "report.json"))
	var got report.Report
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.InspectedRequests != 5000 || got.InspectionBudgetExceeded != 42 {
		t.Errorf("after recompute: %d of %d requests overran, was 42 of 5000", got.InspectionBudgetExceeded, got.InspectedRequests)
	}
}

func TestCheckRefusesAnotherProfilesBaseline(t *testing.T) {
	dir := t.TempDir()
	r := report.Report{Profile: "mixed", Mode: "shadow", Recall: 1}
	b, _ := json.Marshal(r)
	base, _ := json.Marshal(report.Baseline{Profile: "ci", Recall: 0.8, Thresholds: report.Thresholds{MinRecall: 0.77}})
	rp, bp := filepath.Join(dir, "r.json"), filepath.Join(dir, "b.json")
	_ = os.WriteFile(rp, b, 0o600)
	_ = os.WriteFile(bp, base, 0o600)
	if code := realMain([]string{"check", "--report", rp, "--baseline", bp}, io.Discard, io.Discard); code == 0 {
		t.Error("a mixed report passed the ci baseline without a word")
	}
}
