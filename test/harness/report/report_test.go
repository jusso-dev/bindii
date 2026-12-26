package report

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)

func fixture() ([]ActorInfo, []Req, []Record) {
	actors := []ActorInfo{
		{ID: "bad-1", Type: "probe", Label: "adversarial", IPs: []string{"198.19.128.1"}, Start: t0},
		{ID: "bad-2", Type: "probe", Label: "adversarial", IPs: []string{"198.19.128.2", "198.19.128.3"}, Start: t0},
		{ID: "bad-3", Type: "cadence", Label: "adversarial", IPs: []string{"198.19.128.4"}, Start: t0},
		{ID: "good-1", Type: "browser", Label: "benign", IPs: []string{"198.18.0.1"}, Start: t0},
		{ID: "good-2", Type: "browser", Label: "benign", IPs: []string{"198.18.0.2"}, Start: t0},
	}
	var reqs []Req
	for i := 0; i < 10; i++ {
		at := t0.Add(time.Duration(i) * time.Second)
		reqs = append(reqs,
			Req{Actor: "bad-1", Seq: i + 1, At: at, SrcIP: "198.19.128.1", Status: 422, Latency: time.Millisecond},
			Req{Actor: "bad-2", Seq: i + 1, At: at, SrcIP: "198.19.128.3", Status: 422, Latency: 2 * time.Second, Tarpit: i >= 5},
			Req{Actor: "bad-3", Seq: i + 1, At: at, SrcIP: "198.19.128.4", Status: 200},
			Req{Actor: "good-1", Seq: i + 1, At: at, SrcIP: "198.18.0.1", Status: 200},
			Req{Actor: "good-2", Seq: i + 1, At: at, SrcIP: "198.18.0.2", Status: 200},
		)
	}
	recs := []Record{
		{Time: t0.Add(3500 * time.Millisecond), Kind: "detection", Action: "tarpit", Scenario: "bindii/probe", ClientIP: "198.19.128.1"},
		{Time: t0.Add(5 * time.Second), Kind: "detection", Action: "tarpit", Scenario: "bindii/probe", ClientIP: "198.19.128.3"},
		{Time: t0.Add(6 * time.Second), Kind: "decision", Action: "tarpit", Scenario: "bindii/probe", Scope: "ip", Value: "198.19.128.2"},
		// A log-level match is not a detection.
		{Time: t0.Add(time.Second), Kind: "detection", Action: "log", Scenario: "bindii/cadence", ClientIP: "198.19.128.4"},
		// One false positive on a benign actor.
		{Time: t0.Add(8 * time.Second), Kind: "detection", Action: "challenge", Scenario: "bindii/probe", ClientIP: "198.18.0.2"},
		// Unattributed records are ignored.
		{Time: t0, Kind: "detection", Action: "block", ClientIP: "203.0.113.9"},
	}
	return actors, reqs, recs
}

func TestCompute(t *testing.T) {
	a, q, r := fixture()
	rep := Compute("unit", 1, "shadow", time.Minute, a, q, r)
	if rep.Recall != 0.6667 || rep.AdversarialActors != 3 {
		t.Fatalf("recall %v of %d", rep.Recall, rep.AdversarialActors)
	}
	if rep.FalsePositiveRate != 0.5 || rep.BenignActors != 2 {
		t.Fatalf("fp rate %v", rep.FalsePositiveRate)
	}
	// good-2 flagged at 8s: requests at 8s and 9s are after the detection.
	if rep.BenignRequestFPRate != 0.1 {
		t.Fatalf("benign request fp rate %v", rep.BenignRequestFPRate)
	}
	byID := map[string]ActorResult{}
	for _, x := range rep.Actors {
		byID[x.ID] = x
	}
	if b := byID["bad-1"]; !b.Detected || b.TimeToDetect != 3500*time.Millisecond || b.RequestsToDetect != 4 || b.FirstScenario != "bindii/probe" {
		t.Fatalf("bad-1: %+v", b)
	}
	if b := byID["bad-2"]; b.TimeToDetect != 5*time.Second || b.TarpitHeld != 10*time.Second || b.Retries != 5 {
		t.Fatalf("bad-2: %+v", b)
	}
	if byID["bad-3"].Detected {
		t.Fatal("a log-level match counted as a detection")
	}
	// An intervention the actor saw with no attributed record (a
	// correlation-scoped decision) is still a detection.
	q2 := append([]Req(nil), q...)
	for i := range q2 {
		if q2[i].Actor == "good-1" && q2[i].Seq == 7 {
			q2[i].Challenge = true
		}
	}
	rep2 := Compute("unit", 1, "enforce", time.Minute, a, q2, r)
	for _, x := range rep2.Actors {
		if x.ID == "good-1" && (!x.Detected || !x.ObservedOnly || x.RequestsToDetect != 7) {
			t.Fatalf("observed intervention: %+v", x)
		}
	}
	if rep2.FalsePositiveRate != 1 {
		t.Fatalf("fp rate with an observed challenge %v", rep2.FalsePositiveRate)
	}
	if rep.MedianTimeToDetect != 4.25 {
		t.Fatalf("median ttd %v", rep.MedianTimeToDetect)
	}
	var probe ScenarioStats
	for _, s := range rep.Scenarios {
		if s.Scenario == "bindii/probe" {
			probe = s
		}
	}
	if probe.AdversarialHits != 2 || probe.BenignHits != 1 || probe.Precision != 0.6667 {
		t.Fatalf("precision: %+v", probe)
	}
	// Deterministic: the same inputs give byte-identical reports.
	var b1, b2 bytes.Buffer
	_ = rep.WriteJSON(&b1)
	_ = Compute("unit", 1, "shadow", time.Minute, a, q, r).WriteJSON(&b2)
	if !bytes.Equal(b1.Bytes(), b2.Bytes()) {
		t.Fatal("report not deterministic")
	}
	var md, csv bytes.Buffer
	_ = rep.WriteMarkdown(&md)
	_ = rep.WriteCSV(&csv)
	if !strings.Contains(md.String(), "| Recall (adversarial actors detected) | 66.7% (3 actors) |") || strings.Count(csv.String(), "\n") != 6 {
		t.Fatalf("markdown or csv:\n%s\n%s", md.String(), csv.String())
	}
}

func TestReadRecordsSkipsProcessLog(t *testing.T) {
	in := `{"time":"2026-12-21T03:00:00Z","level":"INFO","msg":"listening"}
not json
{"time":"2026-12-21T03:00:01Z","kind":"detection","action":"tarpit","client_ip":"198.19.128.1","scenario":"s"}
{"time":"2026-12-21T03:00:02Z","kind":"decision","action":"block","scope":"ip","value":"198.19.128.1"}
`
	recs, err := ReadRecords(strings.NewReader(in))
	if err != nil || len(recs) != 2 || recs[0].ClientIP != "198.19.128.1" || recs[1].Value != "198.19.128.1" {
		t.Fatalf("%+v %v", recs, err)
	}
}

func TestCheck(t *testing.T) {
	r := &Report{Recall: 0.85, FalsePositiveRate: 0.02, BenignRequestFPRate: 0.0005}
	b := Baseline{Recall: 0.9, FalsePositiveRate: 0, Thresholds: Thresholds{MinRecall: 0.8, MaxFalsePositiveRate: 0.05,
		MaxBenignRequestFPRate: 0.001, MaxRecallDrop: 0.1, MaxFPRise: 0.05}}
	if fails := Check(r, b); len(fails) != 0 {
		t.Fatalf("within thresholds: %v", fails)
	}
	r.Recall = 0.7
	r.FalsePositiveRate = 0.1
	fails := Check(r, b)
	if len(fails) != 4 {
		t.Fatalf("regressions: %v", fails)
	}
	if fails := Check(&Report{Recall: 0.9, ForcedShadow: 3}, b); len(fails) != 1 || !strings.Contains(fails[0], "rollback") {
		t.Fatalf("enforcement was off: %v", fails)
	}
}

func TestCanaryReplayPopulationAndShadowObserved(t *testing.T) {
	actors := []ActorInfo{
		{ID: "canary-1", Type: "canary_replayer", Label: "adversarial", IPs: []string{"198.19.128.10", "198.19.128.11"}, Start: t0},
		{ID: "canary-2", Type: "canary_replayer", Label: "adversarial", IPs: []string{"198.19.128.12", "198.19.128.13"}, Start: t0},
		{ID: "good", Type: "browser", Label: "benign", IPs: []string{"198.18.0.1"}, Start: t0},
		{ID: "pop-1", Type: PopulationType, Label: "benign", IPs: []string{"198.18.156.1"}, Start: t0},
		{ID: "pop-2", Type: PopulationType, Label: "benign", IPs: []string{"198.18.156.2"}, Start: t0},
	}
	reqs := []Req{
		{Actor: "canary-1", At: t0, SrcIP: "198.19.128.10", Status: 200},
		{Actor: "canary-2", At: t0, SrcIP: "198.19.128.12", Status: 200},
		// A slow, timed-out request in shadow mode is not an intervention.
		{Actor: "good", At: t0, SrcIP: "198.18.0.1", TimedOut: true, Latency: 10 * time.Second},
		{Actor: "good", At: t0.Add(time.Second), SrcIP: "198.18.0.1", Tarpit: true},
	}
	recs := []Record{
		{Time: t0, Kind: "detection", Action: "decoy", Scenario: "bindii/decoy-hit", ClientIP: "198.19.128.10"},
		{Time: t0, Kind: "detection", Action: "decoy", Scenario: "bindii/decoy-hit", ClientIP: "198.19.128.12"},
		// canary-1's replay from its second address is recognised.
		{Time: t0.Add(5 * time.Second), Kind: "decision", Action: "tarpit", Scope: "ip", Value: "198.19.128.11", Reasons: []string{"canary_reuse"}},
		// canary-2's reuse record is on its first address: not the replay.
		{Time: t0.Add(5 * time.Second), Kind: "detection", Action: "tarpit", Scenario: "bindii/canary-reuse", ClientIP: "198.19.128.12"},
		{Time: t0.Add(time.Second), Kind: "detection", Action: "challenge", ClientIP: "198.18.156.2"},
	}
	r := Compute("unit", 1, "shadow", time.Minute, actors, reqs, recs)
	if r.CanaryReplayers != 2 || r.CanaryReplayDetected != 1 {
		t.Fatalf("canary replays: %d of %d", r.CanaryReplayDetected, r.CanaryReplayers)
	}
	if r.PopulationActors != 2 || r.PopulationFlagged != 1 || r.BenignActors != 1 {
		t.Fatalf("population: %d of %d, benign %d", r.PopulationFlagged, r.PopulationActors, r.BenignActors)
	}
	if r.FalsePositiveRate != 0 {
		t.Fatalf("shadow mode counted what the actor saw: %+v", r.Actors)
	}
	if fails := Check(r, Baseline{Types: map[string]int{"canary_replayer": 2}, Thresholds: Thresholds{MinRecall: 0, MaxFalsePositiveRate: 1,
		MaxBenignRequestFPRate: 1, MaxRecallDrop: 1, MaxFPRise: 1, MinCanaryReplayRate: 1, MaxTypeLoss: 0}}); len(fails) != 2 {
		t.Fatalf("canary replay and population gates: %v", fails)
	}
	// In enforce mode a replay stopped by an earlier decision is
	// reported as stopped, not as recognised.
	reqs2 := append(reqs, Req{Actor: "canary-2", At: t0.Add(5 * time.Second), SrcIP: "198.19.128.13", Tarpit: true})
	if r2 := Compute("unit", 1, "enforce", time.Minute, actors, reqs2, recs); r2.CanaryReplayDetected != 1 || r2.CanaryReplayStopped != 1 {
		t.Fatalf("enforce: recognised %d, stopped %d", r2.CanaryReplayDetected, r2.CanaryReplayStopped)
	}
	if r3 := Compute("unit", 1, "shadow", time.Minute, actors, reqs2, recs); r3.CanaryReplayDetected != 1 || r3.CanaryReplayStopped != 0 {
		t.Fatalf("shadow: recognised %d, stopped %d", r3.CanaryReplayDetected, r3.CanaryReplayStopped)
	}
	// A baseline type missing from the run fails the check.
	if fails := Check(r, Baseline{Types: map[string]int{"canary_replayer": 1, "slow_low": 0}, Thresholds: Thresholds{MaxFalsePositiveRate: 1,
		MaxBenignRequestFPRate: 1, MaxRecallDrop: 1, MaxFPRise: 1, MaxPopulationFlagged: 1}}); len(fails) != 1 || !strings.Contains(fails[0], "slow_low: in the baseline but not in the run") {
		t.Fatalf("missing type: %v", fails)
	}
	// Fewer benign actors than the baseline fails the check.
	if fails := Check(r, Baseline{Benign: map[string]int{"browser": 5}, Thresholds: Thresholds{MaxFalsePositiveRate: 1,
		MaxBenignRequestFPRate: 1, MaxRecallDrop: 1, MaxFPRise: 1, MaxPopulationFlagged: 1}}); len(fails) != 1 || !strings.Contains(fails[0], "browser: 1 benign actors, baseline 5") {
		t.Fatalf("benign population: %v", fails)
	}
	// A gain is reported as an improvement.
	if imp := Improvements(r, Baseline{Recall: 0.1, Types: map[string]int{"canary_replayer": 1}}); len(imp) != 2 {
		t.Fatalf("improvements: %v", imp)
	}
	// An adversarial type the baseline does not know fails the check.
	if fails := Check(r, Baseline{Types: map[string]int{"other": 0}, Thresholds: Thresholds{MaxFalsePositiveRate: 1, MaxBenignRequestFPRate: 1,
		MaxRecallDrop: 1, MaxFPRise: 1, MaxPopulationFlagged: 1}}); len(fails) != 2 || !strings.Contains(fails[0], "canary_replayer: not in the baseline") {
		t.Fatalf("unknown type: %v", fails)
	}
	// Per-type loss: one actor lost is tolerated with MaxTypeLoss 1, two
	// are not.
	b := Baseline{Types: map[string]int{"canary_replayer": 3}, Thresholds: Thresholds{MaxFalsePositiveRate: 1, MaxBenignRequestFPRate: 1,
		MaxRecallDrop: 1, MaxFPRise: 1, MaxTypeLoss: 1, MaxPopulationFlagged: 1}}
	if fails := Check(r, b); len(fails) != 0 {
		t.Fatalf("one loss tolerated: %v", fails)
	}
	b.Types["canary_replayer"] = 4
	if fails := Check(r, b); len(fails) != 1 || !strings.Contains(fails[0], "canary_replayer: 2 detected, baseline 4") {
		t.Fatalf("two losses: %v", fails)
	}
}
