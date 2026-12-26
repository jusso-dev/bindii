// Package report joins harness ground truth with Bindii's decision log
// and computes detection quality: recall, time to detect, false-positive
// rates, per-scenario precision and tarpit cost.
package report

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"time"
)

// ActorInfo is one actor's ground truth.
type ActorInfo struct {
	ID    string    `json:"id"`
	Type  string    `json:"type"`
	Label string    `json:"label"` // benign | adversarial
	IPs   []string  `json:"ips"`
	Start time.Time `json:"start"`
}

// Req is one request an actor sent (from the harness recorder).
type Req struct {
	Actor     string        `json:"actor"`
	Seq       int           `json:"seq"`
	At        time.Time     `json:"at"`
	SrcIP     string        `json:"src_ip"`
	Status    int           `json:"status"`
	Latency   time.Duration `json:"latency_ns"`
	Blocked   bool          `json:"blocked"`
	Tarpit    bool          `json:"tarpit"`
	Challenge bool          `json:"challenge"`
	TimedOut  bool          `json:"timed_out"`
}

// Record is one Bindii decision log record (json format) that matters
// here.
type Record struct {
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"` // detection | decision
	Action   string    `json:"action"`
	Outcome  string    `json:"outcome"`
	Shadow   bool      `json:"shadow"`
	Scenario string    `json:"scenario"`
	Origin   string    `json:"origin"`
	ClientIP string    `json:"client_ip"`
	Scope    string    `json:"scope"`
	Value    string    `json:"value"`
	Reasons  []string  `json:"reasons"`
}

// CanaryReuse reports a record of a canary credential presented again.
func (r Record) CanaryReuse() bool {
	if r.Scenario == "bindii/canary-reuse" {
		return true
	}
	for _, x := range r.Reasons {
		if x == "canary_reuse" {
			return true
		}
	}
	return false
}

// ReadRecords parses a JSON-lines decision log, skipping lines that are
// not records (the process log may share the stream).
func ReadRecords(r io.Reader) ([]Record, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var out []Record
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 || line[0] != '{' || !strings.Contains(string(line), `"kind"`) {
			continue
		}
		var rec Record
		if json.Unmarshal(line, &rec) == nil && (rec.Kind == "detection" || rec.Kind == "decision") {
			out = append(out, rec)
		}
	}
	return out, sc.Err()
}

// actionRank orders actions; challenge and above count as detection.
func actionRank(a string) int {
	switch a {
	case "challenge":
		return 2
	case "tarpit", "decoy":
		return 3
	case "block":
		return 4
	case "log":
		return 1
	}
	return 0
}

// Detected reports whether a record is an intended action at or above
// challenge (shadow or enforced: the issue measures intended actions).
func (r Record) Detected() bool { return actionRank(r.Action) >= 2 }

// ActorResult is the outcome for one actor.
type ActorResult struct {
	ID            string `json:"id"`
	Type          string `json:"type"`
	Label         string `json:"label"`
	Requests      int    `json:"requests"`
	Detected      bool   `json:"detected"`
	FirstScenario string `json:"first_scenario,omitempty"`
	// ObservedOnly: detected from an intervention the actor saw, with no
	// decision log record attributed to its addresses.
	ObservedOnly     bool          `json:"observed_only,omitempty"`
	TimeToDetect     time.Duration `json:"time_to_detect_ns,omitempty"`
	RequestsToDetect int           `json:"requests_to_detect,omitempty"`
	// CanaryReplayDetected: a canary replayer whose replay (from its
	// second address) produced a canary reuse record.
	CanaryReplayDetected bool `json:"canary_replay_detected,omitempty"`
	// CanaryReplayStopped: outside shadow mode, the replay was stopped
	// (challenged, blocked or tarpitted). Bindii checks stored decisions
	// before canaries, so a replay from a client its decoy fetch already
	// flagged is stopped without a reuse record; this is not evidence of
	// canary recognition.
	CanaryReplayStopped bool          `json:"canary_replay_stopped,omitempty"`
	FlaggedRequests     int           `json:"flagged_requests"` // requests answered after the first detection (enforced) or flagged
	TarpitHeld          time.Duration `json:"tarpit_held_ns"`
	Retries             int           `json:"retries_after_detect"`
	Scenarios           []string      `json:"scenarios,omitempty"`
}

// TypeStats aggregates one actor type.
type TypeStats struct {
	Type         string  `json:"type"`
	Label        string  `json:"label"`
	Actors       int     `json:"actors"`
	Detected     int     `json:"detected"`
	Rate         float64 `json:"rate"` // recall for adversarial types, false-positive rate for benign types
	Requests     int     `json:"requests"`
	MedianTTD    float64 `json:"median_time_to_detect_s,omitempty"`
	MedianReqTTD float64 `json:"median_requests_to_detect,omitempty"`
}

// ScenarioStats is precision per scenario.
type ScenarioStats struct {
	Scenario        string  `json:"scenario"`
	AdversarialHits int     `json:"adversarial_actors"`
	BenignHits      int     `json:"benign_actors"`
	Precision       float64 `json:"precision"`
}

// Report is the full result.
type Report struct {
	Profile                string  `json:"profile"`
	Seed                   uint64  `json:"seed"`
	Mode                   string  `json:"mode"`
	Duration               string  `json:"duration"`
	AdversarialActors      int     `json:"adversarial_actors"`
	BenignActors           int     `json:"benign_actors"`
	Recall                 float64 `json:"recall"`
	FalsePositiveRate      float64 `json:"false_positive_rate"`    // benign actors with a detection
	BenignRequestFPRate    float64 `json:"benign_request_fp_rate"` // benign requests attributed to a detection
	MedianTimeToDetect     float64 `json:"median_time_to_detect_s"`
	MedianRequestsToDetect float64 `json:"median_requests_to_detect"`
	TarpitHeldSeconds      float64 `json:"tarpit_held_seconds"`
	TarpitRetries          int     `json:"tarpit_retries"`
	// ForcedShadow counts detections that Bindii only watched because its
	// automatic rollback had switched enforcement off. In a run where nobody
	// ordinary is stopped that must not happen: attackers would do it.
	ForcedShadow int `json:"forced_shadow"`
	// Canary replays: replayers whose replay from a second address was
	// recognised as canary reuse (the decoy fetch that gave them the
	// canary is counted by recall like any decoy hit).
	CanaryReplayers      int `json:"canary_replayers"`
	CanaryReplayDetected int `json:"canary_replay_detected"`
	CanaryReplayStopped  int `json:"canary_replay_stopped"`
	// The background population (popular fingerprints kept common through
	// the run) is benign too; any detection on it is a false positive.
	// Inspection overruns of the in-process Bindii: requests whose
	// detection was dropped because inspection exceeded its budget.
	InspectedRequests        uint64          `json:"inspected_requests,omitempty"`
	InspectionBudgetExceeded uint64          `json:"inspection_budget_exceeded,omitempty"`
	PopulationActors         int             `json:"population_actors"`
	PopulationFlagged        int             `json:"population_flagged"`
	Types                    []TypeStats     `json:"types"`
	Scenarios                []ScenarioStats `json:"scenarios"`
	Actors                   []ActorResult   `json:"actors"`
}

// PopulationType is the actor type of the background population.
const PopulationType = "population"

// Compute joins ground truth with Bindii's records.
func Compute(profile string, seed uint64, mode string, dur time.Duration, actors []ActorInfo, reqs []Req, recs []Record) *Report {
	byIP := map[string]string{}
	for _, a := range actors {
		for _, ip := range a.IPs {
			byIP[ip] = a.ID
		}
	}
	reqsBy := map[string][]Req{}
	for _, r := range reqs {
		reqsBy[r.Actor] = append(reqsBy[r.Actor], r)
	}
	for k := range reqsBy {
		sort.Slice(reqsBy[k], func(i, j int) bool { return reqsBy[k][i].At.Before(reqsBy[k][j].At) })
	}
	// Records attributed to actors: by client_ip, or by an ip-scoped
	// decision value. Correlation-scoped decisions are attributed through
	// the actor's other records (the same client also produced
	// ip-attributed detections once the decision applied).
	recsBy := map[string][]Record{}
	forced := 0
	for _, rec := range recs {
		if rec.Outcome == "forced_shadow" {
			forced++
		}
		ip := rec.ClientIP
		if ip == "" && rec.Scope == "ip" {
			ip = rec.Value
		}
		if id, ok := byIP[ip]; ok {
			recsBy[id] = append(recsBy[id], rec)
		}
	}
	rep := &Report{Profile: profile, Seed: seed, Mode: mode, Duration: dur.String(), ForcedShadow: forced}
	types := map[string]*TypeStats{}
	ttds := map[string][]float64{}
	reqTTDs := map[string][]float64{}
	scen := map[string]*ScenarioStats{}
	var allTTD, allReqTTD []float64
	benignReqs, benignFlagged := 0, 0
	for _, a := range actors {
		if a.Type == PopulationType {
			rep.PopulationActors++
			for _, r := range recsBy[a.ID] {
				if r.Detected() {
					rep.PopulationFlagged++
					break
				}
			}
			continue
		}
		res := ActorResult{ID: a.ID, Type: a.Type, Label: a.Label, Requests: len(reqsBy[a.ID])}
		rs := recsBy[a.ID]
		sort.Slice(rs, func(i, j int) bool { return rs[i].Time.Before(rs[j].Time) })
		seen := map[string]bool{}
		var first time.Time
		for _, r := range rs {
			if !r.Detected() {
				continue
			}
			if first.IsZero() {
				first = r.Time
				res.FirstScenario = r.Scenario
			}
			if r.Scenario != "" && !seen[r.Scenario] {
				seen[r.Scenario] = true
				res.Scenarios = append(res.Scenarios, r.Scenario)
			}
		}
		// An intervention the actor saw (challenge page, 403, tarpit) is
		// a detection even when no decision log record is attributed to
		// its address: a correlation-scoped decision can stop a client
		// whose own address never appears in the log.
		if first.IsZero() && mode != "shadow" {
			// Shadow mode never intervenes, so nothing the actor saw can
			// be an intervention there.
			for _, q := range reqsBy[a.ID] {
				if q.Blocked || q.Challenge || q.Tarpit {
					first = q.At
					res.ObservedOnly = true
					break
				}
			}
		}
		res.Detected = !first.IsZero()
		if res.Detected {
			res.TimeToDetect = first.Sub(a.Start)
			// The detecting request started before its record was
			// logged: count the requests sent up to the detection.
			n := 0
			for _, q := range reqsBy[a.ID] {
				if q.At.After(first) {
					break
				}
				n++
			}
			res.RequestsToDetect = max(n, 1)
		}
		for _, q := range reqsBy[a.ID] {
			if q.Tarpit {
				res.TarpitHeld += q.Latency
			}
			if res.Detected && !q.At.Before(first) {
				res.FlaggedRequests++
				if q.Tarpit || q.Blocked || q.Challenge {
					res.Retries++
				}
			}
		}
		if a.Type == "canary_replayer" && len(a.IPs) > 1 {
			rep.CanaryReplayers++
			for _, r := range recsBy[a.ID] {
				if r.CanaryReuse() && (r.ClientIP == a.IPs[1] || r.Scope == "ip" && r.Value == a.IPs[1]) {
					res.CanaryReplayDetected = true
					break
				}
			}
			if mode != "shadow" {
				for _, q := range reqsBy[a.ID] {
					if q.SrcIP == a.IPs[1] && (q.Blocked || q.Challenge || q.Tarpit) {
						res.CanaryReplayStopped = true
						rep.CanaryReplayStopped++
						break
					}
				}
			}
			if res.CanaryReplayDetected {
				rep.CanaryReplayDetected++
			}
		}
		sort.Strings(res.Scenarios)
		rep.Actors = append(rep.Actors, res)
		ts := types[a.Type]
		if ts == nil {
			ts = &TypeStats{Type: a.Type, Label: a.Label}
			types[a.Type] = ts
		}
		ts.Actors++
		ts.Requests += res.Requests
		if res.Detected {
			ts.Detected++
		}
		for _, s := range res.Scenarios {
			st := scen[s]
			if st == nil {
				st = &ScenarioStats{Scenario: s}
				scen[s] = st
			}
			if a.Label == "adversarial" {
				st.AdversarialHits++
			} else {
				st.BenignHits++
			}
		}
		if a.Label == "adversarial" {
			rep.AdversarialActors++
			if res.Detected {
				sec := res.TimeToDetect.Seconds()
				ttds[a.Type] = append(ttds[a.Type], sec)
				reqTTDs[a.Type] = append(reqTTDs[a.Type], float64(res.RequestsToDetect))
				allTTD = append(allTTD, sec)
				allReqTTD = append(allReqTTD, float64(res.RequestsToDetect))
			}
			rep.TarpitHeldSeconds += res.TarpitHeld.Seconds()
			rep.TarpitRetries += res.Retries
		} else {
			rep.BenignActors++
			benignReqs += res.Requests
			benignFlagged += res.FlaggedRequests
		}
	}
	det, fp := 0, 0
	for _, r := range rep.Actors {
		if r.Detected && r.Label == "adversarial" {
			det++
		}
		if r.Detected && r.Label == "benign" {
			fp++
		}
	}
	rep.Recall = ratio(det, rep.AdversarialActors)
	rep.FalsePositiveRate = ratio(fp, rep.BenignActors)
	rep.BenignRequestFPRate = ratio(benignFlagged, benignReqs)
	rep.MedianTimeToDetect = median(allTTD)
	rep.MedianRequestsToDetect = median(allReqTTD)
	for _, t := range types {
		t.Rate = ratio(t.Detected, t.Actors)
		t.MedianTTD = median(ttds[t.Type])
		t.MedianReqTTD = median(reqTTDs[t.Type])
		rep.Types = append(rep.Types, *t)
	}
	sort.Slice(rep.Types, func(i, j int) bool {
		if rep.Types[i].Label != rep.Types[j].Label {
			return rep.Types[i].Label > rep.Types[j].Label // benign first
		}
		return rep.Types[i].Type < rep.Types[j].Type
	})
	for _, s := range scen {
		s.Precision = ratio(s.AdversarialHits, s.AdversarialHits+s.BenignHits)
		rep.Scenarios = append(rep.Scenarios, *s)
	}
	sort.Slice(rep.Scenarios, func(i, j int) bool { return rep.Scenarios[i].Scenario < rep.Scenarios[j].Scenario })
	sort.Slice(rep.Actors, func(i, j int) bool { return rep.Actors[i].ID < rep.Actors[j].ID })
	return rep
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return round(float64(a) / float64(b))
}

func round(f float64) float64 { return math.Round(f*10000) / 10000 }

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	m := len(s) / 2
	if len(s)%2 == 1 {
		return round(s[m])
	}
	return round((s[m-1] + s[m]) / 2)
}

// WriteJSON writes the report.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteCSV writes one row per actor.
func (r *Report) WriteCSV(w io.Writer) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"actor", "type", "label", "requests", "detected", "first_scenario", "time_to_detect_s", "requests_to_detect",
		"tarpit_held_s", "retries_after_detect"})
	for _, a := range r.Actors {
		_ = cw.Write([]string{a.ID, a.Type, a.Label, fmt.Sprint(a.Requests), fmt.Sprint(a.Detected), a.FirstScenario,
			fmt.Sprintf("%.3f", a.TimeToDetect.Seconds()), fmt.Sprint(a.RequestsToDetect), fmt.Sprintf("%.3f", a.TarpitHeld.Seconds()),
			fmt.Sprint(a.Retries)})
	}
	cw.Flush()
	return cw.Error()
}

// WriteMarkdown writes a human summary.
func (r *Report) WriteMarkdown(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Harness report: %s\n\n", r.Profile)
	fmt.Fprintf(&b, "Mode %s, duration %s, seed %d.\n\n", r.Mode, r.Duration, r.Seed)
	fmt.Fprintf(&b, "| Measure | Value |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| Recall (adversarial actors detected) | %.1f%% (%d actors) |\n", r.Recall*100, r.AdversarialActors)
	fmt.Fprintf(&b, "| False-positive rate (benign actors) | %.2f%% (%d actors) |\n", r.FalsePositiveRate*100, r.BenignActors)
	fmt.Fprintf(&b, "| False-positive rate (benign requests) | %.3f%% |\n", r.BenignRequestFPRate*100)
	fmt.Fprintf(&b, "| Median time to detect | %.1f s |\n", r.MedianTimeToDetect)
	fmt.Fprintf(&b, "| Median requests to detect | %.0f |\n", r.MedianRequestsToDetect)
	fmt.Fprintf(&b, "| Tarpit time held (adversarial) | %.1f s |\n", r.TarpitHeldSeconds)
	fmt.Fprintf(&b, "| Detections only watched after a rollback | %d |\n", r.ForcedShadow)
	fmt.Fprintf(&b, "| Requests after detection that were slowed, challenged or blocked | %d |\n", r.TarpitRetries)
	fmt.Fprintf(&b, "| Canary replays recognised (reuse record on the second address) | %d of %d |\n", r.CanaryReplayDetected, r.CanaryReplayers)
	if r.Mode != "shadow" {
		fmt.Fprintf(&b, "| Canary replays stopped on arrival (any decision) | %d of %d |\n", r.CanaryReplayStopped, r.CanaryReplayers)
	}
	fmt.Fprintf(&b, "| Background population flagged | %d of %d |\n", r.PopulationFlagged, r.PopulationActors)
	fmt.Fprintf(&b, "| Inspection budget overruns (later stages skipped, fail open) | %d of %d requests |\n\n", r.InspectionBudgetExceeded, r.InspectedRequests)
	fmt.Fprintf(&b, "## By actor type\n\n| Type | Label | Actors | Detected | Rate | Median TTD (s) | Median requests |\n| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, t := range r.Types {
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %.1f%% | %.1f | %.0f |\n", t.Type, t.Label, t.Actors, t.Detected, t.Rate*100, t.MedianTTD, t.MedianReqTTD)
	}
	fmt.Fprintf(&b, "\n## Scenario precision\n\n| Scenario | Adversarial actors | Benign actors | Precision |\n| --- | --- | --- | --- |\n")
	for _, s := range r.Scenarios {
		fmt.Fprintf(&b, "| %s | %d | %d | %.1f%% |\n", s.Scenario, s.AdversarialHits, s.BenignHits, s.Precision*100)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Thresholds are the regression limits checked against a baseline.
type Thresholds struct {
	MinRecall              float64 `json:"min_recall"`
	MaxFalsePositiveRate   float64 `json:"max_false_positive_rate"`
	MaxBenignRequestFPRate float64 `json:"max_benign_request_fp_rate"`
	// MaxRecallDrop and MaxFPRise compare against the stored baseline.
	MaxRecallDrop float64 `json:"max_recall_drop"`
	MaxFPRise     float64 `json:"max_fp_rise"`
	// MaxTypeLoss is how many detections each adversarial type may lose
	// against the baseline's per-type counts, so a regression in one
	// detector is named even when overall recall stays above the floor.
	MaxTypeLoss int `json:"max_type_loss"`
	// MinCanaryReplayRate is the share of canary replayers whose replay
	// must be recognised.
	MinCanaryReplayRate float64 `json:"min_canary_replay_rate"`
	// MaxPopulationFlagged is how many background population clients may
	// be flagged (normally zero).
	MaxPopulationFlagged int `json:"max_population_flagged"`
}

// Baseline is a stored reference result.
type Baseline struct {
	Profile             string  `json:"profile"`
	Recall              float64 `json:"recall"`
	FalsePositiveRate   float64 `json:"false_positive_rate"`
	BenignRequestFPRate float64 `json:"benign_request_fp_rate"`
	// Types is the detected count per adversarial type.
	Types map[string]int `json:"types"`
	// Benign is the actor count per benign type: the false-positive gates
	// are only as strong as the benign population they measure.
	Benign     map[string]int `json:"benign"`
	Thresholds Thresholds     `json:"thresholds"`
}

// Check compares a report with a baseline and returns every regression.
func Check(r *Report, b Baseline) []string {
	if b.Profile != "" && b.Profile != r.Profile && b.Profile != r.Profile+"-"+r.Mode {
		return []string{fmt.Sprintf("the baseline is for profile %s, the report for %s (%s)", b.Profile, r.Profile, r.Mode)}
	}
	var out []string
	t := b.Thresholds
	if r.Recall < t.MinRecall {
		out = append(out, fmt.Sprintf("recall %.3f below the minimum %.3f", r.Recall, t.MinRecall))
	}
	if r.FalsePositiveRate > t.MaxFalsePositiveRate {
		out = append(out, fmt.Sprintf("benign actor false-positive rate %.4f above the maximum %.4f", r.FalsePositiveRate, t.MaxFalsePositiveRate))
	}
	if r.BenignRequestFPRate > t.MaxBenignRequestFPRate {
		out = append(out, fmt.Sprintf("benign request false-positive rate %.5f above the maximum %.5f", r.BenignRequestFPRate, t.MaxBenignRequestFPRate))
	}
	if r.ForcedShadow > 0 {
		out = append(out, fmt.Sprintf("the automatic rollback switched enforcement off: %d detections were only watched", r.ForcedShadow))
	}
	if b.Recall-r.Recall > t.MaxRecallDrop {
		out = append(out, fmt.Sprintf("recall dropped from the baseline %.3f to %.3f", b.Recall, r.Recall))
	}
	if r.FalsePositiveRate-b.FalsePositiveRate > t.MaxFPRise {
		out = append(out, fmt.Sprintf("false-positive rate rose from the baseline %.4f to %.4f", b.FalsePositiveRate, r.FalsePositiveRate))
	}
	got := map[string]int{}
	for _, ts := range r.Types {
		got[ts.Type] = ts.Detected
	}
	names := make([]string, 0, len(b.Types))
	for name := range b.Types {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(b.Types) > 0 {
		for _, ts := range r.Types {
			if _, ok := b.Types[ts.Type]; !ok && ts.Label == "adversarial" {
				out = append(out, fmt.Sprintf("%s: not in the baseline (re-baseline after adding an actor type)", ts.Type))
			}
		}
	}
	actorsOf := map[string]int{}
	for _, ts := range r.Types {
		actorsOf[ts.Type] = ts.Actors
	}
	benign := make([]string, 0, len(b.Benign))
	for name := range b.Benign {
		benign = append(benign, name)
	}
	sort.Strings(benign)
	for _, name := range benign {
		if actorsOf[name] < b.Benign[name] {
			out = append(out, fmt.Sprintf("%s: %d benign actors, baseline %d (the false-positive gates measure fewer clients)", name, actorsOf[name], b.Benign[name]))
		}
	}
	present := map[string]bool{}
	for _, ts := range r.Types {
		present[ts.Type] = true
	}
	for _, name := range names {
		if !present[name] {
			out = append(out, fmt.Sprintf("%s: in the baseline but not in the run (an actor type was removed from the profile)", name))
			continue
		}
		if want := b.Types[name]; got[name] < want-t.MaxTypeLoss {
			out = append(out, fmt.Sprintf("%s: %d detected, baseline %d", name, got[name], want))
		}
	}
	if r.CanaryReplayers > 0 && ratio(r.CanaryReplayDetected, r.CanaryReplayers) < t.MinCanaryReplayRate {
		out = append(out, fmt.Sprintf("canary replays recognised %d of %d, below %.2f", r.CanaryReplayDetected, r.CanaryReplayers, t.MinCanaryReplayRate))
	}
	if r.PopulationFlagged > t.MaxPopulationFlagged {
		out = append(out, fmt.Sprintf("%d background population clients flagged (maximum %d)", r.PopulationFlagged, t.MaxPopulationFlagged))
	}
	return out
}

// Improvements lists detection gains over the baseline: overall recall,
// and adversarial types that detected more actors. A gain does not fail
// the check, but the baseline should be raised to keep it.
func Improvements(r *Report, b Baseline) []string {
	var out []string
	if r.Recall > b.Recall {
		out = append(out, fmt.Sprintf("recall %.3f above the baseline %.3f", r.Recall, b.Recall))
	}
	for _, ts := range r.Types {
		if want, ok := b.Types[ts.Type]; ok && ts.Label == "adversarial" && ts.Detected > want {
			out = append(out, fmt.Sprintf("%s: %d detected, baseline %d", ts.Type, ts.Detected, want))
		}
	}
	return out
}
