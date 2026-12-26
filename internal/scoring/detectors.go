package scoring

import (
	"fmt"
	"math"
	"slices"
	"time"
)

// Detector names.
const (
	DetProbeMutateRetry = "probe_mutate_retry"
	DetPayloadMutation  = "payload_mutation"
	DetErrorFeedback    = "error_feedback"
	DetEnumeration      = "enumeration"
	DetMachineCadence   = "machine_cadence"
	DetCrossIP          = "cross_ip"
	DetDecoyHit         = "decoy_hit"
)

// Reason explains a detector's contribution.
type Reason struct {
	Detector     string  `json:"detector"`
	Contribution float64 `json:"contribution"` // weighted points
	KeyKind      string  `json:"key_kind"`
	Detail       string  `json:"detail,omitempty"`
}

// Result is the behaviour score for a request.
type Result struct {
	Score   float64  `json:"score"` // 0..100
	Reasons []Reason `json:"reasons,omitempty"`
	TopKey  Key      `json:"-"`
}

// sat maps x to [0, 1) with a soft saturation at about 2*knee.
func sat(x, knee float64) float64 {
	if x <= 0 || knee <= 0 {
		return 0
	}
	return 1 - math.Exp(-x/knee)
}

// ramp maps x linearly from lo (0) to hi (1), clamped.
func ramp(x, lo, hi float64) float64 {
	switch {
	case x <= lo:
		return 0
	case x >= hi:
		return 1
	}
	return (x - lo) / (hi - lo)
}

// Detectors are pure functions over a Summary and the current Event. Each
// returns a score in [0, 1] and a short detail string.

// ProbeMutateRetry scores repeated failure-then-mutated-retry transitions
// on the same endpoint. Humans retry rarely; agents retry dozens of times.
// An application that sends all it does to one endpoint has another request
// after every one, so what counts is how many of them follow a rejection.
func ProbeMutateRetry(s *Summary, _ *Event) (float64, string) {
	if s.RetryLoops < 2 {
		return 0, ""
	}
	score := sat(s.RetryLoops-1, 6) * ramp(s.RetryLoops/(s.RetryLoops+s.MovedOn), 0.1, 0.4)
	if score == 0 {
		return 0, ""
	}
	return score, fmt.Sprintf("%.0f mutated retries after errors", s.RetryLoops)
}

// PayloadMutation scores high variance of payload signatures combined with
// volume: many distinct payloads per request against the same key. Whoever
// saves, records or uploads things sends as many, and the application accepts
// them, so it takes rejections to score in full. What Bindii held adds nothing:
// a visitor who is asked to pass a challenge may load the page again and again.
func PayloadMutation(s *Summary, _ *Event) (float64, string) {
	answered := s.ShortRequests - s.ShortHeld
	if answered < 10 {
		return 0, ""
	}
	// Distinct (endpoint, payload) pairs beyond distinct endpoints are
	// payload variations, as far as the two estimates can tell.
	variations := float64(s.DistinctSigs-s.DistinctPaths) - 2*math.Hypot(countError(s.DistinctSigs), countError(s.DistinctPaths))
	if variations <= 0 {
		return 0, ""
	}
	ratio := variations / float64(s.ShortRequests)
	rejected := float64(s.ShortRejected) / float64(answered)
	score := ramp(ratio, 0.2, 0.8) * ramp(float64(answered), 10, 60) * (0.2 + 0.8*ramp(rejected, 0, 0.2))
	if score == 0 {
		return 0, ""
	}
	return score, fmt.Sprintf("%d payload variants in %d requests", int(variations), s.ShortRequests)
}

// ErrorFeedback scores a high share of rejections combined with encoding,
// structure, content-type or method changes after them.
func ErrorFeedback(s *Summary, _ *Event) (float64, string) {
	answered := s.ShortRequests - s.ShortHeld
	if answered < 8 || s.EncodingShifts < 2 {
		return 0, ""
	}
	errShare := float64(s.ShortRejected) / float64(answered)
	score := ramp(errShare, 0.3, 0.8) * sat(s.EncodingShifts-1, 5)
	if score == 0 {
		return 0, ""
	}
	return score, fmt.Sprintf("%.0f%% rejected, %.0f encoding or structure changes after that", errShare*100, s.EncodingShifts)
}

// Enumeration scores many distinct paths or query keys, sequential id
// walks and bursts of 404s.
func Enumeration(s *Summary, _ *Event) (float64, string) {
	paths := ramp(float64(s.DistinctPaths), 25, 120)
	qkeys := ramp(float64(s.DistinctQKeys), 20, 80)
	walk := sat(math.Max(s.SeqWalk-3, 0), 10)
	nf := 0.0
	if s.ShortRequests >= 10 {
		nf = ramp(float64(s.Distinct404), 8, 40) * ramp(float64(s.ShortNotFound)/float64(s.ShortRequests), 0.3, 0.7)
	}
	score := math.Max(math.Max(paths, qkeys), math.Max(walk, nf))
	// Whoever puts a file there for every few that it asks for is copying them.
	// Saving the same thing again and again is no copying.
	score *= 1 - ramp(float64(s.DistinctMade)/float64(max(s.ShortRequests, 1)), 0, 0.25)
	if score == 0 {
		return 0, ""
	}
	return score, fmt.Sprintf("%d paths, %d query keys, %.0f sequential ids, %d distinct 404s", s.DistinctPaths, s.DistinctQKeys, s.SeqWalk, s.Distinct404)
}

// MachineCadence scores machine-speed inter-arrival: a low median gap with
// low variance, or a sustained high rate, apart from the scripts and pictures
// that pages load. For browser-like clients it also
// scores HTML page requests with no following asset requests.
func MachineCadence(s *Summary, ev *Event) (float64, string) {
	if len(s.Gaps) < 15 {
		return 0, ""
	}
	var buf [gapRing]float64 // on the stack: this runs for every key of every request
	gaps := buf[:0]
	for _, g := range s.Gaps {
		gaps = append(gaps, float64(g))
	}
	slices.Sort(gaps)
	median := gaps[len(gaps)/2]
	mean, sd := meanStd(gaps)
	cv := 0.0
	if mean > 0 {
		cv = sd / mean
	}
	regular := 0.0
	if median < float64(150*time.Millisecond) {
		regular = ramp(float64(150*time.Millisecond)-median, 0, float64(140*time.Millisecond)) * ramp(0.6-cv, 0, 0.5)
	}
	rate := ramp(float64(s.ShortRequests-s.ShortLoaded), 120, 600) // requests per minute
	score := math.Max(regular, rate)

	// Browser-like clients that fetch many pages but never their assets.
	if ev != nil && ev.BrowserLike && len(s.Recent) >= 8 {
		html, assets := 0, 0
		for _, r := range s.Recent {
			if r.Asset {
				assets++
			} else if r.HTML {
				html++
			}
		}
		if html >= 8 && assets == 0 {
			score = math.Max(score, 0.5)
		}
	}
	if score == 0 {
		return 0, ""
	}
	return score, fmt.Sprintf("median gap %s, cv %.2f, %d requests/min", time.Duration(median).Round(time.Millisecond), cv, s.ShortRequests-s.ShortLoaded)
}

func meanStd(xs []float64) (float64, float64) {
	if len(xs) == 0 {
		return 0, 0
	}
	var sum float64
	for _, x := range xs {
		sum += x
	}
	mean := sum / float64(len(xs))
	var v float64
	for _, x := range xs {
		v += (x - mean) * (x - mean)
	}
	return mean, math.Sqrt(v / float64(len(xs)))
}

// DecoyHit scores requests to decoy routes, a near-certain signal.
func DecoyHit(s *Summary, ev *Event) (float64, string) {
	if ev != nil && ev.Decoy {
		return 1, "decoy route requested"
	}
	if s.ShortDecoy > 0 {
		return 1, fmt.Sprintf("%d decoy hits in the last minute", s.ShortDecoy)
	}
	return 0, ""
}
