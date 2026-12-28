package rollout

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/atomicfile"
)

// Observation is one request whose detections would enforce, or one
// allowlisted client that detections would have hit.
type Observation struct {
	Time        time.Time
	IP          netip.Addr
	ASN         uint32
	ASNOrg      string
	Path        string // normalised, bounded
	UserAgent   string // bounded
	Action      string // intended action
	Scenario    string
	Outcome     string // enforced | shadow | forced_shadow | canary_excluded | allowlisted
	Allowlisted string // allowlist reason
}

// Counted is a key with a count.
type Counted struct {
	Key   string `json:"key"`
	Count uint64 `json:"count"`
}

// FalsePositive is a client that would have been enforced and later kept
// completing normal requests.
type FalsePositive struct {
	IP         string    `json:"ip"`
	FlaggedAt  time.Time `json:"flagged_at"`
	CleanAfter uint64    `json:"clean_requests_after"`
}

// Report summarises would-be enforcement for promotion decisions.
type Report struct {
	Since       time.Time `json:"since"`
	GeneratedAt time.Time `json:"generated_at"`
	Requests    uint64    `json:"requests"`
	// WouldEnforce counts detections on non-allowlisted clients (the rate
	// the rollback breaker measures); allowlisted hits are listed apart.
	WouldEnforce   uint64    `json:"would_enforce"`
	ByOutcome      []Counted `json:"by_outcome"`
	ByAction       []Counted `json:"by_action"`
	ByScenario     []Counted `json:"by_scenario"`
	TopIPs         []Counted `json:"top_ips"`
	TopASNs        []Counted `json:"top_asns"`
	TopPaths       []Counted `json:"top_paths"`
	TopUserAgents  []Counted `json:"top_user_agents"`
	Allowlisted    []Counted `json:"allowlisted_would_hit"`
	FlaggedClients uint64    `json:"flagged_clients"`
	// PossibleFalsePositives counts flagged clients that afterwards made
	// at least FPMinClean successful requests without any detection firing.
	PossibleFalsePositives uint64          `json:"possible_false_positives"`
	FalsePositives         []FalsePositive `json:"false_positive_examples"`
}

// Report tuning.
const (
	maxKeysPerDimension = 10000
	topN                = 20
	persistTopN         = 200
	maxFlagged          = 20000
	// dropAfter is how long a flagged client has to have done nothing normal to
	// make room for others: visitors go on within minutes, a scanner does not.
	dropAfter = 10 * time.Minute
	// dropVisitorAfter is the same for one that has done something normal since, but
	// too little for a possible false positive.
	dropVisitorAfter = time.Hour
	// FPMinClean successful clean requests after being flagged mark a
	// possible false positive.
	FPMinClean = 10
	// fpMinSpan is how long after the flag the clean requests must extend.
	fpMinSpan = time.Minute
)

type counter struct {
	m map[string]uint64
}

func newCounter() *counter { return &counter{m: map[string]uint64{}} }

func (c *counter) add(k string, n uint64) {
	if k == "" {
		k = "(none)"
	}
	if _, ok := c.m[k]; !ok && len(c.m) >= maxKeysPerDimension {
		k = "(other)"
	}
	c.m[k] += n
}

func (c *counter) top(n int) []Counted {
	out := make([]Counted, 0, len(c.m))
	for k, v := range c.m {
		out = append(out, Counted{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// innocent reports whether a client is a possible false positive.
func (f *flagged) innocent() bool {
	return f.clean.Load() >= FPMinClean && time.Duration(f.lastSeen.Load()-f.last.Load()) >= fpMinSpan
}

// idle reports whether nobody will take a client for a visitor any more.
func (f *flagged) idle(now time.Time) bool {
	if f.clean.Load() == 0 {
		return f.last.Load() < now.Add(-dropAfter).UnixNano()
	}
	return !f.innocent() && max(f.last.Load(), f.lastSeen.Load()) < now.Add(-dropVisitorAfter).UnixNano()
}

type flagged struct {
	at       time.Time    // first detection
	last     atomic.Int64 // latest detection, which the clean streak runs from
	clean    atomic.Uint64
	lastSeen atomic.Int64
}

// Reporter aggregates observations. Recording an observation takes a lock;
// the per-request clean check is lock-free.
type Reporter struct {
	requests atomic.Uint64

	mu                                           sync.Mutex
	since                                        time.Time
	would                                        uint64
	outcome, action, scen, ips, asns, paths, uas *counter
	allow                                        *counter
	flagged                                      sync.Map // netip.Addr -> *flagged
	nflagged                                     atomic.Int64
	dropped                                      time.Time // when room was last made
	seededFP, seededFlagged                      uint64
}

// NewReporter returns an empty reporter.
func NewReporter(now time.Time) *Reporter {
	r := &Reporter{}
	r.reset(now)
	return r
}

func (r *Reporter) reset(now time.Time) {
	r.since = now
	r.would = 0
	r.outcome, r.action, r.scen = newCounter(), newCounter(), newCounter()
	r.ips, r.asns, r.paths, r.uas, r.allow = newCounter(), newCounter(), newCounter(), newCounter(), newCounter()
}

// Request counts every request (lock-free).
func (r *Reporter) Request() { r.requests.Add(1) }

// Record adds a would-be enforcement observation.
func (r *Reporter) Record(o Observation) {
	r.mu.Lock()
	if o.Allowlisted == "" {
		// Matches the breaker: allowlisted clients are never enforced.
		r.would++
	}
	r.outcome.add(o.Outcome, 1)
	r.action.add(o.Action, 1)
	r.scen.add(o.Scenario, 1)
	if o.Allowlisted != "" {
		r.allow.add(o.Allowlisted, 1)
	}
	if o.IP.IsValid() {
		r.ips.add(o.IP.String(), 1)
	}
	asn := ""
	if o.ASN != 0 {
		asn = "AS" + strconv.FormatUint(uint64(o.ASN), 10)
		if o.ASNOrg != "" {
			asn += " " + o.ASNOrg
		}
	}
	r.asns.add(asn, 1)
	r.paths.add(o.Path, 1)
	r.uas.add(o.UserAgent, 1)
	r.mu.Unlock()

	if o.IP.IsValid() && o.Allowlisted == "" {
		_, ok := r.flagged.Load(o.IP)
		if !ok && r.nflagged.Load() >= maxFlagged {
			r.makeRoom(o.Time)
		}
		if !ok && r.nflagged.Load() < maxFlagged {
			f := &flagged{at: o.Time}
			f.last.Store(o.Time.UnixNano())
			if _, loaded := r.flagged.LoadOrStore(o.IP, f); !loaded {
				r.nflagged.Add(1)
			}
		} else if ok {
			// A new detection resets the clean streak.
			v, _ := r.flagged.Load(o.IP)
			f := v.(*flagged)
			for t := o.Time.UnixNano(); ; {
				if cur := f.last.Load(); t <= cur || f.last.CompareAndSwap(cur, t) {
					break
				}
			}
			f.clean.Store(0)
		}
	}
}

// makeRoom forgets the flagged clients that nobody will take for visitors, at most
// once a minute. They still count as flagged. Otherwise the first scan from many
// addresses would hide all false positives that come after it.
func (r *Reporter) makeRoom(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Sub(r.dropped) < time.Minute {
		return
	}
	r.dropped = now
	r.flagged.Range(func(k, v any) bool {
		if v.(*flagged).idle(now) {
			if _, there := r.flagged.LoadAndDelete(k); there {
				r.nflagged.Add(-1)
				r.seededFlagged++
			}
		}
		return true
	})
}

// Clean records a successful request with no detection from ip.
func (r *Reporter) Clean(ip netip.Addr, t time.Time) {
	if r.nflagged.Load() == 0 || !ip.IsValid() {
		return
	}
	v, ok := r.flagged.Load(ip)
	if !ok {
		return
	}
	f := v.(*flagged)
	if t.UnixNano() <= f.last.Load() {
		return
	}
	f.clean.Add(1)
	f.lastSeen.Store(t.UnixNano())
}

// Snapshot builds the report.
func (r *Reporter) Snapshot(now time.Time) Report {
	return r.snapshot(now, topN)
}

func (r *Reporter) snapshot(now time.Time, n int) Report {
	r.mu.Lock()
	rep := Report{
		Since: r.since, GeneratedAt: now, Requests: r.requests.Load(), WouldEnforce: r.would,
		ByOutcome: r.outcome.top(n), ByAction: r.action.top(n), ByScenario: r.scen.top(n),
		TopIPs: r.ips.top(n), TopASNs: r.asns.top(n), TopPaths: r.paths.top(n), TopUserAgents: r.uas.top(n),
		FalsePositives: []FalsePositive{}, Allowlisted: r.allow.top(n), PossibleFalsePositives: r.seededFP, FlaggedClients: r.seededFlagged,
	}
	r.mu.Unlock()
	rep.FlaggedClients += uint64(r.nflagged.Load())
	r.flagged.Range(func(k, v any) bool {
		f := v.(*flagged)
		if c := f.clean.Load(); f.innocent() {
			rep.PossibleFalsePositives++
			rep.FalsePositives = append(rep.FalsePositives, FalsePositive{IP: k.(netip.Addr).String(), FlaggedAt: f.at, CleanAfter: c})
		}
		return true
	})
	sort.Slice(rep.FalsePositives, func(i, j int) bool { return rep.FalsePositives[i].CleanAfter > rep.FalsePositives[j].CleanAfter })
	if len(rep.FalsePositives) > n {
		rep.FalsePositives = rep.FalsePositives[:n]
	}
	return rep
}

// Save writes a persistable snapshot (more entries per dimension than the
// displayed report, so a restart keeps the aggregate).
func (r *Reporter) Save(dataDir string, now time.Time) error {
	b, err := json.MarshalIndent(r.snapshot(now, persistTopN), "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dataDir, ReportFile), b)
}

// LoadReport reads a saved report.
func LoadReport(dataDir string) (Report, bool, error) {
	var rep Report
	b, err := os.ReadFile(filepath.Join(dataDir, ReportFile)) // #nosec G304 -- operator data dir
	if errors.Is(err, fs.ErrNotExist) {
		return rep, false, nil
	}
	if err != nil {
		return rep, false, err
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		return Report{}, false, fmt.Errorf("%s: %w", ReportFile, err)
	}
	return rep, true, nil
}

// Seed continues aggregation from a saved report (counts carried over at
// the saved resolution; which clients were flagged is not carried over, but how
// many, and how many of them were possible false positives, is).
func (r *Reporter) Seed(rep Report) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !rep.Since.IsZero() {
		r.since = rep.Since
	}
	r.requests.Add(rep.Requests)
	r.would += rep.WouldEnforce
	r.seededFP, r.seededFlagged = rep.PossibleFalsePositives, rep.FlaggedClients
	for _, p := range []struct {
		c   *counter
		src []Counted
	}{{r.outcome, rep.ByOutcome}, {r.action, rep.ByAction}, {r.scen, rep.ByScenario}, {r.ips, rep.TopIPs},
		{r.asns, rep.TopASNs}, {r.paths, rep.TopPaths}, {r.uas, rep.TopUserAgents}, {r.allow, rep.Allowlisted}} {
		for _, c := range p.src {
			p.c.add(c.Key, c.Count)
		}
	}
}

// Reset clears the aggregate.
func (r *Reporter) Reset(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock() // makeRoom counts what it forgets
	r.reset(now)
	r.seededFP, r.seededFlagged, r.dropped = 0, 0, time.Time{}
	r.requests.Store(0)
	r.flagged.Range(func(k, _ any) bool { r.flagged.Delete(k); return true })
	r.nflagged.Store(0)
}
