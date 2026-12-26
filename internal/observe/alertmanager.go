package observe

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

// Condition is the current state of an alert rule.
type Condition struct {
	Rule     string
	Key      string // distinguishes instances (a feed source, a bouncer)
	Firing   bool
	Severity string
	Summary  string
	Fill     func(*Notification) // adds rule details
}

// AlertManager deduplicates alerts: a firing condition notifies once,
// repeats at most once per RepeatInterval while it keeps firing, and
// sends a resolve notification when it clears.
type AlertManager struct {
	send   func(Notification)
	now    func() time.Time
	mode   func() string
	mu     sync.Mutex
	repeat time.Duration
	active map[string]*activeAlert
}

type activeAlert struct {
	started  time.Time
	lastSent time.Time
	severity string
	summary  string
}

// NewAlertManager returns a manager that delivers through send.
func NewAlertManager(send func(Notification), repeat time.Duration, mode func() string, now func() time.Time) *AlertManager {
	if now == nil {
		now = time.Now
	}
	if mode == nil {
		mode = func() string { return "" }
	}
	return &AlertManager{send: send, now: now, mode: mode, repeat: repeat, active: map[string]*activeAlert{}}
}

// SetRepeat changes the repeat interval (hot reload).
func (m *AlertManager) SetRepeat(d time.Duration) {
	m.mu.Lock()
	m.repeat = d
	m.mu.Unlock()
}

// Update reports a condition. Notifications are sent outside the lock.
func (m *AlertManager) Update(c Condition) {
	id := c.Rule + "\x00" + c.Key
	now := m.now()
	var out *Notification
	m.mu.Lock()
	a := m.active[id]
	switch {
	case c.Firing && a == nil:
		m.active[id] = &activeAlert{started: now, lastSent: now, severity: c.Severity, summary: c.Summary}
		out = &Notification{Rule: c.Rule, Severity: c.Severity, Status: "firing", StartedAt: now, Summary: c.Summary}
	case c.Firing && now.Sub(a.lastSent) >= m.repeat:
		a.lastSent, a.summary = now, c.Summary
		out = &Notification{Rule: c.Rule, Severity: c.Severity, Status: "firing", StartedAt: a.started, Summary: c.Summary}
	case !c.Firing && a != nil:
		delete(m.active, id)
		sum := c.Summary
		if sum == "" {
			sum = "resolved: " + a.summary
		}
		out = &Notification{Rule: c.Rule, Severity: a.severity, Status: "resolved", StartedAt: a.started, EndedAt: now, Summary: sum}
	}
	m.mu.Unlock()
	if out == nil {
		return
	}
	out.Mode = m.mode()
	if c.Fill != nil && out.Status == "firing" {
		c.Fill(out)
	}
	m.send(*out)
}

// ResolveMissing resolves every firing alert of rule whose key is not in
// present (for example a feed source or bouncer that was removed).
func (m *AlertManager) ResolveMissing(rule string, present map[string]bool) {
	m.mu.Lock()
	var gone []string
	for id := range m.active {
		r, key, _ := strings.Cut(id, "\x00")
		if r == rule && !present[key] {
			gone = append(gone, key)
		}
	}
	m.mu.Unlock()
	for _, k := range gone {
		m.Update(Condition{Rule: rule, Key: k, Firing: false, Summary: "resolved: " + k + " was removed from the configuration"})
	}
}

// Active returns the firing alerts (rule and key).
func (m *AlertManager) Active() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.active))
	for k := range m.active {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// --- campaign detection ---

// CampaignOptions tune the campaign rule.
type CampaignOptions struct {
	Window             time.Duration
	MinDistinctClients int
	MinDecisions       int
}

// CampaignDetector counts agentic-scenario decisions over a sliding
// window. Observe only enqueues (never blocks a request); a single
// goroutine owns a fixed-size ring, so memory and per-call cost are
// bounded whatever the attack volume.
type CampaignDetector struct {
	in   chan campaignObs
	now  func() time.Time
	opts atomic.Pointer[CampaignOptions]

	mu   sync.Mutex // guards the rings (owner goroutine and Evaluate)
	ring []campaignObs
	head int // next write position
	n    int // entries in use
	// decoy context lives in its own smaller ring, so a decoy scan can
	// never push agentic evidence out of the window.
	ctx     []campaignObs
	ctxHead int
	ctxN    int
	drop    atomic.Uint64
	stop    chan struct{}
	done    chan struct{}
}

type campaignObs struct {
	// sync, when set, is closed once every earlier observation is in the
	// ring (Flush); the entry itself is not stored.
	sync chan struct{}
	// context entries (decoy hits) add to the summary but not to the
	// thresholds.
	context  bool
	at       time.Time
	client   string
	scenario string
	asn      uint32
	ja4      string
	decoy    string
}

// campaignRing bounds the observations kept (the newest win).
const campaignRing = 100000

// NewCampaignDetector starts a detector.
func NewCampaignDetector(o CampaignOptions, now func() time.Time) *CampaignDetector {
	if now == nil {
		now = time.Now
	}
	d := &CampaignDetector{in: make(chan campaignObs, 4096), now: now, ring: make([]campaignObs, campaignRing), ctx: make([]campaignObs, campaignRing/4),
		stop: make(chan struct{}), done: make(chan struct{})}
	d.opts.Store(&o)
	go d.run()
	return d
}

// SetOptions changes the thresholds (hot reload).
func (d *CampaignDetector) SetOptions(o CampaignOptions) { d.opts.Store(&o) }

// Observe records one agentic decision or detection by a client. Window
// membership uses the detector's own clock (when it was observed), so a
// backdated or future timestamp cannot hide or stretch the window. It
// never blocks; if the detector falls behind the observation is dropped.
func (d *CampaignDetector) Observe(client, scenario string, asn uint32, ja4, decoy string) {
	client = hostOf(client)
	select {
	case d.in <- campaignObs{at: d.now(), client: client, scenario: scenario, asn: asn, ja4: ja4, decoy: decoy}:
	default:
		d.drop.Add(1)
	}
}

// hostOf returns what stands for a client: an IPv6 host has a /64, and is no
// campaign with it.
func hostOf(client string) string {
	if a, err := netip.ParseAddr(client); err == nil {
		return identity.HostName(a)
	}
	return client
}

func (d *CampaignDetector) run() {
	defer close(d.done)
	for {
		select {
		case <-d.stop:
			return
		case o := <-d.in:
			if o.sync != nil {
				close(o.sync)
				continue
			}
			d.mu.Lock()
			if o.context {
				d.ctx[d.ctxHead] = o
				d.ctxHead = (d.ctxHead + 1) % len(d.ctx)
				if d.ctxN < len(d.ctx) {
					d.ctxN++
				}
			} else {
				d.ring[d.head] = o
				d.head = (d.head + 1) % len(d.ring)
				if d.n < len(d.ring) {
					d.n++
				}
			}
			d.mu.Unlock()
		}
	}
}

// ObserveDecoy records a decoy hit for the campaign summary. Decoy hits
// do not count towards the campaign thresholds (decoys are not agentic
// scenarios), but a campaign's summary lists the decoys it touched.
func (d *CampaignDetector) ObserveDecoy(client, decoy string) {
	client = hostOf(client)
	select {
	case d.in <- campaignObs{context: true, at: d.now(), client: client, decoy: decoy}:
	default:
		d.drop.Add(1)
	}
}

// Dropped returns observations dropped because the detector fell behind.
func (d *CampaignDetector) Dropped() uint64 { return d.drop.Load() }

// Close stops the detector.
func (d *CampaignDetector) Close() {
	select {
	case <-d.stop:
	default:
		close(d.stop)
	}
	<-d.done
}

// Flush waits until queued observations are in the ring (tests).
func (d *CampaignDetector) Flush() {
	done := make(chan struct{})
	select {
	case d.in <- campaignObs{sync: done}:
	case <-d.done:
		return
	}
	select {
	case <-done:
	case <-d.done:
	}
}

// Evaluate returns the campaign condition for the current window. Every
// value the notification uses is computed here, under the lock.
func (d *CampaignDetector) Evaluate() Condition {
	o := *d.opts.Load()
	cut := d.now().Add(-o.Window)
	clients := map[string]bool{}
	scen, asns, ja4s, decoys := map[string]int{}, map[uint32]int{}, map[string]int{}, map[string]int{}
	total := 0
	var decoyHits []campaignObs
	d.mu.Lock()
	for i := 0; i < d.n; i++ {
		x := d.ring[(d.head-1-i+len(d.ring))%len(d.ring)]
		if x.at.Before(cut) {
			continue
		}
		total++
		clients[x.client] = true
		if x.scenario != "" {
			scen[x.scenario]++
		}
		if x.asn != 0 {
			asns[x.asn]++
		}
		if x.ja4 != "" {
			ja4s[x.ja4]++
		}
	}
	for i := 0; i < d.ctxN; i++ {
		x := d.ctx[(d.ctxHead-1-i+len(d.ctx))%len(d.ctx)]
		if !x.at.Before(cut) {
			decoyHits = append(decoyHits, x)
		}
	}
	d.mu.Unlock()
	// Decoys touched by the campaign's clients.
	for _, x := range decoyHits {
		if clients[x.client] && x.decoy != "" {
			decoys[x.decoy]++
		}
	}
	firing := len(clients) >= o.MinDistinctClients && total >= o.MinDecisions
	c := Condition{Rule: "campaign_detected", Severity: "high", Firing: firing}
	if !firing {
		return c
	}
	nClients, window := len(clients), o.Window
	c.Summary = fmt.Sprintf("%d clients triggered agentic scenarios %d times in %s", nClients, total, window)
	ts, ta, tj, td := topStrings(scen, 5), topASNs(asns, 5), topStrings(ja4s, 5), topStrings(decoys, 5)
	c.Fill = func(n *Notification) {
		n.TopScenarios, n.TopASNs, n.TopJA4s, n.TopDecoys = ts, ta, tj, td
		n.Details = map[string]any{"distinct_clients": nClients, "decisions": total, "window": window.String()}
	}
	return c
}

func topStrings(m map[string]int, n int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] || (m[keys[i]] == m[keys[j]] && keys[i] < keys[j]) })
	if len(keys) > n {
		keys = keys[:n]
	}
	return keys
}

func topASNs(m map[uint32]int, n int) []uint32 {
	keys := make([]uint32, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] || (m[keys[i]] == m[keys[j]] && keys[i] < keys[j]) })
	if len(keys) > n {
		keys = keys[:n]
	}
	return keys
}
