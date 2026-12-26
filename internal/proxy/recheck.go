package proxy

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/scoring"
)

const (
	// recheckEvery is how often a decoy that is hit is compared with the
	// upstream again.
	recheckEvery = 10 * time.Minute
	// recheckRetry is when it is tried again after the upstream was down.
	recheckRetry = time.Minute
	// catchAllChecks is how many checks in a row have to find that the
	// upstream answers any path, before the decoy goes. It did not when the
	// decoy was set up, and does during maintenance, for example.
	catchAllChecks = 60
	// maxHeld bounds the hits remembered for a decoy until it is checked.
	maxHeld = 10000
	// maxNames bounds the names of sites remembered for a decoy, the latest.
	maxNames = 8
	// decoyScenario is the scenario of every decision for a decoy hit.
	decoyScenario = "bindii/decoy-hit"
)

// decoyWatch is what is known about a decoy since it was last found not to
// be a page of the application.
type decoyWatch struct {
	checked time.Time
	due     bool // a check is under way, or waits for its time
	hits    [][]scoring.Key
	names   []string // of the sites on which it was hit
}

// recheck looks into a decoy that was hit. The application may have got a
// page there since the last check, whose visitors are held then. Whoever has
// been held since is let go in that case.
func (d *DeceptionService) recheck(h deception.Hit) {
	d.probeMu.Lock()
	defer d.probeMu.Unlock()
	if !d.probeOn || d.cfg == nil || d.ctx.Err() != nil {
		return
	}
	for _, dc := range d.decoyCfg {
		if deception.NormalisePath(dc.Path) != deception.NormalisePath(h.Decoy) || !d.clear[dc.Key()] {
			continue
		}
		w := d.watch[dc.Key()]
		if w == nil {
			w = &decoyWatch{}
			d.watch[dc.Key()] = w
		}
		if len(w.hits) < maxHeld {
			w.hits = append(w.hits, h.Keys)
		}
		if n := strings.ToLower(h.Host); n != "" && !slices.Contains(w.names, n) {
			if len(w.names) >= maxNames {
				w.names = w.names[1:]
			}
			w.names = append(w.names, n)
		}
		if !w.due {
			w.due = true
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				d.recheckDecoy(dc, w)
			}()
		}
	}
}

func (d *DeceptionService) recheckDecoy(dc *deception.Decoy, w *decoyWatch) {
	k := dc.Key()
	d.probeMu.Lock()
	wait := d.recheckEvery - time.Since(w.checked)
	d.probeMu.Unlock()
	for found := 0; ; {
		select {
		case <-d.ctx.Done():
			return
		case <-time.After(max(wait, 0)):
		}
		d.probeMu.Lock()
		cfg, upstreams, names := d.cfg, d.upstreams, slices.Clone(w.names)
		retry := min(recheckRetry, d.recheckEvery)
		d.probeMu.Unlock()
		served, clear, _ := probeAll(d.ctx, cfg, names, []*deception.Decoy{dc}, d.known, d.log)

		d.probeMu.Lock()
		reason, isServed := served[k]
		if d.upstreams != upstreams || d.watch[k] != w { // a reload has replaced what this was about
			d.probeMu.Unlock()
			return
		}
		if isServed {
			found++
		} else {
			found = 0
		}
		// One answer is not enough to give the decoy up, and to let those go
		// who hit it.
		if !isServed && !clear[k] || isServed && (found < 2 || reason == deception.ReasonCatchAll && found < catchAllChecks) {
			d.probeMu.Unlock()
			wait = retry
			continue
		}
		hits := w.hits
		w.hits, w.checked, w.due = nil, time.Now(), false
		if isServed {
			delete(d.watch, k)
			delete(d.clear, k)
			d.probed[k] = reason
		}
		d.probeMu.Unlock()
		if isServed {
			d.rebuild()
			// The last hits are still on their way to becoming decisions.
			select {
			case <-d.ctx.Done():
				return
			case <-time.After(time.Second):
			}
			n := d.release(hits)
			d.log.Warn("the application serves a page where a decoy was; the decoy is disabled and those held for it are let go",
				"decoy", dc.Path, "reason", reason, "decisions_removed", n)
		}
		return
	}
}

// release removes the decisions that decoy hits have led to.
func (d *DeceptionService) release(hits [][]scoring.Key) (removed int) {
	type held struct {
		scope decision.Scope
		value string
	}
	made := map[held]bool{}
	for _, keys := range hits {
		var at netip.Addr
		for _, k := range keys { // the address comes first
			switch k.Kind {
			case scoring.KeyIP:
				at, _ = netip.ParseAddr(k.Val)
				made[held{decision.ScopeIP, k.Val}] = true
			case scoring.KeyCorrelation:
				made[held{decision.ScopeCorrelation, k.Val}] = true
				if at.IsValid() {
					made[held{decision.ScopeClient, decision.ClientValue(at, k.Val)}] = true
				}
			}
		}
	}
	store := d.DecisionStore()
	for _, x := range store.Find(decision.Filter{IncludeShadow: true}, func(x decision.Decision) bool {
		return x.Scenario == decoyScenario && x.Origin != decision.OriginManual && made[held{x.Scope, x.Value}]
	}, len(made)*2) {
		if _, err := store.Delete(context.Background(), x.ID); err == nil {
			removed++
		}
	}
	return removed
}
