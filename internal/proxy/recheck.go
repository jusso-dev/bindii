package proxy

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/identity"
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
	// maxPages bounds the pages remembered that only one site has.
	maxPages = 1024
	// decoyScenario is the scenario of every decision for a decoy hit.
	decoyScenario = "bindii/decoy-hit"
)

// decoyWatch is what is known about a decoy since it was last found not to
// be a page of the application.
type decoyWatch struct {
	checked time.Time
	due     bool            // a check is under way, or waits for its time
	hits    []deception.Hit // when, where and by whom
	names   []string        // of the sites on which it was hit
}

// pageAt is where a page takes the place of a decoy: on one site alone, under a
// name that a visitor has asked for. Another visitor may have put it there.
type pageAt struct{ decoy, host string }

// hasPage reports whether a site is known to have a page where a decoy is.
func (d *DeceptionService) hasPage(dc *deception.Decoy, host string) bool {
	p := d.pages.Load()
	return p != nil && (*p)[pageAt{dc.Key(), hostName(hostOnly(host))}]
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
			w.hits = append(w.hits, deception.Hit{Host: h.Host, Keys: h.Keys, Time: h.Time})
		}
		w.name(h.Host)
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

// name remembers a site on which the decoy was hit.
func (w *decoyWatch) name(host string) {
	host = strings.ToLower(host)
	if host == "" || slices.Contains(w.names, host) {
		return
	}
	if len(w.names) >= maxNames {
		w.names = w.names[1:]
	}
	w.names = append(w.names, host)
}

func (d *DeceptionService) recheckDecoy(dc *deception.Decoy, w *decoyWatch) {
	k := dc.Key()
	d.probeMu.Lock()
	wait := d.recheckEvery - time.Since(w.checked)
	d.probeMu.Unlock()
	var before []string // the sites that had a page the last time
	for found := 0; ; {
		select {
		case <-d.ctx.Done():
			return
		case <-time.After(max(wait, 0)):
		}
		d.probeMu.Lock()
		cfg, upstreams, names := d.cfg, d.upstreams, slices.Clone(w.names)
		asked := len(w.hits)
		retry := min(recheckRetry, d.recheckEvery)
		d.probeMu.Unlock()
		served, clear, pages, _, _ := probeAll(d.ctx, cfg, names, []*deception.Decoy{dc}, d.known, d.log)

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
		if !isServed && !clear[k] || isServed && (found < 2 || reason == deception.ReasonCatchAll && found < catchAllChecks) ||
			!isServed && before == nil && len(pages[k]) > 0 {
			d.probeMu.Unlock()
			before, wait = pages[k], retry
			continue
		}
		var at []string // the sites that have a page
		// Whoever hit another decoy as well, or this one on another site, is not
		// here for the page. The hits of which this check does not tell are for
		// the next one.
		var visitors, others, next []deception.Hit
		for i, h := range w.hits {
			host := hostName(hostOnly(h.Host))
			switch page := slices.Contains(pages[k], host); {
			case isServed:
				visitors = append(visitors, h)
			case page && slices.Contains(before, host):
				visitors = append(visitors, h)
				if !slices.Contains(at, host) {
					at = append(at, host)
				}
			default:
				others = append(others, h)
				if page || i >= asked {
					next = append(next, h)
				}
			}
		}
		for _, x := range d.watch {
			if x != w {
				others = append(others, x.hits...)
			}
		}
		w.hits, w.names, w.checked, w.due = next, nil, time.Now(), len(next) > 0
		for _, h := range next {
			w.name(h.Host)
		}
		if isServed {
			delete(d.watch, k)
			delete(d.clear, k)
			d.probed[k] = reason
		} else if len(at) > 0 {
			d.addPages(k, at)
		}
		d.probeMu.Unlock()
		if isServed {
			d.rebuild()
		}
		if isServed || len(at) > 0 {
			// The last hits are still on their way to becoming decisions.
			select {
			case <-d.ctx.Done():
				return
			case <-time.After(time.Second):
			}
			n := d.release(visitors, others)
			if isServed {
				d.log.Warn("the application serves a page where a decoy was; the decoy is disabled and those held for it are let go",
					"decoy", dc.Path, "reason", reason, "decisions_removed", n)
			} else {
				d.log.Warn("a site has a page where a decoy was; it has no such decoy any more and those held for it there are let go",
					"decoy", dc.Path, "sites", deception.Sanitise(strings.Join(at, " "), 256), "decisions_removed", n)
			}
		}
		if isServed || len(next) == 0 {
			return
		}
		d.probeMu.Lock()
		wait, found, before = d.recheckEvery, 0, nil
		d.probeMu.Unlock()
	}
}

// addPages records the sites that have a page where a decoy is. The caller holds
// probeMu.
func (d *DeceptionService) addPages(decoy string, hosts []string) {
	all := map[pageAt]bool{}
	if p := d.pages.Load(); p != nil {
		all = maps.Clone(*p)
	}
	for _, h := range hosts {
		if len(all) >= maxPages {
			for x := range all { // any; it is found again
				delete(all, x)
				break
			}
		}
		all[pageAt{decoy, h}] = true
	}
	d.pages.Store(&all)
}

// release removes the decisions that visitors' hits have led to, but not older
// ones, nor those that the hits of others would have led to as well.
func (d *DeceptionService) release(visitors, others []deception.Hit) (removed int) {
	type held struct {
		scope decision.Scope
		value string
	}
	each := func(hits []deception.Hit, f func(held, time.Time)) {
		for _, h := range hits {
			var at netip.Addr
			for _, k := range h.Keys { // the address comes first
				switch k.Kind {
				case scoring.KeyIP:
					at, _ = netip.ParseAddr(k.Val)
					f(held{decision.ScopeIP, k.Val}, h.Time)
					if n := identity.HostNet(at); !n.IsSingleIP() {
						f(held{decision.ScopeCIDR, n.String()}, h.Time) // see scenario.Match
					}
				case scoring.KeyCorrelation:
					f(held{decision.ScopeCorrelation, k.Val}, h.Time)
					if at.IsValid() {
						f(held{decision.ScopeClient, decision.ClientValue(at, k.Val)}, h.Time)
					}
				}
			}
		}
	}
	made := map[held]time.Time{} // since when
	each(visitors, func(x held, at time.Time) {
		if t, ok := made[x]; !ok || at.Before(t) {
			made[x] = at
		}
	})
	each(others, func(x held, _ time.Time) { delete(made, x) })
	store := d.DecisionStore()
	for _, x := range store.Find(decision.Filter{IncludeShadow: true}, func(x decision.Decision) bool {
		since, ok := made[held{x.Scope, x.Value}]
		return ok && x.Scenario == decoyScenario && x.Origin != decision.OriginManual && !x.CreatedAt.Before(since)
	}, len(made)*2) {
		if _, err := store.Delete(context.Background(), x.ID); err == nil {
			removed++
		}
	}
	return removed
}
