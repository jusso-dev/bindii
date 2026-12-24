package decision

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

const modelSize = 15 // small, so that it is often full

// rows is a Persister that keeps what a database would.
type rows map[int64]Decision

func (r rows) Upsert(d Decision) { r[d.ID] = d }
func (r rows) Remove(id int64)   { delete(r, id) }

// follower holds decisions as a bouncer does: snapshots replace them,
// deltas delete and then add.
type follower struct {
	f      Filter
	cursor int64
	set    map[int64]Decision
}

func (b *follower) sync(t *testing.T, s *Store, limit int) {
	d, err := s.Changes(b.cursor, b.f, limit)
	if errors.Is(err, ErrCursorExpired) {
		list, cur := s.Snapshot(b.f)
		b.cursor, b.set = cur, map[int64]Decision{}
		for _, x := range list {
			b.set[x.ID] = x
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	b.cursor = d.Cursor
	for _, x := range d.Deleted {
		delete(b.set, x.ID)
	}
	for _, x := range d.New {
		b.set[x.ID] = x
	}
}

func render(list []Decision, now time.Time) string {
	var out []string
	for _, d := range list {
		if d.ExpiresAt.After(now) {
			out = append(out, fmt.Sprint(d.ID, d.Scope, d.Value, d.Action, d.Origin, d.Except, d.ExpiresAt.Unix()))
		}
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// covers says whether d is about the client, read off the documentation.
func covers(d Decision, c identity.Client, session string) bool {
	switch d.Scope {
	case ScopeIP:
		return c.IP.String() == d.Value
	case ScopeCIDR:
		return netip.MustParsePrefix(d.Value).Contains(c.IP)
	case ScopeCorrelation:
		return c.CorrelationKey == d.Value && !c.CommonKey
	case ScopeSession:
		return session == d.Value
	case ScopeJA4:
		return c.JA4 == d.Value
	case ScopeASN:
		return fmt.Sprint(c.ASN) == d.Value
	}
	return false
}

// TestStoreAgainstModel runs random operations and checks after each one
// that lookups find what a plain search finds, and that bouncers which
// follow the changes, at whatever pace, hold what a snapshot would give
// them. The clock moves with the operations.
func TestStoreAgainstModel(t *testing.T) {
	seeds, steps := 40, 400
	if s := os.Getenv("MODEL_SEEDS"); s != "" {
		if _, err := fmt.Sscan(s, &seeds); err != nil {
			t.Fatal(err)
		}
	}
	for seed := range seeds {
		r := rand.New(rand.NewPCG(uint64(seed), 7)) // #nosec G404 -- repeatable test input
		now := time.Unix(1_800_000_000, 0)
		db, boot := rows{}, int64(1)
		allowed := map[string]bool{}
		exempt := func(d Decision) (bool, []string) {
			switch d.Scope {
			case ScopeIP:
				return allowed[d.Value], nil
			case ScopeCIDR:
				var except []string
				for a := range allowed {
					if netip.MustParsePrefix(d.Value).Contains(netip.MustParseAddr(a)) {
						except = append(except, a+"/32")
					}
				}
				return false, except
			}
			return false, nil
		}
		shadowMode, forced := false, false
		var s *Store
		start := func() {
			list := make([]Decision, 0, len(db))
			for id, d := range db {
				if d.ExpiresAt.After(now) {
					list = append(list, d)
				} else {
					delete(db, id) // as DB.Load does
				}
			}
			slices.SortFunc(list, func(a, b Decision) int { return int(a.ID - b.ID) })
			s = NewStore(Options{MaxDecisions: modelSize, Now: func() time.Time { return now }, Persister: db, Initial: list, Boot: boot})
			s.SetExempt(exempt)
			s.Reexempt()
			s.SetEnforcement(shadowMode, forced)
			boot++
		}
		start()
		ip := func() string { return fmt.Sprintf("10.0.%d.%d", r.IntN(2), r.IntN(4)) }
		bouncers := []*follower{{f: Filter{}}, {f: Filter{Scopes: []Scope{ScopeIP, ScopeCIDR}}}, {f: Filter{IncludeShadow: true}}, {f: Filter{Origins: []string{OriginManual}}}}
		var trace []string
		fail := func(format string, args ...any) {
			t.Helper()
			t.Fatalf("seed %d: %s\nlast operations:\n%s", seed, fmt.Sprintf(format, args...), strings.Join(trace[max(0, len(trace)-25):], "\n"))
		}
		for range steps {
			op := ""
			switch k := r.IntN(100); {
			case k < 45:
				d := Decision{Action: []string{"log", "challenge", "tarpit", "block"}[r.IntN(4)], Shadow: r.IntN(4) == 0,
					Origin: []string{OriginManual, OriginScoring, OriginFeed, OriginCollab, OriginDecoy}[r.IntN(5)], CreatedAt: now,
					ExpiresAt: now.Add(time.Duration(1+r.IntN(300)) * time.Second)}
				d.EnforceInShadow = d.Origin == OriginManual && r.IntN(4) == 0
				switch r.IntN(6) {
				case 0, 1:
					d.Scope, d.Value = ScopeIP, ip()
				case 2:
					d.Scope, d.Value = ScopeCIDR, fmt.Sprintf("%s/%d", ip(), []int{16, 24, 30, 31, 32}[r.IntN(5)])
				case 3:
					d.Scope, d.Value = ScopeCorrelation, fmt.Sprint("corr", r.IntN(3))
				case 4:
					d.Scope, d.Value = ScopeSession, fmt.Sprint("sess", r.IntN(3))
				case 5:
					d.Scope, d.Value = ScopeASN, fmt.Sprint(64500+r.IntN(3))
				}
				before := maps.Clone(db)
				got, err := s.Add(context.Background(), d)
				if err != nil && !errors.Is(err, ErrFull) {
					fail("add %+v: %v", d, err)
				}
				checkAdd(before, db, d, got, err, now, fail)
				op = fmt.Sprintf("add %s %s %s %s shadow=%v eis=%v for %s -> %d %v", d.Scope, d.Value, d.Action, d.Origin, d.Shadow, d.EnforceInShadow, d.ExpiresAt.Sub(now), got.ID, err)
			case k < 60:
				if list, _ := s.Snapshot(Filter{IncludeShadow: true}); len(list) > 0 {
					id := list[r.IntN(len(list))].ID
					_, err := s.Delete(context.Background(), id)
					op = fmt.Sprint("delete ", id, " ", err)
				}
			case k < 72:
				now = now.Add(time.Duration(r.IntN(60)) * time.Second)
				op = "time passes"
			case k < 80:
				op = fmt.Sprint("sweep ", s.Sweep())
				for _, d := range db {
					if !d.ExpiresAt.After(now) {
						fail("the sweep left %+v", d)
					}
				}
			case k < 86:
				shadowMode, forced = r.IntN(2) == 0, r.IntN(3) == 0
				s.SetEnforcement(shadowMode, forced)
				op = fmt.Sprint("shadow mode ", shadowMode, ", forced ", forced)
			case k < 94:
				a := ip()
				allowed[a] = !allowed[a]
				if !allowed[a] {
					delete(allowed, a)
				}
				if r.IntN(2) == 0 {
					s.Reexempt()
				} else {
					s.ReexemptAddr(netip.MustParseAddr(a))
				}
				op = fmt.Sprint("allowlist ", a, " ", allowed[a])
			case k < 96:
				start()
				op = "restart"
			}
			trace = append(trace, op)

			for i, b := range bouncers {
				if b.set == nil {
					b.set = map[int64]Decision{}
				}
				if r.IntN(3) != 0 {
					continue // falls behind
				}
				for {
					b.sync(t, s, 1+r.IntN(5))
					if b.cursor == s.Cursor() {
						break
					}
				}
				list, _ := s.Snapshot(b.f)
				held := make([]Decision, 0, len(b.set))
				for _, d := range b.set {
					held = append(held, d)
				}
				if h, w := render(held, now), render(list, now); h != w {
					fail("bouncer %d holds\n%s\nand should hold\n%s", i, h, w)
				}
			}

			// What bouncers enforce, worked out from the documentation.
			var visible []Decision
			for _, d := range db {
				exempted, _ := exempt(d)
				switch {
				case d.Shadow || !d.ExpiresAt.After(now):
				case d.EnforceInShadow:
					visible = append(visible, d)
				case !exempted && !shadowMode && (!forced || d.Origin == OriginManual):
					visible = append(visible, d)
				}
			}
			if list, _ := s.Snapshot(Filter{}); render(list, now) != render(visible, now) {
				fail("bouncers see\n%s\nand should see\n%s", render(list, now), render(visible, now))
			}

			c := identity.Client{IP: netip.MustParseAddr(ip()), CorrelationKey: fmt.Sprint("corr", r.IntN(4)), CommonKey: r.IntN(4) == 0, ASN: uint32(64500 + r.IntN(4))}
			session := fmt.Sprint("sess", r.IntN(4))
			got, always, found := s.Match(c, session, now, Skip{})
			var best, bestAlways *Decision
			all, _ := s.Snapshot(Filter{IncludeShadow: true})
			for _, d := range all {
				if !covers(d, c, session) {
					continue
				}
				if best == nil || Priority(d, *best) {
					best = &d
				}
				if d.EnforceInShadow && d.Action != "log" && (bestAlways == nil || Priority(d, *bestAlways)) {
					bestAlways = &d
				}
			}
			if found != (best != nil) {
				fail("lookup of %+v found %v, a search %+v", c, found, best)
			}
			// Decisions of equal priority are interchangeable.
			if found && (Priority(got, *best) || Priority(*best, got)) {
				fail("lookup of %+v gave %+v, a search %+v", c, got, *best)
			}
			if found && !got.EnforceInShadow && (always != nil) != (bestAlways != nil) {
				fail("lookup of %+v gave %+v as always enforced, a search %+v", c, always, bestAlways)
			}
		}
	}
}

// checkAdd compares the database before and after an add.
func checkAdd(before, after rows, d, got Decision, err error, now time.Time, fail func(string, ...any)) {
	_ = Normalise(&d)  // as Add does
	var same *Decision // the live decision it repeats
	weakest := -1      // the tier an eviction would take from; expired ones go first
	for _, x := range before {
		if KeyOf(x) == KeyOf(d) && x.ExpiresAt.After(now) {
			same = &x
		}
		t := tierOf(x)
		if !x.ExpiresAt.After(now) {
			t = tierFeed
		}
		if weakest < 0 || t < weakest {
			weakest = t
		}
	}
	if err != nil {
		if len(before) < modelSize || weakest <= tierOf(d) && weakest != tierManual {
			fail("refused %+v although there was room or something to evict", d)
		}
		return
	}
	if same != nil {
		if got.ID != same.ID || got.ExpiresAt.Before(d.ExpiresAt) && !d.Shadow || got.Shadow && !d.Shadow ||
			d.EnforceInShadow && !got.EnforceInShadow || same.Origin == OriginManual && (!same.Shadow || d.Shadow) && got.Origin != OriginManual {
			fail("%+v on top of %+v gave %+v", d, *same, got)
		}
		return
	}
	if got.Shadow != d.Shadow || got.Origin != d.Origin || got.EnforceInShadow != d.EnforceInShadow || !got.ExpiresAt.Equal(d.ExpiresAt) || got.ID == 0 {
		fail("new decision %+v became %+v", d, got)
	}
	for id, x := range before {
		if _, kept := after[id]; kept || KeyOf(x) == KeyOf(d) || !x.ExpiresAt.After(now) {
			continue
		}
		// Evicted: nothing weaker, or of its kind and ending sooner, was left.
		for _, y := range after {
			if y.ID != got.ID && (tierOf(y) < tierOf(x) || tierOf(y) == tierOf(x) && y.ExpiresAt.Before(x.ExpiresAt)) {
				fail("evicted %+v but kept %+v", x, y)
			}
		}
	}
}
