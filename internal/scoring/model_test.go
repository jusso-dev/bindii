package scoring

import (
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/modeltest"
)

// plainWindow keeps every event of a key, and works everything out from them.
type plainWindow struct {
	evs []Event
	at  []int64
	// tokens holds, by minute, the session tokens recorded: a late one counts
	// for the latest minute, not for its own.
	tokens map[int64]map[string]bool
	minute int64
}

// churn records an event's session token, and returns how many there were in
// this minute and the one before.
func (w *plainWindow) churn(ev *Event) int {
	if ev.SessionKey == "" {
		return 0
	}
	w.minute = max(w.minute, ev.Time.UnixNano()/int64(time.Minute))
	if w.tokens == nil {
		w.tokens = map[int64]map[string]bool{}
	}
	if w.tokens[w.minute] == nil {
		w.tokens[w.minute] = map[string]bool{}
	}
	w.tokens[w.minute][ev.SessionKey] = true
	all := maps.Clone(w.tokens[w.minute])
	maps.Copy(all, w.tokens[w.minute-1])
	return len(all)
}

func (w *plainWindow) latest() int64 { return slices.Max(w.at) }

// distinct counts the values f gives for the events of the minutes of now and
// the one before. "" does not count.
func (w *plainWindow) distinct(now int64, f func(*Event) []string) (n int, exact bool) {
	all, perMinute := map[string]bool{}, map[int64]map[string]bool{}
	exact = true
	for i, at := range w.at {
		g := at / int64(time.Minute)
		if d := now/int64(time.Minute) - g; d != 0 && d != 1 {
			continue
		}
		for _, v := range f(&w.evs[i]) {
			if v == "" {
				continue
			}
			if perMinute[g] == nil {
				perMinute[g] = map[string]bool{}
			}
			all[v], perMinute[g][v] = true, true
			exact = exact && len(perMinute[g]) <= exactSetMax
		}
	}
	return len(all), exact
}

// decayed adds up the transitions f picks, each worth half as much a minute
// later. f sees an event, the one recorded before it, and the time between.
//
// Those that Bindii answered are left out if held is false.
func (w *plainWindow) decayed(now int64, held bool, f func(prev, cur *Event, gap time.Duration) bool) float64 {
	sum, clock, p := 0.0, int64(0), -1
	for i := range w.evs {
		clock = max(clock, w.at[i]) // time does not run backwards for a late event
		if w.evs[i].ByBindii && !held {
			continue
		}
		if p >= 0 && f(&w.evs[p], &w.evs[i], time.Duration(w.at[i]-w.at[p]).Abs()) {
			sum += math.Exp2(-float64(now-clock) / float64(time.Minute))
		}
		p = i
	}
	return sum
}

func one(s string) []string { return []string{s} }

// check compares a summary with what the events say, and returns what differs.
func (w *plainWindow) check(s *Summary, now int64) string {
	var bad []string
	same := func(name string, got, want any) {
		if got != want {
			bad = append(bad, fmt.Sprintf("%s = %v, want %v", name, got, want))
		}
	}
	count := func(unit time.Duration, slots int64, f func(*Event) bool) (n int) {
		for i, at := range w.at {
			if age := now/int64(unit) - at/int64(unit); age >= 0 && age < slots && f(&w.evs[i]) {
				n++
			}
		}
		return n
	}
	status := func(from, to int) func(*Event) bool {
		return func(ev *Event) bool { return ev.Status >= from && ev.Status <= to }
	}
	// What the application rejects, of the statuses and paths used here.
	rejected := func(ev *Event) bool {
		return !ev.ByBindii && (ev.Status == 404 || ev.Status == 500 || ev.Status == 401 && ev.Path == "/login")
	}
	loaded := func(ev *Event) bool { // by a page
		return ev.IsAsset && !ev.Decoy && !ev.ByBindii && (ev.Status == 200 || ev.Status == 304)
	}
	same("ShortRequests", s.ShortRequests, count(time.Second, 60, status(0, 999)))
	same("ShortErrors", s.ShortErrors, count(time.Second, 60, status(400, 999)))
	same("ShortNotFound", s.ShortNotFound, count(time.Second, 60, status(404, 404)))
	same("ShortRejected", s.ShortRejected, count(time.Second, 60, rejected))
	same("ShortDecoy", s.ShortDecoy, count(time.Second, 60, func(ev *Event) bool { return ev.Decoy }))
	same("ShortLoaded", s.ShortLoaded, count(time.Second, 60, loaded))
	same("ShortHeld", s.ShortHeld, count(time.Second, 60, func(ev *Event) bool { return ev.ByBindii }))
	same("LongRequests", s.LongRequests, count(time.Minute, 30, status(0, 999)))
	same("LongErrors", s.LongErrors, count(time.Minute, 30, status(400, 999)))

	endpoint := func(ev *Event) string { return ev.Method + " " + ev.Path }
	distinct := func(name string, got int, f func(*Event) []string) {
		// Beyond exactSetMax in a minute the count is an estimate.
		if want, exact := w.distinct(now, f); exact {
			same(name, got, want)
		} else if math.Abs(float64(got-want)) > 3+0.15*float64(want) {
			bad = append(bad, fmt.Sprintf("%s = %d, want about %d", name, got, want))
		}
	}
	distinct("DistinctMade", s.DistinctMade, func(ev *Event) []string {
		if ev.Method != "PUT" || ev.Status != 200 || ev.ByBindii {
			return nil
		}
		return one(ev.RawPath)
	})
	established := func(f func(*Event) string) func(*Event) []string {
		return func(ev *Event) []string {
			if !ev.SessionEstablished {
				return nil
			}
			return one(f(ev))
		}
	}
	userAgent := func(ev *Event) string { return ev.Client.UserAgent }
	distinct("DistinctPaths", s.DistinctPaths, func(ev *Event) []string {
		if loaded(ev) {
			return nil
		}
		return one(endpoint(ev))
	})
	distinct("DistinctSigs", s.DistinctSigs, func(ev *Event) []string {
		if loaded(ev) {
			return nil
		}
		return one(fmt.Sprint(endpoint(ev), ev.PayloadHash))
	})
	distinct("DistinctQKeys", s.DistinctQKeys, func(ev *Event) []string { return ev.QueryKeys })
	distinct("DistinctIPs", s.DistinctIPs, func(ev *Event) []string { return one(ev.Client.IP.String()) })
	distinct("DistinctBadIPs", s.DistinctBadIPs, func(ev *Event) []string {
		if s.Key.Kind == KeyIP || s.Key.Kind == KeySession || !rejected(ev) && !ev.Decoy {
			return nil
		}
		return one(ev.Client.IP.String())
	})
	distinct("DistinctSess", s.DistinctSess, established(func(ev *Event) string { return ev.SessionKey }))
	distinct("DistinctUAs", s.DistinctUAs, func(ev *Event) []string { return one(userAgent(ev)) })
	distinct("DistinctEstUAs", s.DistinctEstUAs, established(userAgent))
	distinct("Distinct404", s.Distinct404, func(ev *Event) []string {
		if ev.Status != 404 {
			return nil
		}
		return one(endpoint(ev))
	})

	decayed := func(name string, got, want float64) {
		if math.Abs(got-want) > 1e-6 {
			bad = append(bad, fmt.Sprintf("%s = %v, want %v", name, got, want))
		}
	}
	// Repetitions count only for whoever has tried several things in a row that
	// were new and rejected.
	again, several := make([]bool, len(w.evs)), make([]bool, len(w.evs))
	exact, perMinute := true, map[int64]map[string]bool{} // see Distinct.Has
	var tries []int64                                     // when those came that nothing came together with
	last, took, alone, latest, to := int64(0), time.Duration(0), false, int64(0), ""
	for i := range w.evs {
		cur, minute := &w.evs[i], w.at[i]/int64(time.Minute)
		for j := range i { // two minutes are kept, and an event looks at its own and the one before
			m := w.at[j] / int64(time.Minute)
			if (m == latest || m == latest-1) && (m == minute || m == minute-1) && endpoint(cur) == endpoint(&w.evs[j]) && cur.PayloadHash == w.evs[j].PayloadHash && !loaded(&w.evs[j]) {
				again[i] = true
			}
		}
		latest = max(latest, minute)
		if perMinute[minute] == nil {
			perMinute[minute] = map[string]bool{}
		}
		perMinute[minute][fmt.Sprint(endpoint(cur), cur.PayloadHash)] = true
		exact = exact && len(perMinute[minute]) <= exactSetMax
		if rejected(cur) && !again[i] {
			if to != endpoint(cur) { // each endpoint on its own
				tries, last, took, alone, to = nil, 0, 0, false, endpoint(cur)
			}
			gap := time.Duration(w.at[i] - last).Abs()
			if last != 0 && (gap < 100*time.Millisecond || gap < time.Second && gap < took) {
				if alone {
					tries, alone = tries[:len(tries)-1], false
				}
			} else {
				last, took, alone = max(last, w.at[i]), cur.Took, true // time does not run backwards
				tries = append(tries, last)
			}
		}
		n := 0.0
		for _, at := range tries {
			n += math.Exp2(-float64(max(last, w.at[i])-at) / float64(time.Minute))
		}
		several[i] = n >= 4 && to == endpoint(cur)
	}
	// Without a hash nothing more is known than how similar they are.
	changed := func(prev, cur *Event) Change {
		switch a, b := prev.PayloadHash, cur.PayloadHash; {
		case a != 0 && a == b:
			return Same
		case SignaturesDiffer(prev.PayloadSig, cur.PayloadSig):
			return Different
		case a == 0 || b == 0:
			return Same
		}
		return Similar
	}
	// Retries after a rejection and after an accepted request share the time
	// in which only the first counts in full, so they are told apart later.
	retried := func(afterRejection bool) float64 {
		sum, clock := 0.0, int64(0)
		full, answered := int64(0), int64(0) // of the last one that counted in full
		p := -1                              // the last one that the application answered
		for i := range w.evs {
			clock = max(clock, w.at[i]) // time does not run backwards for a late event
			if w.evs[i].ByBindii {
				continue
			}
			before := p
			if p = i; before < 0 {
				continue
			}
			prev, cur := &w.evs[before], &w.evs[i]
			if time.Duration(w.at[i]-w.at[before]).Abs() > 10*time.Second || endpoint(prev) != endpoint(cur) || changed(prev, cur) == Same {
				continue
			}
			weight := 1.0
			if changed(prev, cur) == Similar {
				weight = 0.1
			} else if since := max(w.at[i]-full, full-w.at[i]); full != 0 && since < int64(time.Second) && since < answered-full {
				weight = 0.1
			} else {
				full, answered = w.at[i], w.at[i]+int64(cur.Took)
			}
			if rejected(prev) == afterRejection && (!afterRejection || !again[i] || several[i]) {
				sum += weight * math.Exp2(-float64(now-clock)/float64(time.Minute))
			}
		}
		return sum
	}
	if exact {
		decayed("RetryLoops", s.RetryLoops, retried(true))
	}
	decayed("MovedOn", s.MovedOn, retried(false))
	decayed("EncodingShifts", s.EncodingShifts, w.decayed(now, false, func(prev, cur *Event, gap time.Duration) bool {
		if !rejected(prev) || gap > 10*time.Second {
			return false
		}
		if prev.Path != cur.Path {
			return prev.Encoding&^EncPercent != cur.Encoding&^EncPercent // the others used here are tricks
		}
		return prev.Encoding != cur.Encoding || rejected(cur) && (prev.Method != cur.Method || prev.ContentType != cur.ContentType)
	}))
	decayed("SeqWalk", s.SeqWalk, w.decayed(now, true, func(prev, cur *Event, _ time.Duration) bool {
		return endpoint(prev) == endpoint(cur) && prev.IDValue != 0 && cur.IDValue != 0 && (cur.IDValue-prev.IDValue == 1 || prev.IDValue-cur.IDValue == 1)
	}))

	var gaps []time.Duration
	step := int64(0) // when the last request came that is not one of a page's many
	for i := range w.at {
		if w.at[i] > step && !loaded(&w.evs[i]) {
			if step != 0 && now-w.at[i] <= int64(time.Minute) {
				gaps = append(gaps, time.Duration(w.at[i]-step))
			}
			step = w.at[i]
		}
	}
	same("Gaps", fmt.Sprint(s.Gaps), fmt.Sprint(gaps[max(0, len(gaps)-gapRing):]))
	recent := func(at time.Time, status int, enc EncodingFlags, sig uint64) string {
		return fmt.Sprint(at.UnixNano(), status, enc, sig)
	}
	var got, want []string
	for _, r := range s.Recent {
		got = append(got, recent(r.At, r.Status, r.Encoding, r.Sig))
	}
	for i := max(0, len(w.evs)-recentRing); i < len(w.evs); i++ {
		if now-w.at[i] <= int64(time.Minute) {
			want = append(want, recent(time.Unix(0, w.at[i]), w.evs[i].Status, w.evs[i].Encoding, w.evs[i].PayloadSig))
		}
	}
	same("Recent", strings.Join(got, "\n"), strings.Join(want, "\n"))
	same("FirstSeen", s.FirstSeen.UnixNano(), w.at[0])
	same("LastSeen", s.LastSeen.UnixNano(), w.latest())
	return strings.Join(bad, "\n")
}

// TestStoreAgainstModel sends random requests, some of which arrive late or
// after a pause, and checks that every tracked key reads as a plain list of its
// events does, and that keys are dropped only for the documented reasons.
func TestStoreAgainstModel(t *testing.T) {
	modeltest.Simulation(t)
	first, end := modeltest.Seeds(t, 60)
	for seed := first; seed < end; seed++ {
		r := rand.New(rand.NewPCG(uint64(seed), 11)) // #nosec G404 -- repeatable test input
		pick := func(list ...string) string { return list[r.IntN(len(list))] }
		size, perIP := maxKinds+r.IntN(20), 2+r.IntN(4)
		s := NewStore(StoreOptions{MaxEntries: size, Shards: 1, MaxSessionsPerIP: perIP})
		model := map[Key]*plainWindow{}
		var used []Key // least recently used first
		use := func(k Key) {
			used = append(slices.DeleteFunc(used, func(x Key) bool { return x == k }), k)
		}
		now := time.Unix(1_800_000_000, r.Int64N(int64(time.Minute)))
		for op := range 300 {
			switch x := r.IntN(100); {
			case x < 2:
				now = now.Add(time.Duration(r.Int64N(int64(45 * time.Minute))))
			case x < 8:
				now = now.Add(time.Duration(r.Int64N(int64(2 * time.Minute))))
			case x < 70:
				now = now.Add(time.Duration(r.Int64N(int64(3 * time.Second))))
			}
			if r.IntN(40) == 0 {
				removed := 0
				for len(used) > 0 && now.Sub(time.Unix(0, model[used[0]].latest())) > 30*time.Minute {
					delete(model, used[0])
					used, removed = used[1:], removed+1
				}
				if got := s.Sweep(now); got != removed {
					t.Fatalf("seed %d, operation %d: swept %d keys, want %d", seed, op, got, removed)
				}
			}
			ev := Event{Time: now, Method: pick("GET", "GET", "POST", "PUT"), Path: pick("/a", "/b", "/c", "/d/{int}", "/e", "/login"), ByBindii: r.IntN(10) == 0,
				Status: []int{0, 200, 200, 302, 304, 401, 404, 404, 500, 503}[r.IntN(10)], Decoy: r.IntN(20) == 0, ContentType: pick("text/plain", "application/json"),
				Encoding: EncodingFlags(r.IntN(3)), PayloadSig: []uint64{0, 1, 0xff, 0xffff}[r.IntN(4)], PayloadHash: r.Uint64N(12) * 0x9e3779b97f4a7c15,
				IDValue: r.Int64N(4), IsAsset: r.IntN(6) == 0, SessionKey: pick("", "s1", "s2", "s3", "s4", "s5", "s6", "s7"), SessionEstablished: r.IntN(2) == 0,
				Client: identity.Client{IP: netip.AddrFrom4([4]byte{192, 0, 2, byte(r.IntN(5))}), UserAgent: pick("", "ua1", "ua2", "ua3")}}
			ev.RawPath = strings.Replace(ev.Path, "{int}", strconv.Itoa(r.IntN(40)), 1)
			for range r.IntN(3) {
				ev.QueryKeys = append(ev.QueryKeys, fmt.Sprint("q", r.IntN(50)))
			}
			ev.Took = time.Duration(r.Int64N(int64(3 * time.Second)))
			if r.IntN(8) == 0 {
				ev.Time = now.Add(-time.Duration(r.Int64N(int64(100 * time.Second)))) // it took long to complete
			}
			keys := []Key{{KeyIP, ev.Client.IP.String()}, {KeyCorrelation, pick("", "c1", "c2")}, {KeySession, ev.SessionKey}, {KeyPrefix, "192.0.2.0/24"}}
			s.Observe(&ev, keys)

			sessions := 0
			for _, k := range keys {
				w := model[k]
				if k.Val == "" || w == nil && k.Kind == KeySession && sessions >= perIP {
					continue // an address that churns sessions gets no more of them
				}
				if w == nil {
					for len(model) >= size {
						delete(model, used[0])
						used = used[1:]
					}
					w = &plainWindow{}
					model[k] = w
				}
				use(k)
				w.evs, w.at = append(w.evs, ev), append(w.at, ev.Time.UnixNano())
				if k.Kind == KeyIP {
					sessions = w.churn(&ev)
				}
			}
			if s.Len() != len(model) {
				t.Fatalf("seed %d, operation %d: %d keys, want %d", seed, op, s.Len(), len(model))
			}
			for k, w := range model {
				later := now.Add(time.Duration(r.Int64N(int64(90 * time.Second))))
				got, ok := s.GetAt(k, later)
				if !ok {
					t.Fatalf("seed %d, operation %d: %s %s was dropped", seed, op, k.Kind, k.Val)
				}
				if bad := w.check(&got, later.UnixNano()); bad != "" {
					t.Fatalf("seed %d, operation %d: %s %s after %d events:\n%s", seed, op, k.Kind, k.Val, len(w.evs), bad)
				}
			}
		}
	}
}
