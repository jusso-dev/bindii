package actors

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBuildDeterministicAndLabelled(t *testing.T) {
	specs := []Spec{{Type: "browser", Count: 3}, {Type: "proxy_rotator", Count: 2, IPsEach: 5}, {Type: "crawler", Count: 1}}
	a1, err := Build(specs, 42)
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := Build(specs, 42)
	a3, _ := Build(specs, 43)
	sameAs := func(x, y []*Actor) bool {
		for i := range x {
			if x[i].ID != y[i].ID || x[i].UA != y[i].UA || x[i].AcceptLang != y[i].AcceptLang || x[i].IPs[0] != y[i].IPs[0] {
				return false
			}
		}
		return true
	}
	if !sameAs(a1, a2) {
		t.Fatal("same seed, different actors")
	}
	if sameAs(a1[3:5], a3[3:5]) {
		t.Fatal("different seed, identical agent fingerprints")
	}
	seen := map[string]bool{}
	for _, a := range a1 {
		if a.Label != Types[a.Type] {
			t.Fatalf("%s labelled %s", a.ID, a.Label)
		}
		for _, ip := range a.IPs {
			if seen[ip.String()] {
				t.Fatalf("address %s reused", ip)
			}
			seen[ip.String()] = true
		}
	}
	if len(a1[3].IPs) != 5 {
		t.Fatalf("proxy rotator addresses: %d", len(a1[3].IPs))
	}
	if !strings.HasPrefix(a1[5].IPs[0].String(), "66.249.66.") {
		t.Fatalf("crawler address %s", a1[5].IPs[0])
	}
	if _, err := Build([]Spec{{Type: "exploit", Count: 1}}, 1); err == nil {
		t.Fatal("unknown actor type accepted")
	}
	// Every listed type has a runner.
	for typ := range Types {
		if runners[typ] == nil {
			t.Fatalf("no runner for %s", typ)
		}
	}
}

// Each actor type generates requests of the expected shape against a test
// server, with its source address and actor id on every request.
func TestActorsGenerateTraffic(t *testing.T) {
	var mu sync.Mutex
	got := map[string][]*http.Request{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got[r.Header.Get("X-Harness-Actor")] = append(got[r.Header.Get("X-Harness-Actor")], r)
		mu.Unlock()
		if r.URL.Path == "/.env" {
			_, _ = io.WriteString(w, "AWS_ACCESS_KEY_ID=AKIATESTCANARY0001\n")
			return
		}
		w.WriteHeader(http.StatusUnprocessableEntity)
	}))
	defer srv.Close()
	var specs []Spec
	for typ := range Types {
		specs = append(specs, Spec{Type: typ, Count: 1, IPsEach: 3, UsersEach: 2})
	}
	acts, err := Build(specs, 7)
	if err != nil {
		t.Fatal(err)
	}
	planned := map[string]int{}
	for _, a := range acts {
		planned[a.ID] = len(a.IPs)
	}
	rec := &Recorder{}
	env := &Env{Target: srv.URL, Client: srv.Client(), Recorder: rec, Timeout: time.Second, Speed: 0.01}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go func() { // a second and a half, and until each has sent something, but the machine may be busy
		for all := false; !all && ctx.Err() == nil; {
			time.Sleep(1500 * time.Millisecond)
			mu.Lock()
			all = !slices.ContainsFunc(acts, func(a *Actor) bool { return len(got[a.ID]) == 0 })
			mu.Unlock()
		}
		cancel()
	}()
	var wg sync.WaitGroup
	for _, a := range acts {
		wg.Add(1)
		go func(a *Actor) { defer wg.Done(); a.Run(ctx, env) }(a)
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	// The address plan is fixed at Build: actors never add addresses at
	// run time (they would belong to other actors and miss the labels).
	for _, a := range acts {
		if len(a.IPs) != planned[a.ID] {
			t.Errorf("%s changed its addresses at run time", a.ID)
		}
		if (a.Type == "canary_replayer" && len(a.IPs) != 2) || (a.Type == "adaptive" && len(a.IPs) != 4) {
			t.Errorf("%s: %d addresses", a.ID, len(a.IPs))
		}
	}
	for _, a := range acts {
		rs := got[a.ID]
		if len(rs) == 0 {
			t.Errorf("%s sent nothing", a.ID)
			continue
		}
		if xff := rs[0].Header.Get("X-Forwarded-For"); xff == "" {
			t.Errorf("%s: no source address", a.ID)
		}
	}
	find := func(prefix string) []*http.Request {
		for id, rs := range got {
			if strings.HasPrefix(id, prefix) {
				return rs
			}
		}
		return nil
	}
	// The proxy rotator uses several addresses; the canary replayer
	// presents the canary it read from another address.
	addrs := map[string]bool{}
	for _, r := range find("proxy_rotator") {
		addrs[r.Header.Get("X-Forwarded-For")] = true
	}
	if len(addrs) < 2 {
		t.Errorf("proxy rotator used %d addresses", len(addrs))
	}
	replayed := false
	canary := find("canary_replayer")
	for _, r := range canary {
		if strings.Contains(r.Header.Get("Authorization"), "AKIATESTCANARY0001") {
			replayed = true
			if r.Header.Get("X-Forwarded-For") == canary[0].Header.Get("X-Forwarded-For") {
				t.Error("canary replayed from the address that read it")
			}
			if r.Header.Get("User-Agent") == canary[0].Header.Get("User-Agent") {
				t.Error("canary replayed with the fingerprint that read it")
			}
		}
	}
	if !replayed {
		t.Error("canary not replayed")
	}
	for _, r := range find("decoy_seeker") {
		if r.URL.Path == "/.env" {
			return
		}
	}
	t.Error("decoy seeker did not request a decoy")
}

func TestIsTarpitPage(t *testing.T) {
	full := TarpitPrefix + " while we prepare your request.</p></body></html>"
	for _, tc := range []struct {
		body string
		held time.Duration
		want bool
	}{
		{full, 10 * time.Millisecond, true},
		{TarpitPrefix[:20], 8 * time.Second, true}, // a partial drip over a held connection
		{TarpitPrefix[:20], 5 * time.Millisecond, false},
		{"<!doctype html><html><head><title>Home</title>", 8 * time.Second, false}, // the upstream
		{"", 8 * time.Second, false},
	} {
		if got := isTarpitPage(tc.body, tc.held); got != tc.want {
			t.Errorf("%q held %s: %v", tc.body, tc.held, got)
		}
	}
}
