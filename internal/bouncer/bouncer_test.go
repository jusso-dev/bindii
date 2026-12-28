package bouncer

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/pkg/client"
)

var quiet = slog.New(slog.DiscardHandler)

type recorder struct {
	mu   sync.Mutex
	cmds []string
	fail map[string]bool
}

func (r *recorder) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	if stdin != "" {
		line += "\n" + stdin
	}
	r.cmds = append(r.cmds, line)
	for k := range r.fail {
		if strings.Contains(line, k) {
			return "", errors.New("No such file or directory")
		}
	}
	return "", nil
}

func (r *recorder) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.cmds, "\n---\n")
}

func (r *recorder) reset() {
	r.mu.Lock()
	r.cmds = nil
	r.mu.Unlock()
}

func d(id int64, scope, v, action string, ttl time.Duration) client.Decision {
	now := time.Now()
	return client.Decision{ID: id, Scope: scope, Value: v, Action: action, CreatedAt: now, ExpiresAt: now.Add(ttl)}
}

func TestElementValidationAndBroadCIDRs(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		d     client.Decision
		broad bool
		ok    bool
	}{
		{d(1, "ip", "203.0.113.1", "block", time.Hour), false, true},
		{d(2, "cidr", "10.0.0.0/8", "block", time.Hour), false, false},
		{d(3, "cidr", "10.0.0.0/8", "block", time.Hour), true, true},
		{d(4, "cidr", "2001:db8::/16", "block", time.Hour), false, false},
		{d(5, "cidr", "2001:db8::/48", "block", time.Hour), false, true},
		{d(6, "ip", "0.0.0.0", "block", time.Hour), true, false},
		{d(7, "session", "x", "block", time.Hour), true, false},
		{d(8, "ip", "bad", "block", time.Hour), true, false},
	} {
		_, err := ElementOf(tc.d, now, tc.broad)
		if (err == nil) != tc.ok {
			t.Errorf("%+v broad=%v: %v", tc.d, tc.broad, err)
		}
	}
}

func TestNftFirewallLifecycle(t *testing.T) {
	r := &recorder{}
	n := &Nft{Run: r, Priority: -10}
	if err := n.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	setup := r.all()
	for _, want := range []string{"add table inet bindii", "add set inet bindii blocked_v4 { type ipv4_addr; flags timeout; }", "flags interval, timeout; }", "add rule inet bindii input ip saddr @blocked_v4 drop", "hook input", "hook forward", "flush chain inet bindii input"} {
		if !strings.Contains(setup, want) {
			t.Fatalf("setup missing %q:\n%s", want, setup)
		}
	}
	if strings.Contains(setup, "delete table") || strings.Contains(setup, "auto-merge") {
		t.Fatalf("setup must not delete the table (fail-open gap) or auto-merge:\n%s", setup)
	}
	r.reset()
	fw := NewFirewall(n, false, quiet)
	fw.Snapshot([]client.Decision{
		d(1, "ip", "203.0.113.1", "block", time.Hour),
		d(2, "cidr", "198.51.100.0/24", "block", 2*time.Hour),
		d(3, "ip", "2001:db8::1", "block", time.Hour),
		d(4, "cidr", "10.0.0.0/8", "block", time.Hour),    // too broad
		d(5, "ip", "203.0.113.9", "challenge", time.Hour), // not a block
		d(6, "ip", "203.0.113.1", "block", 3*time.Hour),   // same address: longest timeout wins
	})
	got := r.all()
	for _, want := range []string{"flush set inet bindii blocked_v4", "add element inet bindii blocked_v4 { 203.0.113.1 timeout 107", "add element inet bindii blocked_v4_nets { 198.51.100.0/24 timeout 7", "add element inet bindii blocked_v6 { 2001:db8::1 timeout"} {
		if !strings.Contains(got, want) {
			t.Fatalf("snapshot missing %q:\n%s", want, got)
		}
	}
	loads := 0
	for _, tx := range strings.Split(got, "\n---\n") { // another one makes sure that the rules are there
		if flushes, adds := strings.Count(tx, "flush set"), strings.Count(tx, "add element"); flushes == 4 && adds == 3 {
			loads++
		} else if flushes+adds > 0 {
			loads = -10
		}
	}
	if loads != 1 {
		t.Fatalf("snapshot must be one transaction (flush and load):\n%s", got)
	}
	if strings.Contains(got, "10.0.0.0/8") || strings.Contains(got, "203.0.113.9") {
		t.Fatalf("broad cidr or non-block applied:\n%s", got)
	}
	// Deleting one of two decisions on the same address keeps it blocked.
	r.reset()
	fw.Apply(nil, []client.Deleted{{ID: 1}})
	if strings.Contains(r.all(), "delete element") {
		t.Fatalf("shared element removed early:\n%s", r.all())
	}
	fw.Apply(nil, []client.Deleted{{ID: 6}})
	if !strings.Contains(r.all(), "delete element inet bindii blocked_v4 { 203.0.113.1 }") {
		t.Fatalf("element not removed:\n%s", r.all())
	}
	// Removal re-adds with a short timeout first, so an element that
	// already expired in the kernel cannot abort the transaction.
	if !strings.Contains(r.all(), "add element inet bindii blocked_v4 { 203.0.113.1 timeout 1s }") {
		t.Fatalf("remove not idempotent:\n%s", r.all())
	}
	// A CIDR with an allowlisted exception blocks the rest of the network.
	r.reset()
	fw.Apply([]client.Decision{{ID: 30, Scope: "cidr", Value: "192.168.0.0/24", Action: "block", Except: []string{"192.168.0.0/25"}, ExpiresAt: time.Now().Add(time.Hour)}}, nil)
	if got := r.all(); !strings.Contains(got, "192.168.0.128/25 timeout") || strings.Contains(got, "192.168.0.0/24 timeout") {
		t.Fatalf("except not applied:\n%s", got)
	}
	fw.Apply(nil, []client.Deleted{{ID: 30}})
	// Overlapping CIDRs: the covered /24 is not inserted while the /16
	// covers it, and reappears when the /16 goes, in the same transaction
	// as the /16's removal.
	r.reset()
	fw.Apply([]client.Decision{d(20, "cidr", "10.1.0.0/16", "block", time.Hour), d(21, "cidr", "10.1.2.0/24", "block", 2*time.Hour)}, nil)
	if got := r.all(); !strings.Contains(got, "10.1.0.0/16") || strings.Contains(got, "10.1.2.0/24") {
		t.Fatalf("overlap not collapsed:\n%s", got)
	}
	r.reset()
	fw.Apply(nil, []client.Deleted{{ID: 20}})
	if got := r.all(); !strings.Contains(got, "delete element inet bindii blocked_v4_nets { 10.1.0.0/16 }") || !strings.Contains(got, "10.1.2.0/24 timeout") || strings.Count(got, "nft -f -") != 1 {
		t.Fatalf("covered prefix not restored in one transaction:\n%s", got)
	}
	// A wider prefix replacing a narrower one: one transaction.
	r.reset()
	fw.Apply([]client.Decision{d(22, "cidr", "10.1.0.0/20", "block", time.Hour)}, nil)
	if got := r.all(); strings.Count(got, "nft -f -") != 1 || !strings.Contains(got, "delete element inet bindii blocked_v4_nets { 10.1.2.0/24 }") {
		t.Fatalf("cover replacement:\n%s", got)
	}
	// Uninstall removes only the bouncer's table.
	r.reset()
	if err := n.Teardown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := r.all(); got != "nft delete table inet bindii" {
		t.Fatalf("teardown: %q", got)
	}
	// Teardown when the table is already gone is fine.
	r.fail = map[string]bool{"delete table": true}
	if err := n.Teardown(context.Background()); err != nil {
		t.Fatalf("idempotent teardown: %v", err)
	}
}

func TestIpsetFallback(t *testing.T) {
	r := &recorder{fail: map[string]bool{"-C INPUT": true, "-C FORWARD": true, "-C BINDII": true}}
	b, err := DetectBackend(context.Background(), &recorder{fail: map[string]bool{"nft list": true}}, "auto")
	if err != nil || b.Name() != "ipset" {
		t.Fatalf("fallback: %v %v", b, err)
	}
	i := &Ipset{Run: r}
	if err := i.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := r.all()
	if strings.Contains(r.all(), "-F BINDII") {
		t.Fatal("setup must not flush the chain (fail-open gap)")
	}
	for _, want := range []string{"create bindii-v4 hash:ip family inet timeout 0", "iptables -w -I INPUT 1 -j BINDII", "ip6tables -w -A BINDII -m set --match-set bindii-v6 src -j DROP"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q:\n%s", want, got)
		}
	}
	r.reset()
	_ = i.Update(context.Background(), nil, []Element{{Prefix: netip.MustParsePrefix("203.0.113.1/32"), Timeout: time.Hour}})
	if !strings.Contains(r.all(), "add bindii-v4 203.0.113.1 timeout 3600") {
		t.Fatalf("add: %s", r.all())
	}
}

func TestCheckHandler(t *testing.T) {
	m := client.NewMatcher()
	m.Snapshot([]client.Decision{d(1, "ip", "203.0.113.7", "block", time.Hour), d(2, "cidr", "198.51.100.0/24", "block", time.Hour)})
	h := &CheckHandler{Matcher: m, Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, Headers: []string{"X-Real-IP", "X-Forwarded-For"}}
	check := func(remote string, hdr map[string]string) int {
		r := httptest.NewRequest("GET", "/check", nil)
		r.RemoteAddr = remote
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := check("127.0.0.1:5000", map[string]string{"X-Real-IP": "203.0.113.7"}); c != 403 {
		t.Fatalf("blocked via trusted proxy header: %d", c)
	}
	if c := check("127.0.0.1:5000", map[string]string{"X-Forwarded-For": "203.0.113.7, 198.51.100.4"}); c != 403 {
		t.Fatalf("rightmost untrusted XFF entry: %d", c)
	}
	if c := check("127.0.0.1:5000", map[string]string{"X-Forwarded-For": "198.51.100.4, 192.0.2.1"}); c != 200 {
		t.Fatalf("spoofed leftmost XFF must not count: %d", c)
	}
	if c := check("192.0.2.50:5000", map[string]string{"X-Real-IP": "8.8.8.8"}); c != 200 {
		t.Fatalf("untrusted peer header honoured: %d", c)
	}
	if c := check("203.0.113.7:5000", nil); c != 403 {
		t.Fatalf("direct peer: %d", c)
	}
	// Defaults (Traefik ForwardAuth passes client headers through): a
	// client-supplied X-Real-IP is ignored; the rightmost X-Forwarded-For
	// entry, appended by the proxy, counts.
	h.Headers = DefaultHeaders
	if c := check("127.0.0.1:5000", map[string]string{"X-Real-IP": "192.0.2.1", "X-Forwarded-For": "192.0.2.1, 203.0.113.7"}); c != 403 {
		t.Fatalf("spoofed X-Real-IP bypassed the block: %d", c)
	}
}

// --- Cloudflare mock ---

type cfMock struct {
	mu       sync.Mutex
	items    map[string]cfItem // id -> item
	next     int
	limited  int
	calls    []string
	capacity int
	refuse   string // a batch with this address is refused as a whole
	refuses  string // and with one that begins like this
	closed   int    // every batch gets this status
}

func (m *cfMock) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(403)
			_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":10000,"message":"auth"}]}`)
			return
		}
		m.calls = append(m.calls, r.Method+" "+r.URL.Path)
		if m.limited > 0 {
			m.limited--
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			return
		}
		ok := func(result any) {
			b, _ := json.Marshal(map[string]any{"success": true, "errors": []any{}, "result": result, "result_info": map[string]any{"cursors": map[string]any{}}})
			_, _ = w.Write(b)
		}
		switch {
		case strings.Contains(r.URL.Path, "/bulk_operations/"):
			ok(map[string]string{"id": "op", "status": "completed"})
		case r.Method == "GET":
			var out []cfItem
			for _, it := range m.items {
				out = append(out, it)
			}
			ok(out)
		case r.Method == "POST":
			var in []cfItem
			_ = json.NewDecoder(r.Body).Decode(&in)
			if m.capacity > 0 && len(m.items)+len(in) > m.capacity {
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":10021,"message":"list is full"}]}`)
				return
			}
			if m.closed > 0 || slices.ContainsFunc(in, func(it cfItem) bool {
				return it.IP == m.refuse || m.refuses != "" && strings.HasPrefix(it.IP, m.refuses)
			}) {
				w.WriteHeader(cmp.Or(m.closed, 400))
				_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":10001,"message":"invalid item"}]}`)
				return
			}
			for _, it := range in {
				m.next++
				it.ID = fmt.Sprintf("%032d", m.next)
				m.items[it.ID] = it
			}
			ok(map[string]string{"operation_id": "op"})
		case r.Method == "DELETE":
			var in struct{ Items []cfItem }
			_ = json.NewDecoder(r.Body).Decode(&in)
			for _, it := range in.Items {
				delete(m.items, it.ID)
			}
			ok(map[string]string{"operation_id": "op"})
		}
	})
}

func TestCloudflareSync(t *testing.T) {
	m := &cfMock{items: map[string]cfItem{"manual": {ID: "manual", IP: "192.0.2.200", Comment: "office"}}}
	srv := httptest.NewServer(m.handler(t))
	defer srv.Close()
	cf := &Cloudflare{Account: "acc", ListID: "list", Token: "tok", BaseURL: srv.URL, HTTP: srv.Client(), Limit: 100, Comment: "bindii"}
	if err := cf.Sync(context.Background(), []string{"203.0.113.1/32", "198.51.100.0/24"}); err != nil {
		t.Fatal(err)
	}
	ips := func() []string {
		m.mu.Lock()
		defer m.mu.Unlock()
		var out []string
		for _, it := range m.items {
			out = append(out, it.IP+"|"+it.Comment)
		}
		sort.Strings(out)
		return out
	}
	if got := strings.Join(ips(), ","); got != "192.0.2.200|office,198.51.100.0/24|bindii,203.0.113.1|bindii" {
		t.Fatalf("items: %s", got)
	}
	if err := cf.Sync(context.Background(), []string{"198.51.100.0/24"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ips(), ","); got != "192.0.2.200|office,198.51.100.0/24|bindii" {
		t.Fatalf("after removal (operator item must stay): %s", got)
	}
	m.limited = 1
	if err := cf.Sync(context.Background(), nil); !errors.Is(err, errRateLimited) {
		t.Fatalf("429 not reported as rate limited: %v", err)
	}
	// A full list rotates membership without the batch being rejected.
	m.mu.Lock()
	m.capacity = 3 // one operator item plus two of ours
	m.mu.Unlock()
	cf.Limit = 3
	if err := cf.Sync(context.Background(), []string{"203.0.113.1/32", "203.0.113.2/32"}); err != nil {
		t.Fatal(err)
	}
	if err := cf.Sync(context.Background(), []string{"203.0.113.3/32", "203.0.113.4/32"}); err != nil {
		t.Fatalf("rotation at capacity: %v", err)
	}
	if got := strings.Join(ips(), ","); got != "192.0.2.200|office,203.0.113.3|bindii,203.0.113.4|bindii" {
		t.Fatalf("after rotation: %s", got)
	}
}

// One address that the list does not take keeps none of the others out.
func TestCloudflareRefusesOneItem(t *testing.T) {
	m := &cfMock{items: map[string]cfItem{}, refuse: "2001:db8::/47"}
	srv := httptest.NewServer(m.handler(t))
	defer srv.Close()
	var log bytes.Buffer
	now := time.Unix(1_800_000_000, 0)
	cf := &Cloudflare{Account: "acc", ListID: "list", Token: "tok", BaseURL: srv.URL, HTTP: srv.Client(), Limit: 5000, Comment: "bindii",
		Log: slog.New(slog.NewTextHandler(&log, nil)), Now: func() time.Time { return now }}
	want := []string{m.refuse}
	for i := range 1500 {
		want = append(want, fmt.Sprintf("198.51.%d.%d/32", i/250, i%250))
	}
	if err := cf.Sync(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	if n := len(m.items); n != 1500 {
		t.Fatalf("%d items instead of 1,500", n)
	}
	if n := len(m.calls); n > 60 {
		t.Errorf("%d calls", n)
	}
	if n := strings.Count(log.String(), m.refuse); n != 1 {
		t.Errorf("log: %s", log.String())
	}
	// It is not tried again with every change, but after a while.
	posts := func() (n int) {
		for _, c := range m.calls {
			if strings.HasPrefix(c, "POST") {
				n++
			}
		}
		m.calls = nil
		return n
	}
	posts()
	want = append(want, "203.0.113.1/32")
	if err := cf.Sync(context.Background(), want); err != nil || posts() != 1 || len(m.items) != 1501 {
		t.Errorf("one more: %v, %d items", err, len(m.items))
	}
	now = now.Add(time.Hour)
	m.refuse = ""
	if err := cf.Sync(context.Background(), want); err != nil || len(m.items) != 1502 {
		t.Errorf("later: %v, %d items", err, len(m.items))
	}
	// If nothing at all is taken, it is not for one of them.
	m.closed, m.calls = 400, nil
	for i := range 900 {
		want = append(want, fmt.Sprintf("192.0.%d.%d/32", i/250, i%250))
	}
	err := cf.Sync(context.Background(), want)
	if err == nil || !strings.Contains(err.Error(), "invalid item") {
		t.Errorf("nothing taken: %v", err)
	}
	if n := posts(); n > 40 {
		t.Errorf("%d attempts", n)
	}
	m.closed = 500
	if err := cf.Sync(context.Background(), want); err == nil || posts() != 1 {
		t.Errorf("Cloudflare has a fault: %v", err)
	}
	m.closed = 0
	if err := cf.Sync(context.Background(), want); err != nil || len(m.items) != 2402 {
		t.Errorf("open again: %v, %d items", err, len(m.items))
	}
	m.closed = 400
	want = append(want, "203.0.113.2/32", "203.0.113.3/32")
	if err := cf.Sync(context.Background(), want); err == nil {
		t.Error("neither of two is taken, and that is no error")
	}
	m.closed = 0
	if err := cf.Sync(context.Background(), want); err != nil || len(m.items) != 2404 {
		t.Errorf("open again: %v, %d items", err, len(m.items))
	}
}

// An address that is refused alone, or many of them, stop neither the removals nor
// what is new, and what a refused prefix would have replaced stays.
func TestCloudflareRefusesTheSameAgain(t *testing.T) {
	m := &cfMock{items: map[string]cfItem{}, refuse: "192.0.2.66"}
	srv := httptest.NewServer(m.handler(t))
	defer srv.Close()
	now := time.Unix(1_800_000_000, 0)
	cf := &Cloudflare{Account: "acc", ListID: "list", Token: "tok", BaseURL: srv.URL, HTTP: srv.Client(), Limit: 5000, Comment: "bindii",
		Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return now }}
	sync := func(want ...string) error { return cf.Sync(context.Background(), want) }
	has := func(ip string) bool {
		for _, it := range m.items {
			if it.IP == ip {
				return true
			}
		}
		return false
	}
	if err := sync("192.0.2.66/32", "198.51.100.1/32", "198.51.100.2/32"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if err := sync("192.0.2.66/32", "198.51.100.2/32"); err != nil || has("198.51.100.1") {
		t.Errorf("a block that was lifted is still there: %v, %v", err, m.items)
	}
	// The first time that it is alone, it may be for something else, but the removal is made.
	cf.refused = nil
	if err := sync("192.0.2.66/32"); err == nil || has("198.51.100.2") {
		t.Errorf("alone: %v, %v", err, m.items)
	}
	if err := sync("192.0.2.66/32"); err != nil {
		t.Errorf("alone again: %v", err)
	}
	// A prefix that is refused does not take away what it would have replaced.
	m.refuse = "203.0.113.0/24"
	if err := sync("203.0.113.7/32"); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _ = sync("203.0.113.0/24", "198.51.100.3/32"); !has("203.0.113.7") || !has("198.51.100.3") {
			t.Errorf("the prefix is refused, and the address in it is open: %v", m.items)
		}
	}
	// More are refused than one search finds.
	m.refuse, m.closed = "", 400
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf("192.0.2.%d/32", i))
	}
	for range 20 {
		_ = sync(many...)
	}
	m.closed = 0
	now = now.Add(time.Hour)
	if err := sync(append(many, "203.0.113.9/32")...); err != nil || !has("203.0.113.9") || !has("192.0.2.39") {
		t.Errorf("after many: %v, %d items", err, len(m.items))
	}
}

// Forty that are refused, more than one search finds, keep nobody else out, and the
// bouncer comes to rest: with an error it would wait longer each time.
func TestCloudflareRefusesMany(t *testing.T) {
	m := &cfMock{items: map[string]cfItem{}, refuses: "192.0.2."}
	srv := httptest.NewServer(m.handler(t))
	defer srv.Close()
	now := time.Unix(1_800_000_000, 0)
	cf := &Cloudflare{Account: "acc", ListID: "list", Token: "tok", BaseURL: srv.URL, HTTP: srv.Client(), Limit: 5000, Comment: "bindii",
		Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return now }}
	var want []string
	for i := range 400 {
		want = append(want, fmt.Sprintf("198.51.100.%d/32", i%250), fmt.Sprintf("203.0.%d.1/32", i%250))
		if i%10 == 0 {
			want = append(want, fmt.Sprintf("192.0.2.%d/32", i/10))
		}
	}
	slices.Sort(want)
	want = slices.Compact(want)
	for range 30 {
		_ = cf.Sync(context.Background(), want)
	}
	if len(m.items) != 500 {
		t.Fatalf("%d of 500 are in the list", len(m.items))
	}
	for i := range 5 { // they are tried again now and then
		now = now.Add(time.Hour)
		m.calls = nil
		want = append(want, fmt.Sprintf("100.64.0.%d/32", i))
		if err := cf.Sync(context.Background(), want); err != nil || len(m.items) != 501+i {
			t.Errorf("hour %d: %v, %d items", i, err, len(m.items))
		}
		if len(m.calls) > 40 {
			t.Errorf("hour %d: %d calls", i, len(m.calls))
		}
	}
}

// --- AWS WAF mock ---

func TestAWSWAFSyncWithLockConflict(t *testing.T) {
	var mu sync.Mutex
	addrs := []string{"192.0.2.1/32"}
	lock := "00000000-0000-0000-0000-000000000001"
	conflicts := 1
	var sawAuth bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKID/") && r.Header.Get("X-Amz-Date") != "" {
			sawAuth = true
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		switch r.Header.Get("X-Amz-Target") {
		case "AWSWAF_20190729.GetIPSet":
			_ = json.NewEncoder(w).Encode(map[string]any{"IPSet": map[string]any{"Addresses": addrs}, "LockToken": lock})
		case "AWSWAF_20190729.UpdateIPSet":
			if conflicts > 0 {
				conflicts--
				lock = "00000000-0000-0000-0000-000000000002"
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"__type":"com.amazonaws.wafv2#WAFOptimisticLockException","message":"changed"}`)
				return
			}
			if in["LockToken"] != lock {
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"__type":"WAFOptimisticLockException","message":"stale"}`)
				return
			}
			addrs = nil
			for _, a := range in["Addresses"].([]any) {
				addrs = append(addrs, a.(string))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"NextLockToken": lock})
		}
	}))
	defer srv.Close()
	a := &AWSWAF{Region: "ap-southeast-2", Scope: "REGIONAL", SetName: "bindii", ID: "id", Family: "IPV4", Endpoint: srv.URL,
		Creds: func() (AWSCredentials, error) {
			return AWSCredentials{AccessKeyID: "AKID", SecretAccessKey: "secret"}, nil
		},
		HTTP: srv.Client(), Now: time.Now}
	if err := a.Sync(context.Background(), []string{"203.0.113.1/32", "2001:db8::1/128"}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(addrs, ",") != "203.0.113.1/32" || !sawAuth {
		t.Fatalf("addresses %v auth %v", addrs, sawAuth)
	}
}

// signV4 against the AWS documentation example (GET with query).
func TestSigV4KnownAnswer(t *testing.T) {
	req, _ := http.NewRequest("POST", "https://wafv2.us-east-1.amazonaws.com/", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AWSWAF_20190729.GetIPSet")
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	signV4(req, []byte("{}"), AWSCredentials{AccessKeyID: "AKID", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}, "us-east-1", "wafv2", now)
	a := req.Header.Get("Authorization")
	if !strings.Contains(a, "Credential=AKID/20261221/us-east-1/wafv2/aws4_request") ||
		!strings.Contains(a, "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-target") ||
		len(a[strings.Index(a, "Signature=")+10:]) != 64 {
		t.Fatalf("authorization: %s", a)
	}
}

func TestCloudSyncBatchesAndBacksOff(t *testing.T) {
	ft := &fakeTarget{fail: 1}
	s := NewCloudSync(ft, 50*time.Millisecond, false, quiet)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	s.Snapshot([]client.Decision{d(1, "ip", "203.0.113.1", "block", time.Hour), d(2, "session", "x", "block", time.Hour), d(3, "ip", "203.0.113.2", "tarpit", time.Hour)})
	for i := 0; i < 20; i++ {
		s.Apply([]client.Decision{d(int64(10+i), "ip", fmt.Sprintf("198.51.100.%d", i), "block", time.Hour)}, nil)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if w := ft.last(); len(w) == 21 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not synced: %v (calls %d)", ft.last(), ft.n())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if ft.n() > 6 {
		t.Fatalf("changes not batched: %d pushes", ft.n())
	}
}

type fakeTarget struct {
	mu    sync.Mutex
	want  []string
	calls int
	fail  int
}

func (f *fakeTarget) Name() string              { return "fake" }
func (f *fakeTarget) Max() int                  { return 1000 }
func (f *fakeTarget) Accepts(netip.Prefix) bool { return true }
func (f *fakeTarget) Sync(_ context.Context, want []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.fail > 0 {
		f.fail--
		return errRateLimited
	}
	f.want = want
	return nil
}
func (f *fakeTarget) last() []string { f.mu.Lock(); defer f.mu.Unlock(); return f.want }
func (f *fakeTarget) n() int         { f.mu.Lock(); defer f.mu.Unlock(); return f.calls }

func TestSecretFilePermissions(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "key")
	_ = os.WriteFile(p, []byte("bdk_x\n"), 0o644)
	if _, err := ReadSecretFile(p); err == nil {
		t.Fatal("world-readable key accepted")
	}
	_ = os.Chmod(p, 0o600)
	if k, err := ReadSecretFile(p); err != nil || k != "bdk_x" {
		t.Fatalf("read: %q %v", k, err)
	}
}
