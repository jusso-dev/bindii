package observe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/jusso-dev/bindii/internal/config"
)

var evil = "/x\n\r\x1b[31m\"<script>|=\\ a=b end"

func sampleEvent() DecisionEvent {
	return DecisionEvent{Time: time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC), Kind: "detection", RequestID: "r1", Action: "tarpit",
		Outcome: "enforced", Scenario: "bindii/agentic-probe-mutate-retry", Reasons: []string{"retry_loop", evil}, Score: 87,
		ClientIP: "203.0.113.7", ASN: 64500, Country: "AU", JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1", H2: "a1b2c3d4e5f6",
		Correlation: "ck_1", Method: "POST", Path: evil, Status: 200, UserAgent: "agent\nInjected: header", TraceID: "abc"}
}

func TestFormatsEscapeAttackerStrings(t *testing.T) {
	for _, f := range []string{"json", "ecs", "cef"} {
		line := FormatDecision(f, sampleEvent(), "0.3.0")
		if bytes.ContainsAny(line, "\n\r\x1b") || bytes.Contains(line, []byte(" ")) {
			t.Fatalf("%s: raw control character in %q", f, line)
		}
		if f != "cef" {
			var m map[string]any
			if err := json.Unmarshal(line, &m); err != nil {
				t.Fatalf("%s: not one JSON object: %v", f, err)
			}
		}
	}
}

func TestECSFields(t *testing.T) {
	var m map[string]any
	_ = json.Unmarshal(FormatDecision("ecs", sampleEvent(), "0.3.0"), &m)
	get := func(path string) any {
		var cur any = m
		for _, p := range strings.Split(path, ".") {
			mm, ok := cur.(map[string]any)
			if !ok {
				return nil
			}
			cur = mm[p]
		}
		return cur
	}
	for path, want := range map[string]any{
		"event.kind": "alert", "event.action": "tarpit", "event.outcome": "success", "source.ip": "203.0.113.7",
		"source.as.number": 64500.0, "source.geo.country_iso_code": "AU", "http.request.method": "POST",
		"http.response.status_code": 200.0, "bindii.ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1", "bindii.h2_fingerprint": "a1b2c3d4e5f6",
		"bindii.correlation_key": "ck_1", "bindii.score": 87.0, "bindii.scenario": "bindii/agentic-probe-mutate-retry",
		"bindii.decision.action": "tarpit", "bindii.decision.shadow": false, "trace.id": "abc",
	} {
		if got := get(path); got != want {
			t.Errorf("%s = %v, want %v", path, got, want)
		}
	}
	if cat, _ := get("event.category").([]any); len(cat) != 1 || cat[0] != "intrusion_detection" {
		t.Errorf("event.category = %v", get("event.category"))
	}
	if _, ok := m["@timestamp"]; !ok {
		t.Error("@timestamp missing")
	}
}

func TestCEFFormatAndEscaping(t *testing.T) {
	e := sampleEvent()
	e.Scenario = "evil|scenario"
	line := string(FormatDecision("cef", e, "0.3.0"))
	if !strings.HasPrefix(line, `CEF:0|jusso-dev|Bindii|0.3.0|evil\|scenario|evil\|scenario|6|`) {
		t.Fatalf("header: %s", line)
	}
	for _, want := range []string{"src=203.0.113.7", "act=tarpit", "cs1Label=scenario", "cn1Label=score cn1=87", `a\=b`} {
		if !strings.Contains(line, want) {
			t.Errorf("missing %q in %s", want, line)
		}
	}
	// Exactly one unescaped "=" per extension key: no injected keys.
	ext := line[strings.LastIndex(line[:strings.Index(line, "rt=")], "|")+1:]
	if strings.Contains(ext, " Injected=") {
		t.Fatalf("extension injection: %s", ext)
	}
}

func TestDecisionLogAsyncReopenAndDrops(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("nobody can rename an open file")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "decisions.log")
	l, err := NewDecisionLog(DecisionLogOptions{Format: "json", File: path, Buffer: 4})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		l.Log(sampleEvent())
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if w, _, _ := l.Stats(); w == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("records not written")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Rotate: rename, then reopen; new records go to the new file.
	_ = os.Rename(path, path+".1")
	l.Reopen()
	time.Sleep(100 * time.Millisecond)
	l.Log(sampleEvent())
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(path + ".1")
	cur, _ := os.ReadFile(path)
	if strings.Count(string(old), "\n") != 3 || strings.Count(string(cur), "\n") != 1 {
		t.Fatalf("rotation: old %d lines, new %d lines", strings.Count(string(old), "\n"), strings.Count(string(cur), "\n"))
	}
	// A stalled writer drops instead of blocking.
	pr, pw := io.Pipe()
	defer func() { _ = pr.Close() }()
	l2, _ := NewDecisionLog(DecisionLogOptions{Format: "json", Buffer: 2, Stderr: pw})
	done := make(chan struct{})
	go func() {
		for i := 0; i < 200; i++ {
			l2.Log(sampleEvent())
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Log blocked on a stalled sink")
	}
	if _, dropped, _ := l2.Stats(); dropped == 0 {
		t.Fatal("no drops counted")
	}
	_ = pw.Close()
}

func TestSyslogTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		r := bufio.NewReader(c)
		var n int
		if _, err := fmtSscan(r, &n); err != nil {
			return
		}
		buf := make([]byte, n)
		_, _ = io.ReadFull(r, buf)
		got <- string(buf)
	}()
	l, err := NewDecisionLog(DecisionLogOptions{Format: "cef", Buffer: 10, Stderr: io.Discard,
		Syslog: &SyslogOptions{Network: "tcp", Address: ln.Addr().String(), Host: "h1"}})
	if err != nil {
		t.Fatal(err)
	}
	l.Log(sampleEvent())
	select {
	case msg := <-got:
		if !strings.HasPrefix(msg, "<134>1 ") || !strings.Contains(msg, " h1 bindii ") || !strings.Contains(msg, "CEF:0|jusso-dev|Bindii") {
			t.Fatalf("syslog message: %q", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no syslog message")
	}
	_ = l.Close()
}

// fmtSscan reads the octet count "N " of an octet-counted frame.
func fmtSscan(r *bufio.Reader, n *int) (int, error) {
	s, err := r.ReadString(' ')
	if err != nil {
		return 0, err
	}
	v := 0
	for _, c := range strings.TrimSpace(s) {
		v = v*10 + int(c-'0')
	}
	*n = v
	return 1, nil
}

func TestMetricsHistogramAndLabels(t *testing.T) {
	r := NewRegistry()
	h := r.Histogram("t_seconds", "test", []float64{0.1, 1}, "route")
	h.Observe(0.05, "a")
	h.Observe(0.5, "a")
	h.Observe(5, "a")
	c := r.Counter("t_total", "test", "label")
	c.Inc("quote\" back\\slash\nnewline\x01")
	for i := 0; i < maxSeriesPerFamily+50; i++ {
		c.Inc(strings.Repeat("x", i%7) + string(rune('a'+i%26)) + strings.Repeat("y", i))
	}
	var b bytes.Buffer
	_ = r.WritePrometheus(&b)
	out := b.String()
	for _, want := range []string{`t_seconds_bucket{route="a",le="0.1"} 1`, `t_seconds_bucket{route="a",le="1"} 2`,
		`t_seconds_bucket{route="a",le="+Inf"} 3`, `t_seconds_count{route="a"} 3`, `t_total{label="quote\" back\\slash\nnewline"} 1`,
		`t_total{label="other"}`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if n := strings.Count(out, "t_total{"); n > maxSeriesPerFamily+1 {
		t.Fatalf("cardinality not bounded: %d series", n)
	}
}

type receiver struct {
	mu    sync.Mutex
	got   []map[string]any
	fail  int
	calls int
}

func (rc *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.calls++
	if rc.fail > 0 {
		rc.fail--
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var m map[string]any
	_ = json.NewDecoder(r.Body).Decode(&m)
	rc.got = append(rc.got, m)
}

func (rc *receiver) wait(t *testing.T, n int) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		rc.mu.Lock()
		if len(rc.got) >= n {
			out := append([]map[string]any(nil), rc.got...)
			rc.mu.Unlock()
			return out
		}
		rc.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected %d deliveries", n)
	return nil
}

func TestWebhookFormatsRetriesDedupAndResolve(t *testing.T) {
	rec := &receiver{fail: 1}
	srv := httptest.NewTLSServer(rec)
	defer srv.Close()
	hooks := NewWebhooks(WebhookOptions{HTTPClient: srv.Client(), Retries: 3, Instance: "edge-1"}, []WebhookTarget{
		{Name: "generic", URL: srv.URL + "/g?token=secret", Format: "generic", MinSeverity: "medium"},
		{Name: "slack", URL: srv.URL + "/s", Format: "slack"},
		{Name: "teams", URL: srv.URL + "/t", Format: "teams", MinSeverity: "critical"},
	})
	defer hooks.Close()
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	am := NewAlertManager(hooks.Send, 15*time.Minute, func() string { return "shadow" }, clock)
	c := Condition{Rule: "campaign_detected", Severity: "high", Firing: true, Summary: "74 clients <@here> triggered", Fill: func(n *Notification) {
		n.TopScenarios, n.TopASNs = []string{"bindii/agentic-probe-mutate-retry"}, []uint32{64500}
	}}
	am.Update(c)
	am.Update(c) // deduplicated
	now = now.Add(5 * time.Minute)
	am.Update(c)          // still within the repeat interval
	got := rec.wait(t, 2) // generic (after a retry) and slack; teams needs critical
	time.Sleep(200 * time.Millisecond)
	rec.mu.Lock()
	n := len(rec.got)
	rec.mu.Unlock()
	if n != 2 {
		t.Fatalf("deliveries: %d", n)
	}
	var generic, slack map[string]any
	for _, g := range got {
		if _, ok := g["rule"]; ok {
			generic = g
		} else {
			slack = g
		}
	}
	if generic["severity"] != "high" || generic["status"] != "firing" || generic["mode"] != "shadow" ||
		generic["top_asns"].([]any)[0] != 64500.0 || generic["instance"] != "edge-1" {
		t.Fatalf("generic payload: %v", generic)
	}
	if txt, _ := slack["text"].(string); !strings.Contains(txt, "\ninstance: edge-1\nmode: shadow\n") {
		t.Fatalf("slack does not say where it comes from: %q", txt)
	}
	if txt, _ := slack["text"].(string); !strings.Contains(txt, "&lt;@here&gt;") || strings.Contains(txt, "<@here>") {
		t.Fatalf("slack escaping: %q", txt)
	}
	// Repeat after the interval, then resolve.
	now = now.Add(15 * time.Minute)
	am.Update(c)
	am.Update(Condition{Rule: "campaign_detected", Firing: false})
	got = rec.wait(t, 6)
	resolved := 0
	for _, g := range got {
		if g["status"] == "resolved" {
			resolved++
		}
		if txt, _ := g["text"].(string); strings.HasPrefix(txt, "[RESOLVED]") {
			resolved++
		}
	}
	if resolved != 2 {
		t.Fatalf("resolve notifications: %d in %v", resolved, got)
	}
	if sent, failed := hooks.Stats(); sent != 6 || failed != 0 {
		t.Fatalf("stats: sent %d failed %d", sent, failed)
	}
}

// A receiver that takes a request and never answers must not hold up the
// shutdown for the delivery timeout: what is saved after it would be lost when
// the service manager loses patience. One that does answer still gets the alert.
func TestWebhookCloseIsPatientForAMomentOnly(t *testing.T) {
	for name, c := range map[string]struct {
		patience     time.Duration
		answers      bool
		sent, failed uint64
	}{
		"a dead receiver": {10 * time.Millisecond, false, 0, 1},
		"a slow receiver": {time.Hour, true, 1, 0},
	} {
		got, answer := make(chan struct{}, 1), make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			got <- struct{}{}
			select {
			case <-answer:
			case <-r.Context().Done():
			}
		}))
		hooks := NewWebhooks(WebhookOptions{HTTPClient: srv.Client(), Timeout: 2 * time.Hour}, []WebhookTarget{{Name: "x", URL: srv.URL}})
		hooks.patience = c.patience
		hooks.Send(Notification{Rule: "r", Severity: "high", Status: "firing"})
		<-got
		closed := make(chan struct{})
		go func() { hooks.Close(); close(closed) }()
		<-hooks.stop
		if c.answers {
			close(answer)
		}
		select {
		case <-closed:
		case <-time.After(time.Minute):
			t.Errorf("%s: Close does not return", name)
			hooks.end()
			<-closed
		}
		if sent, failed := hooks.Stats(); sent != c.sent || failed != c.failed {
			t.Errorf("%s: sent %d, failed %d; want %d and %d", name, sent, failed, c.sent, c.failed)
		}
		srv.Close()
	}
}

func TestWebhookSafety(t *testing.T) {
	if err := config.WebhookAllowed("http://hooks.example.com/x", nil); err == nil {
		t.Fatal("plain http accepted")
	}
	if err := config.WebhookAllowed("https://evil.example.net/x", []string{"*.example.com"}); err == nil {
		t.Fatal("host outside the allowlist accepted")
	}
	if err := config.WebhookAllowed("https://hooks.example.com/x", []string{"*.example.com"}); err != nil {
		t.Fatal(err)
	}
	// The default transport refuses private destinations (including after
	// DNS resolution) and never follows redirects.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	var logged []string
	var mu sync.Mutex
	hooks := NewWebhooks(WebhookOptions{Retries: 1, Log: func(msg string, args ...any) {
		mu.Lock()
		logged = append(logged, msg+" "+strings.TrimSpace(strings.Repeat(" ", 0)))
		for _, a := range args {
			if s, ok := a.(string); ok {
				logged = append(logged, s)
			}
		}
		mu.Unlock()
	}}, []WebhookTarget{{Name: "local", URL: srv.URL + "/hook?token=topsecret"}})
	hooks.Send(Notification{Rule: "r", Severity: "high", Status: "firing"})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, f := hooks.Stats(); f > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	hooks.Close()
	if s, f := hooks.Stats(); s != 0 || f != 1 {
		t.Fatalf("private destination: sent %d failed %d", s, f)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Contains(strings.Join(logged, " "), "topsecret") {
		t.Fatalf("webhook secret logged: %v", logged)
	}
}

func TestCampaignDetection(t *testing.T) {
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	d := NewCampaignDetector(CampaignOptions{Window: 10 * time.Minute, MinDistinctClients: 20, MinDecisions: 50}, func() time.Time { return now })
	// Many decisions from few clients: no campaign.
	for i := 0; i < 100; i++ {
		d.Observe("203.0.113."+string(rune('1'+i%5)), "bindii/x", 64500, "ja4a", "")
	}
	for i := range 100 { // an IPv6 host has a /64
		d.Observe("2001:470:1:2::"+itoa(i+1), "bindii/x", 64500, "ja4a", "")
	}
	d.Flush()
	if d.Evaluate().Firing {
		t.Fatal("six clients counted as a campaign")
	}
	// Many distinct clients; some also hit a decoy, and decoy hits alone
	// (from clients outside the campaign) neither count nor appear.
	for i := 0; i < 30; i++ {
		d.Observe("198.51.100."+itoa(i), "bindii/agentic-probe-mutate-retry", 64501, "ja4b", "")
		d.ObserveDecoy("198.51.100."+itoa(i), "/.env")
	}
	for i := 0; i < 500; i++ {
		d.ObserveDecoy("192.0.2."+itoa(i%250), "/wp-admin")
	}
	d.Flush()
	c := d.Evaluate()
	if !c.Firing || c.Severity != "high" {
		t.Fatalf("campaign not detected: %+v", c)
	}
	var n Notification
	c.Fill(&n)
	if len(n.TopScenarios) == 0 || n.TopASNs[0] != 64500 || len(n.TopDecoys) != 1 || n.TopDecoys[0] != "/.env" || n.Details["distinct_clients"] != 36 {
		t.Fatalf("summary: %+v", n)
	}
	// The window slides: everything expires.
	now = now.Add(11 * time.Minute)
	if d.Evaluate().Firing {
		t.Fatal("campaign did not clear after the window")
	}
	d.Close()
}

// Evaluating while observations stream in is race-free, and the
// notification's details are fixed when Evaluate returns.
func TestCampaignConcurrent(t *testing.T) {
	d := NewCampaignDetector(CampaignOptions{Window: time.Minute, MinDistinctClients: 1, MinDecisions: 1}, nil)
	defer d.Close()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				d.Observe(itoa(g*1000000+i), "bindii/x", 1, "", "")
			}
		}(g)
	}
	for i := 0; i < 200; i++ {
		if c := d.Evaluate(); c.Fill != nil {
			var n Notification
			c.Fill(&n)
		}
		d.SetOptions(CampaignOptions{Window: time.Duration(i+1) * time.Second, MinDistinctClients: 1, MinDecisions: 1})
	}
	close(stop)
	wg.Wait()
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// The requests of one page load share a trace. Which spans a request exports
// is decided by its own outcome, not by that of the one which ends first.
func TestTracingRequestsOfOneTraceAreApart(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tr, err := NewTracing(context.Background(), TracingOptions{SampleRatio: 0, SpanExporter: exp, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	begin := func(stage string) trace.Span {
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		r.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
		ctx, span := tr.StartRequest(context.Background(), r, "*/", false, false)
		_, end := tr.StartStage(ctx, stage)
		end(nil)
		return span
	}
	blocked, ordinary := begin("of the blocked request"), begin("of the ordinary one")
	ordinary.End()
	blocked.SetAttributes(boolAttr(AttrDecision))
	blocked.End()
	_ = tr.Provider.ForceFlush(context.Background())
	var names []string
	for _, s := range exp.GetSpans() {
		names = append(names, s.Name)
	}
	slices.Sort(names)
	if want := []string{"bindii GET */", "stage of the blocked request"}; !slices.Equal(names, want) {
		t.Fatalf("exported %q, want %q", names, want)
	}
}

// Prometheus refuses a whole scrape when one series is in it twice.
func TestLongLabelsStayApart(t *testing.T) {
	r := NewRegistry()
	name := strings.Repeat("a", 128)
	r.Counter("t_total", "test", "scenario").Inc(name)
	r.Counter("t_total", "test", "scenario").Inc(name + "@staged")
	r.GaugeFunc("t_gauge", "test", []string{"scenario"}, func() []Sample {
		return []Sample{{Labels: []string{name + "@staged"}}, {Labels: []string{name + "@other"}}}
	})
	var b bytes.Buffer
	_ = r.WritePrometheus(&b)
	seen := map[string]bool{}
	for line := range strings.Lines(b.String()) {
		series, _, _ := strings.Cut(line, " ")
		if series != "#" && seen[series] {
			t.Errorf("twice: %s", series)
		}
		seen[series] = true
	}
	if !seen[`t_total{scenario="`+name+`"}`] || len(seen) != 5 {
		t.Errorf("series: %v", seen)
	}
}

// A record that a crash cut short must not take the next one with it.
func TestDecisionLogAfterATornRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decisions.log")
	if err := os.WriteFile(path, []byte("{\"kind\":\"decision\"}\n{\"kind\":\"dec"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		l, err := NewDecisionLog(DecisionLogOptions{Format: "json", File: path})
		if err != nil {
			t.Fatal(err)
		}
		l.Log(sampleEvent())
		l.Log(sampleEvent())
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(path)
	whole, lines := 0, 0
	for line := range bytes.Lines(b) {
		lines++
		if json.Valid(line) {
			whole++
		}
	}
	if whole != 5 || lines != 6 {
		t.Fatalf("%d of %d lines can be read, want 5 of 6:\n%s", whole, lines, b)
	}
}

// Whoever is blocked decides how many records there are. Full files hold whole
// records, the oldest go, and nothing in between is missing.
func TestDecisionLogStaysWithinItsSize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "decisions.log")
	const limit = 100 << 10
	l, err := NewDecisionLog(DecisionLogOptions{Format: "json", File: path, Buffer: 100_000, MaxSize: limit, MaxFiles: 2,
		OnError: func(msg string, err error) { t.Error(msg, err) }})
	if err != nil {
		t.Fatal(err)
	}
	const n = 2000
	for i := range n {
		e := sampleEvent()
		e.Status = i
		l.Log(e)
	}
	// Close does not wait for ever, and a busy disk may take longer.
	last := []byte(`"status":` + strconv.Itoa(n-1) + `,`)
	for start := time.Now(); time.Since(start) < time.Minute; time.Sleep(10 * time.Millisecond) {
		if b, _ := os.ReadFile(path); bytes.Contains(b, last) { // #nosec G304 -- test file
			break
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	next := -1
	for _, name := range []string{path + ".2", path + ".1", path} {
		b, err := os.ReadFile(name) // #nosec G304 -- test file
		if err != nil {
			t.Fatal(err)
		}
		if len(b) > limit || name != path && len(b) < limit/2 {
			t.Errorf("%s has %d bytes", name, len(b))
		}
		for line := range bytes.Lines(b) {
			var r struct {
				Status int `json:"status"`
			}
			if err := json.Unmarshal(line, &r); err != nil {
				t.Fatalf("%s: %v in %q", name, err, line)
			}
			if next >= 0 && r.Status != next {
				t.Fatalf("%s: record %d after %d", name, r.Status, next-1)
			}
			next = r.Status + 1
		}
	}
	if next != n {
		t.Errorf("the last record is %d", next-1)
	}
	if es, _ := os.ReadDir(dir); len(es) != 3 {
		t.Errorf("%d files", len(es))
	}
}

func TestTracingTailSampling(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tr, err := NewTracing(context.Background(), TracingOptions{SampleRatio: 0, SpanExporter: exp, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	run := func(decision bool) {
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		ctx, span := tr.StartRequest(context.Background(), r, "*/", false, false)
		_, end := tr.StartStage(ctx, "scoring")
		end(nil)
		if decision {
			span.SetAttributes(boolAttr(AttrDecision))
		}
		span.End()
	}
	run(false)
	run(true)
	_ = tr.Provider.ForceFlush(context.Background())
	spans := exp.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("exported %d spans, want the request and stage spans of the decision trace only", len(spans))
	}
	names := map[string]bool{}
	for _, s := range spans {
		names[s.Name] = true
	}
	if !names["stage scoring"] || !names["bindii GET */"] {
		t.Fatalf("span names: %v", names)
	}
	// An incoming traceparent is passed on with Bindii's span id, and the
	// sampled flag sent upstream is the head decision: an untrusted
	// client's "sampled" flag is not honoured (ratio 0 here).
	exp.Reset()
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	_, span := tr.StartRequest(context.Background(), r, "*/", false, false)
	span.End()
	got := r.Header.Get("traceparent")
	if !strings.HasPrefix(got, "00-4bf92f3577b34da6a3ce929d0e0e4736-") || strings.Contains(got, "00f067aa0ba902b7") || !strings.HasSuffix(got, "-00") {
		t.Fatalf("traceparent passed on: %q", got)
	}
	_ = tr.Provider.ForceFlush(context.Background())
	if n := len(exp.GetSpans()); n != 0 {
		t.Fatalf("an untrusted sampled flag forced export (%d spans)", n)
	}
	// From a trusted proxy the sampled flag is honoured.
	r = httptest.NewRequest(http.MethodGet, "/x", nil)
	r.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	_, span = tr.StartRequest(context.Background(), r, "*/", false, true)
	span.End()
	_ = tr.Provider.ForceFlush(context.Background())
	if n := len(exp.GetSpans()); n != 1 || !strings.HasSuffix(r.Header.Get("traceparent"), "-01") {
		t.Fatalf("trusted sampled parent: %d spans, %q", n, r.Header.Get("traceparent"))
	}
	// No incoming header and no propagation: nothing is sent upstream.
	r = httptest.NewRequest(http.MethodGet, "/x", nil)
	_, span = tr.StartRequest(context.Background(), r, "*/", false, false)
	span.End()
	if r.Header.Get("traceparent") != "" {
		t.Fatal("traceparent added without propagate_upstream")
	}
	_ = tr.Shutdown(context.Background())
	var _ sdktrace.SpanExporter = exp
}

func boolAttr(k string) attribute.KeyValue { return attribute.Bool(k, true) }

// Thresholds hold exactly at their configured values, and window
// membership ignores timestamps carried by the observation.
func TestCampaignThresholdsExact(t *testing.T) {
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	d := NewCampaignDetector(CampaignOptions{Window: 10 * time.Minute, MinDistinctClients: 20, MinDecisions: 50}, func() time.Time { return now })
	defer d.Close()
	for i := 0; i < 49; i++ {
		d.Observe("c"+itoa(i%20), "bindii/x", 0, "", "")
	}
	d.Flush()
	if d.Evaluate().Firing {
		t.Fatal("fired below min_decisions")
	}
	d.Observe("c0", "bindii/x", 0, "", "")
	d.Flush()
	if c := d.Evaluate(); !c.Firing || !strings.Contains(c.Summary, "20 clients") {
		t.Fatalf("not firing exactly at the thresholds: %+v", c)
	}
}

func TestTeamsPayloadEscapesMarkdown(t *testing.T) {
	b, _ := Payload("teams", Notification{Rule: "campaign_detected", Severity: "high", Status: "firing",
		Summary: "see [click](https://evil.example) **now**", TopScenarios: []string{"x_[y](z)"}})
	if strings.Contains(string(b), "[click](https://evil.example)") || strings.Contains(string(b), "**now**") {
		t.Fatalf("markdown not escaped: %s", b)
	}
}

// Decoy context never evicts campaign evidence.
func TestDecoyContextSeparateRing(t *testing.T) {
	d := NewCampaignDetector(CampaignOptions{Window: 10 * time.Minute, MinDistinctClients: 2, MinDecisions: 2}, nil)
	defer d.Close()
	d.Observe("a", "bindii/x", 0, "", "")
	d.Observe("b", "bindii/x", 0, "", "")
	for i := 0; i < campaignRing+10; i++ {
		d.ObserveDecoy("z"+itoa(i%1000), "/.env")
		if i%4000 == 0 {
			d.Flush()
		}
	}
	d.Flush()
	if !d.Evaluate().Firing {
		t.Fatal("decoy hits evicted the campaign's evidence")
	}
}

func TestECSEventType(t *testing.T) {
	for _, c := range []struct {
		e    DecisionEvent
		want string
	}{
		{DecisionEvent{Kind: "detection", Action: "block", Outcome: "enforced"}, "denied"},
		{DecisionEvent{Kind: "detection", Action: "block", Outcome: "shadow", Shadow: true}, "info"},
		{DecisionEvent{Kind: "detection", Action: "log", Outcome: "scenario_match", Shadow: true}, "info"},
		{DecisionEvent{Kind: "decision", Action: "tarpit", Outcome: "created"}, "creation"},
	} {
		var m map[string]any
		_ = json.Unmarshal(FormatDecision("ecs", c.e, "t"), &m)
		got := m["event"].(map[string]any)["type"].([]any)[0]
		if got != c.want {
			t.Errorf("%+v: event.type %v, want %s", c.e, got, c.want)
		}
	}
	if publicAddr(netip.MustParseAddr("2001:0:c000:0201::1")) {
		t.Error("Teredo address treated as public")
	}
}

// An unusable CA file must not mean trusting the system's authorities.
func TestSyslogCAFileMustBeUsable(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(empty, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{empty, empty + ".missing"} {
		if _, err := newSyslogSink(SyslogOptions{Address: "127.0.0.1:6514", TLS: true, CAFile: f, Host: "h"}); err == nil {
			t.Errorf("%s accepted", f)
		}
	}
}
