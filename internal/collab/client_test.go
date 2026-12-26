package collab

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "update golden files")

var t0 = time.Date(2026, 12, 21, 3, 0, 27, 0, time.UTC)

func newTestClient(t *testing.T, endpoint string, hc *http.Client) (*Client, *time.Time) {
	t.Helper()
	dir := t.TempDir()
	now := t0
	// A fixed node key keeps the golden output (re-salted correlation)
	// stable.
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	_ = os.WriteFile(filepath.Join(dir, "node.key"), []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600)
	c, err := NewClient(Options{Endpoint: endpoint, NodeKeyFile: filepath.Join(dir, "node.key"), QueueFile: filepath.Join(dir, "queue.json"),
		MaxQueue: 5, BatchInterval: time.Minute, ShareSignals: true, Version: "1.2.3", HTTPClient: hc,
		Privacy: Privacy{HashSessionKeys: true, TruncatePaths: true, DropQueryStrings: true, MinReportDelay: 5 * time.Minute},
		Now:     func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return c, &now
}

// sensitive values that must never appear in anything shared.
var sensitive = []string{"secret-session-token", "password=hunter2", "user@example.com", "alice@example.org", "Bearer abc", "?q=private", "corr-local-key-123"}

func observation() Observation {
	return Observation{IP: "203.0.113.7", ASN: 64500, JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1", H2: "a1b2c3d4e5f6",
		Corr: "corr-local-key-123", Path: "/api/users/alice@example.org/{id}?q=private&password=hunter2", Scenario: "bindii/agentic-probe-mutate-retry",
		Decoy: "/.env", Evidence: EvidenceDecoyHit, Score: 92, ObservedAt: t0}
}

func TestPrivacyGolden(t *testing.T) {
	c, now := newTestClient(t, "https://collab.example.org/v1", nil)
	c.Report(observation())
	c.Report(observation()) // aggregated: count 2
	*now = t0.Add(6 * time.Minute)
	b := c.Preview(false)
	b.NodeID = "n_fixed"
	got, _ := json.MarshalIndent(b, "", "  ")
	golden := filepath.Join("testdata", "batch.golden.json")
	if *update {
		_ = os.MkdirAll("testdata", 0o755)
		_ = os.WriteFile(golden, append(got, '\n'), 0o644)
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("golden file missing (run go test -update): %v", err)
	}
	if string(append(got, '\n')) != string(want) {
		t.Fatalf("shared batch changed:\n%s\nwant:\n%s", got, want)
	}
	for _, s := range sensitive {
		if strings.Contains(string(got), s) {
			t.Fatalf("sensitive value %q shared", s)
		}
	}
}

// The wire format may only carry the documented fields.
func TestOnlyAllowlistedFields(t *testing.T) {
	allowed := map[string]bool{"ip": true, "asn": true, "ja4": true, "h2": true, "correlation": true, "path": true,
		"scenario": true, "decoy": true, "evidence": true, "score": true, "observed_at": true, "count": true}
	st := reflect.TypeOf(Signal{})
	var fields []string
	for i := 0; i < st.NumField(); i++ {
		tag := strings.Split(st.Field(i).Tag.Get("json"), ",")[0]
		fields = append(fields, tag)
		if !allowed[tag] {
			t.Errorf("field %q is not on the privacy allowlist (docs/collab.md)", tag)
		}
	}
	sort.Strings(fields)
	if len(fields) != len(allowed) {
		t.Fatalf("signal fields %v differ from the allowlist", fields)
	}
	// Unknown fields are rejected on parse.
	if _, err := ParseBatch([]byte(`{"node_id":"n","batch_id":"b","sent_at":"2026-12-21T00:00:00Z","signals":[{"ip":"203.0.113.1","evidence":"decoy_hit","observed_at":"2026-12-21T00:00:00Z","count":1,"cookie":"x"}]}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestValidationRejectsLeakyValues(t *testing.T) {
	for _, s := range []Signal{
		{IP: "10.0.0.1", Evidence: EvidenceDecoyHit, ObservedAt: t0, Count: 1},
		{IP: "100.64.1.2", Evidence: EvidenceDecoyHit, ObservedAt: t0, Count: 1},
		{IP: "240.0.0.1", Evidence: EvidenceDecoyHit, ObservedAt: t0, Count: 1},
		{IP: "198.18.0.1", Evidence: EvidenceDecoyHit, ObservedAt: t0, Count: 1},
		{IP: "203.0.113.1", Path: "/x?y=1", Evidence: EvidenceDecoyHit, ObservedAt: t0, Count: 1},
		{IP: "203.0.113.1", Corr: "plain-key", Evidence: EvidenceDecoyHit, ObservedAt: t0, Count: 1},
		{IP: "203.0.113.1", Evidence: "rumour", ObservedAt: t0, Count: 1},
	} {
		s := s
		if s.Validate() == nil {
			t.Errorf("%+v accepted", s)
		}
	}
}

func TestReportDelayQueueBoundAndPersistence(t *testing.T) {
	c, now := newTestClient(t, "https://collab.example.org/v1", nil)
	c.Report(observation())
	if n := len(c.Preview(false).Signals); n != 0 {
		t.Fatal("signal shared before min_report_delay")
	}
	for i := 0; i < 10; i++ {
		o := observation()
		o.ObservedAt = t0.Add(time.Duration(i+1) * time.Minute)
		c.Report(o)
	}
	st := c.Status()
	if st.Queued != 5 || st.Dropped == 0 {
		t.Fatalf("queue bound: %+v", st)
	}
	c.save()
	c2, err := NewClient(c.o)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Status().Queued != 5 || c2.NodeID() != c.NodeID() {
		t.Fatal("queue or node key not persisted")
	}
	_ = now
	// A key created on first opt-in is private.
	kf := filepath.Join(t.TempDir(), "sub", "node.key")
	if _, err := LoadOrCreateKey(kf); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(kf)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("node key mode %v", info.Mode().Perm())
	}
}

type collector struct {
	mu      sync.Mutex
	status  int
	batches []*Batch
	raws    [][]byte
	nodes   int
	ack     bool // accept but report failure (a lost acknowledgement)
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.status != 0 {
		w.WriteHeader(c.status)
		return
	}
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		w.WriteHeader(400)
		return
	}
	raw, _ := io.ReadAll(zr)
	if r.URL.Path == "/v1/nodes" {
		if _, err := ParseRegistration(raw, time.Now(), 24*365*time.Hour); err != nil {
			w.WriteHeader(400)
			return
		}
		c.nodes++
		w.WriteHeader(201)
		return
	}
	b, err := ParseBatch(raw)
	if err != nil {
		w.WriteHeader(400)
		return
	}
	for _, prev := range c.batches {
		if prev.BatchID == b.BatchID {
			w.WriteHeader(409)
			return
		}
	}
	c.batches = append(c.batches, b)
	c.raws = append(c.raws, raw)
	if c.ack {
		w.WriteHeader(503)
		return
	}
	w.WriteHeader(202)
}

func TestUploadSignedBatchAndBackoff(t *testing.T) {
	col := &collector{status: 503}
	srv := httptest.NewTLSServer(col)
	defer srv.Close()
	c, now := newTestClient(t, srv.URL+"/v1", srv.Client())
	c.Report(observation())
	*now = t0.Add(6 * time.Minute)
	if err := c.Flush(context.Background(), false); err == nil {
		t.Fatal("endpoint down not reported")
	}
	if c.Status().Queued != 1 {
		t.Fatal("signals lost on failure")
	}
	// Backoff: an immediate retry is skipped.
	col.mu.Lock()
	col.status = 0
	col.mu.Unlock()
	if err := c.Flush(context.Background(), false); err != nil || len(col.batches) != 0 {
		t.Fatal("backoff not honoured")
	}
	*now = now.Add(2 * time.Minute)
	if err := c.Flush(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if len(col.batches) != 1 || c.Status().Queued != 0 || col.nodes != 1 || !c.Status().Registered {
		t.Fatalf("upload: %d batches, %d queued, %d registrations", len(col.batches), c.Status().Queued, col.nodes)
	}
	b := col.batches[0]
	if err := b.Verify(c.PublicKey()); err != nil {
		t.Fatalf("uploaded batch signature: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if b.Verify(other) == nil {
		t.Fatal("verified with the wrong key")
	}
	raw, _ := b.Marshal()
	for _, s := range sensitive {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatalf("sensitive value %q uploaded", s)
		}
	}
	// Invalid responses (a redirect) are errors, not success.
	col.mu.Lock()
	col.status = 302
	col.mu.Unlock()
	c.Report(observation())
	*now = now.Add(10 * time.Minute)
	if err := c.Flush(context.Background(), true); err == nil {
		t.Fatal("redirect treated as success")
	}
}

func TestDisabledSharingQueuesNothing(t *testing.T) {
	c, _ := newTestClient(t, "https://collab.example.org/v1", nil)
	c.o.ShareSignals = false
	c.Report(observation())
	if c.Status().Queued != 0 {
		t.Fatal("signals queued with share_signals off")
	}
	if _, err := NewClient(Options{Endpoint: "http://plain.example", NodeKeyFile: filepath.Join(t.TempDir(), "k")}); err == nil {
		t.Fatal("plain HTTP endpoint accepted")
	}
}

// A batch whose acknowledgement is lost is resent with the same bytes, so
// the service recognises it (409) instead of counting it twice; repeats
// reported during the upload are kept for the next batch.
func TestLostAckResendsSameBatch(t *testing.T) {
	col := &collector{ack: true}
	srv := httptest.NewTLSServer(col)
	defer srv.Close()
	c, now := newTestClient(t, srv.URL+"/v1", srv.Client())
	c.Report(observation())
	*now = t0.Add(6 * time.Minute)
	if err := c.Flush(context.Background(), false); err == nil {
		t.Fatal("lost acknowledgement treated as success")
	}
	// Restart in between: the pending batch survives.
	c.save()
	c2, err := NewClient(c.o)
	if err != nil {
		t.Fatal(err)
	}
	c2.Report(observation()) // a repeat while the batch is outstanding
	col.mu.Lock()
	col.ack = false
	col.mu.Unlock()
	if err := c2.Flush(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	col.mu.Lock()
	defer col.mu.Unlock()
	if len(col.batches) != 1 {
		t.Fatalf("resend counted as a new batch: %d", len(col.batches))
	}
	q := c2.Preview(true).Signals
	if len(q) != 1 || q[0].Count != 1 {
		t.Fatalf("repeat during upload lost or double counted: %+v", q)
	}
}

// Weak evidence is evicted before decoy and canary evidence.
func TestEvictionKeepsStrongEvidence(t *testing.T) {
	c, _ := newTestClient(t, "https://collab.example.org/v1", nil)
	o := observation()
	o.Evidence = EvidenceCanaryReuse
	c.Report(o)
	for i := 0; i < 10; i++ {
		w := observation()
		w.Evidence = EvidenceScoreThreshold
		w.IP = fmt.Sprintf("203.0.113.%d", 100+i)
		c.Report(w)
	}
	var canary bool
	for _, s := range c.Preview(true).Signals {
		canary = canary || s.Evidence == EvidenceCanaryReuse
	}
	if !canary {
		t.Fatal("canary evidence evicted by behavioural signals")
	}
}

// A 401 (the service lost the node's registration) makes the client
// register again on the next attempt instead of failing forever.
func TestReregistersAfterUnauthorised(t *testing.T) {
	col := &collector{}
	srv := httptest.NewTLSServer(col)
	defer srv.Close()
	c, now := newTestClient(t, srv.URL+"/v1", srv.Client())
	c.Report(observation())
	*now = t0.Add(6 * time.Minute)
	if err := c.Flush(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	col.mu.Lock()
	col.status = 401
	col.mu.Unlock()
	c.Report(observation())
	*now = now.Add(10 * time.Minute)
	if err := c.Flush(context.Background(), true); err == nil || c.Status().Registered {
		t.Fatalf("401 did not clear registration: %v %+v", err, c.Status())
	}
	col.mu.Lock()
	col.status = 0
	col.mu.Unlock()
	if err := c.Flush(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	col.mu.Lock()
	defer col.mu.Unlock()
	if col.nodes != 2 {
		t.Fatalf("registrations: %d", col.nodes)
	}
}

// A signal counted past the limit would be refused by the service, and
// every batch holding it.
func TestFloodedSignalStaysValid(t *testing.T) {
	accepted := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/nodes") {
			w.WriteHeader(http.StatusCreated)
			return
		}
		zr, _ := gzip.NewReader(r.Body)
		raw, _ := io.ReadAll(zr)
		b, err := ParseBatch(raw) // what the reference service does
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		accepted += len(b.Signals)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	c, now := newTestClient(t, srv.URL, srv.Client())
	// A flood: one address requests a decoy more than a million times in
	// one minute (the first million are set directly to keep this fast).
	flood := observation()
	c.Report(flood)
	for _, q := range c.queue {
		q.Signal.Count = 1_000_000
	}
	c.Report(flood)
	other := observation()
	other.IP = "198.51.100.4"
	c.Report(other)
	var last error
	for i := 0; i < 48; i++ { // two days of hourly attempts
		*now = now.Add(time.Hour)
		last = c.Flush(context.Background(), true)
	}
	if accepted == 0 {
		t.Fatalf("nothing uploaded in 48 attempts; queued=%d last error: %v", c.Status().Queued, last)
	}
}

func TestEmbeddedPrivateAddressesAreNotShared(t *testing.T) {
	var shared []string
	for _, ip := range []string{
		"64:ff9b::a00:5",    // NAT64 of 10.0.0.5
		"2001:0:a00:5::1",   // Teredo
		"64:ff9b:1::a00:5",  // local-use NAT64
		"2002:a00:5::1",     // 6to4 of 10.0.0.5
		"fec0::5",           // site-local
		"::ffff:0:10.0.0.5", // IPv4-translated
	} {
		ob := observation()
		ob.IP = ip
		c, _ := newTestClient(t, "https://collab.invalid", nil)
		c.Report(ob)
		for _, s := range c.Preview(true).Signals {
			shared = append(shared, s.IP)
		}
	}
	if len(shared) > 0 {
		t.Fatalf("special-purpose addresses would be shared: %v", shared)
	}
}

// A full queue drops its weakest, oldest signals in batches, and never
// stronger evidence than what comes in.
func TestFullQueueEvictsInBatches(t *testing.T) {
	c, _ := newTestClient(t, "https://collab.invalid", nil)
	c.o.MaxQueue = 1000
	report := func(i int, ev Evidence) {
		ob := observation()
		ob.IP, ob.Evidence = fmt.Sprintf("198.51.%d.%d", 100+i/250, i%250+1), ev
		c.Report(ob)
	}
	report(0, EvidenceDecoyHit)
	for i := 1; i < 1000; i++ {
		report(i, EvidenceScoreThreshold)
	}
	if len(c.queue) != 1000 || c.dropped != 0 {
		t.Fatalf("setup: %d queued, %d dropped", len(c.queue), c.dropped)
	}
	report(1000, EvidenceScoreThreshold)
	if len(c.queue) != 991 || c.dropped != 10 || len(c.order) != 991 {
		t.Fatalf("%d queued, %d in order, %d dropped", len(c.queue), len(c.order), c.dropped)
	}
	decoys, oldest := 0, false
	for _, q := range c.queue {
		if q.Signal.Evidence == EvidenceDecoyHit {
			decoys++
		}
		oldest = oldest || q.Signal.IP == "198.51.100.2"
	}
	if decoys != 1 || oldest {
		t.Fatalf("decoy evidence kept: %d; oldest weak signal kept: %v", decoys, oldest)
	}
}

func TestDamagedQueueIsLogged(t *testing.T) {
	c, _ := newTestClient(t, "https://collab.example.org/v1", nil)
	c.Report(observation())
	c.Close()
	o := c.o
	var logged bytes.Buffer
	o.Log = slog.New(slog.NewTextHandler(&logged, nil))
	if _, err := NewClient(o); err != nil || logged.Len() != 0 {
		t.Fatalf("a good queue: %v, logged %s", err, logged.String())
	}
	if err := os.WriteFile(o.QueueFile, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient(o); err != nil || !strings.Contains(logged.String(), "queue.json") {
		t.Fatalf("a damaged queue: %v, logged %q", err, logged.String())
	}
}

// Signals that differ only in their paths become one when paths are no longer
// shared. The service refuses a batch in which one signal counts too much, so
// the sum must stay within the limit, or nothing is ever uploaded again.
func TestQueueMergedWithoutPathsStaysValid(t *testing.T) {
	c, _ := newTestClient(t, "https://collab.example.org/v1", nil)
	for i, path := range []string{"/a", "/b"} {
		o := observation()
		o.Path, o.Score = path, float64(80+i)
		c.Report(o)
	}
	for _, q := range c.queue {
		q.Signal.Count = maxCount
	}
	c.save()
	o := c.o
	o.Privacy.TruncatePaths = false
	c2, err := NewClient(o)
	if err != nil {
		t.Fatal(err)
	}
	got := c2.Preview(true).Signals
	if len(got) != 1 {
		t.Fatalf("%d signals, want 1", len(got))
	}
	if err := got[0].Validate(); err != nil {
		t.Errorf("the merged signal would be refused: %v", err)
	}
	if got[0].Score != 81 {
		t.Errorf("score %v, want the highest, 81", got[0].Score)
	}
}

// Sharing is switched off while an upload is on its way: the node registers
// first, and the service takes its time.
func TestPausedDuringAnUpload(t *testing.T) {
	registering, goOn, sent := make(chan struct{}), make(chan struct{}), make(chan string, 9)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/nodes" {
			close(registering)
			<-goOn
		} else {
			sent <- r.URL.Path
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	c, err := NewClient(Options{Endpoint: srv.URL, NodeKeyFile: filepath.Join(dir, "k"), QueueFile: filepath.Join(dir, "q"), ShareSignals: true, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	c.Report(Observation{IP: "203.0.113.7", Decoy: "/.env", Evidence: EvidenceDecoyHit, ObservedAt: time.Now()})
	done := make(chan error, 1)
	go func() { done <- c.Flush(t.Context(), true) }()
	select {
	case <-registering:
	case err := <-done:
		t.Fatalf("nothing to send: %v", err)
	}
	c.SetPaused(true)
	close(goOn)
	if err := <-done; err != nil || len(sent) > 0 {
		t.Errorf("%d uploads after sharing was switched off, %v", len(sent), err)
	}
	c.SetPaused(false)
	if err := c.Flush(t.Context(), true); err != nil || len(sent) != 1 {
		t.Errorf("%d uploads after it was switched on again, %v", len(sent), err)
	}
}
