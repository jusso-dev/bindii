// Package run executes a harness profile: it starts the dummy upstream
// and an in-process Bindii (with simulated crawler DNS and the decision
// log captured), drives the labelled actors, then joins the results with
// Bindii's decision log into a report.
package run

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/proxy"
	"github.com/jusso-dev/bindii/test/harness/actors"
	"github.com/jusso-dev/bindii/test/harness/report"
	"github.com/jusso-dev/bindii/test/harness/upstream"
)

// Profile is a YAML test profile.
type Profile struct {
	Name     string        `yaml:"name"`
	Duration string        `yaml:"duration"`
	Target   string        `yaml:"target"` // empty: start Bindii in-process
	Mode     string        `yaml:"mode"`   // shadow | canary | enforce
	Seed     uint64        `yaml:"seed"`
	Speed    float64       `yaml:"speed"` // pause multiplier (0.25 runs four times faster)
	Actors   []actors.Spec `yaml:"actors"`
	// Allowlist lists actor types whose addresses are allowlisted in the
	// in-process Bindii (service clients, an authorised scanner).
	Allowlist []string `yaml:"allowlist"`
	// InspectionBudget overrides Bindii's inspection.budget for the
	// in-process run (default 20ms). Bindii fails open when a request's
	// inspection overruns its budget and skips the stages that are left,
	// so the request is not scored. With every actor starting together on a
	// shared CI runner, the production default (1ms) is overrun often
	// enough to make detection results depend on the runner rather than
	// on Bindii's logic. Overruns are counted in the report. Inspection
	// latency is measured separately (docs/benchmarks.md).
	InspectionBudget string `yaml:"inspection_budget"`
	// Upstream tunes the dummy app.
	Upstream struct {
		VerboseErrors bool `yaml:"verbose_errors"`
		RateLimit     int  `yaml:"rate_limit"`
	} `yaml:"upstream"`
}

// LoadProfile parses a profile file.
func LoadProfile(path string) (*Profile, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator supplied profile
	if err != nil {
		return nil, err
	}
	var p Profile
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if p.Name == "" {
		return nil, fmt.Errorf("%s: name is required", path)
	}
	if p.Mode == "" {
		p.Mode = config.ModeShadow
	}
	if p.Speed <= 0 {
		p.Speed = 1
	}
	return &p, nil
}

// Options control a run.
type Options struct {
	Duration    time.Duration // overrides the profile
	Seed        uint64        // overrides the profile when non-zero
	AllowRemote bool
	Log         *slog.Logger
	// DecisionLog is the JSON decision log file of an external target
	// (observability.decision_log.format: json); unused in-process.
	DecisionLog string
	// SampleEvery is the resource sampling interval (default 10s).
	SampleEvery time.Duration
	// SamplesFile, when set, receives each resource sample as a JSON line
	// as it is taken, so a run that dies (timeout, crash, out of memory)
	// still leaves its resource trend behind.
	SamplesFile string
	// Mode overrides the profile's rollout mode (shadow, canary or
	// enforce), so one actor set can be compared across modes.
	Mode string
}

// ErrRemoteTarget is returned for a non-local target without AllowRemote.
var ErrRemoteTarget = errors.New("refusing to send harness traffic to a non-local target (use --allow-remote for a host you are authorised to test)")

// CheckTarget refuses targets that are not loopback unless allowRemote is
// set. Host names are resolved and every address must be loopback. Private
// (RFC 1918) addresses are refused too: a LAN host can belong to someone
// else. The harness's dialer re-checks each connection (localOnlyControl),
// so a name that re-resolves elsewhere after this check is still refused.
func CheckTarget(target string, allowRemote bool) error {
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("target must be an http or https URL (got %q)", target)
	}
	if allowRemote {
		return nil
	}
	host := u.Hostname()
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip", host)
		if err != nil {
			return fmt.Errorf("resolve %s: %w", host, err)
		}
		addrs = ips
	}
	if len(addrs) == 0 {
		return fmt.Errorf("resolve %s: no addresses", host)
	}
	for _, a := range addrs {
		if !a.Unmap().IsLoopback() {
			return ErrRemoteTarget
		}
	}
	return nil
}

// localOnlyControl refuses any connection to a non-loopback address at
// dial time, after resolution.
func localOnlyControl(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !ap.Addr().Unmap().IsLoopback() {
		return ErrRemoteTarget
	}
	return nil
}

// PopulationPerFingerprint is how many distinct addresses each popular
// browser and app fingerprint is warmed up from: above the default
// identity.correlation.common_threshold (50), as for any real site.
const PopulationPerFingerprint = 60

// DefaultInspectionBudget is the in-process Bindii's inspection budget
// (see Profile.InspectionBudget).
const DefaultInspectionBudget = 20 * time.Millisecond

// BackgroundPeriod is how often each population client visits again
// during the run: well inside the default common_window (10 minutes).
const BackgroundPeriod = 3 * time.Minute

// Result is a finished run.
type Result struct {
	Report   *report.Report
	Actors   []report.ActorInfo
	Requests []report.Req
	// RequestLog is the full streamed request log (method, path, errors
	// included), in a temporary directory removed by Close.
	RequestLog  string
	Records     []report.Record
	DecisionLog []byte
	// Resources are samples of the process taken through the run (an
	// in-process Bindii shares the process); Leak compares the idle
	// state after the run with the idle state before it.
	Resources []Sample
	Leak      LeakReport
	// GoroutineDump is the grouped goroutine stacks after the run, taken
	// only when Leak reports a leak.
	GoroutineDump []byte
	spill         string
}

// Close removes the run's temporary files (the full request log).
func (r *Result) Close() {
	if r != nil && r.spill != "" {
		_ = os.RemoveAll(r.spill)
	}
}

// Sample is one resource reading.
type Sample struct {
	Elapsed    float64 `json:"elapsed_s"`
	Goroutines int     `json:"goroutines"`
	HeapMB     float64 `json:"heap_mb"`
	SysMB      float64 `json:"sys_mb"`
}

// LeakReport compares idle goroutines and heap before and after the run.
type LeakReport struct {
	GoroutinesBefore int     `json:"goroutines_before"`
	GoroutinesAfter  int     `json:"goroutines_after"`
	HeapBeforeMB     float64 `json:"heap_before_mb"`
	HeapAfterMB      float64 `json:"heap_after_mb"`
	// HeapEarlyMinMB and HeapLateMinMB are the lowest live heap readings
	// (each sample follows a collection) in the second and the last
	// quarter of the run, so growth between them is memory that is never
	// released, after state caps have had a quarter of the run to fill.
	// Zero when the run had fewer than MinTrendSamples samples.
	HeapEarlyMinMB float64 `json:"heap_early_min_mb"`
	HeapLateMinMB  float64 `json:"heap_late_min_mb"`
}

// MinTrendSamples is how many in-run samples the heap trend needs (five
// per quarter): short runs such as the ci profile are not judged on it.
const MinTrendSamples = 20

// MaxLateHeapGrowth is the tolerated growth of the late live heap over
// the early one: a quarter, plus a fixed allowance for runtime caches.
const (
	MaxLateHeapGrowth   = 0.25
	MaxLateHeapGrowthMB = 32
)

// HeapLeaked reports live heap that kept growing through the run.
func (l LeakReport) HeapLeaked() bool {
	if l.HeapEarlyMinMB == 0 {
		return false
	}
	return l.HeapLateMinMB > l.HeapEarlyMinMB*(1+MaxLateHeapGrowth)+MaxLateHeapGrowthMB
}

// heapTrend fills the early and late minimum heap readings from the
// samples taken during the run (the first and last samples are idle).
func heapTrend(samples []Sample) (early, late float64) {
	if len(samples)-2 < MinTrendSamples {
		return 0, 0
	}
	run := samples[1 : len(samples)-1]
	q := len(run) / 4
	lowest := func(xs []Sample) float64 {
		m := xs[0].HeapMB
		for _, x := range xs[1:] {
			m = min(m, x.HeapMB)
		}
		return m
	}
	return lowest(run[q : 2*q]), lowest(run[3*q:])
}

// MaxGoroutineGrowth is how many more idle goroutines than before the run
// are tolerated afterwards (timers and pools settle) before a leak is
// reported.
const MaxGoroutineGrowth = 64

// Leaked reports a goroutine leak.
func (l LeakReport) Leaked() bool { return l.GoroutinesAfter-l.GoroutinesBefore > MaxGoroutineGrowth }

func sample(start time.Time) Sample {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return Sample{Elapsed: time.Since(start).Seconds(), Goroutines: runtime.NumGoroutine(),
		HeapMB: float64(m.HeapAlloc) / (1 << 20), SysMB: float64(m.Sys) / (1 << 20)}
}

// idle lets in-flight work drain, then samples after a collection.
func idle(closeIdle func(), start time.Time) Sample {
	closeIdle()
	time.Sleep(time.Second)
	closeIdle() // connections returned by requests that were finishing
	time.Sleep(time.Second)
	runtime.GC()
	return sample(start)
}

// idleConns is how long Bindii keeps connections to the application that nobody
// uses (proxy.idle_conn_timeout), and a little more.
const idleConns = 100 * time.Second

// settled is idle, but if there are more goroutines than before it waits until those
// are gone that end by themselves. After a busy minute, Bindii has up to 128
// connections to the application open for the next request. A leak stays.
func settled(closeIdle func(), start time.Time, before int, wait time.Duration) Sample {
	x := idle(closeIdle, start)
	for end := time.Now().Add(wait); x.Goroutines-before > MaxGoroutineGrowth && time.Now().Before(end); {
		time.Sleep(wait / 20)
		x = idle(func() {}, start)
	}
	return x
}

// Execute runs the profile.
func Execute(ctx context.Context, p *Profile, o Options) (*Result, error) {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	dur, err := time.ParseDuration(p.Duration)
	if o.Duration > 0 {
		dur, err = o.Duration, nil
	}
	if err != nil || dur <= 0 {
		return nil, fmt.Errorf("profile duration %q: must be a positive duration", p.Duration)
	}
	seed := p.Seed
	if o.Seed != 0 {
		seed = o.Seed
	}
	if o.Mode != "" {
		switch o.Mode {
		case config.ModeShadow, config.ModeCanary, config.ModeEnforce:
		default:
			return nil, fmt.Errorf("mode %q: must be shadow, canary or enforce", o.Mode)
		}
		cp := *p
		cp.Mode = o.Mode
		p = &cp
	}
	if p.Target != "" {
		// Refuse a remote target before anything starts.
		if err := CheckTarget(p.Target, o.AllowRemote); err != nil {
			return nil, err
		}
	}
	acts, err := actors.Build(p.Actors, seed)
	if err != nil {
		return nil, err
	}

	// Upstream.
	app := upstream.New(upstream.Options{VerboseErrors: p.Upstream.VerboseErrors, RateLimit: p.Upstream.RateLimit, Outage: dur / 3})
	var lc net.ListenConfig
	upLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	upSrv := &http.Server{Handler: app.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = upSrv.Serve(upLn) }()
	defer func() { _ = upSrv.Close() }()

	// Requests and the in-process decision log are streamed to files for
	// the run, so the process heap, which the leak checks read, reflects
	// Bindii rather than the harness's own records.
	spill, err := os.MkdirTemp("", "bindii-harness-run-")
	if err != nil {
		return nil, err
	}
	keepSpill := false
	defer func() {
		if !keepSpill {
			_ = os.RemoveAll(spill)
		}
	}()
	logBuf, err := newFileSink(filepath.Join(spill, "decisions.log"))
	if err != nil {
		return nil, err
	}
	defer logBuf.Close()
	reqSink, err := newFileSink(filepath.Join(spill, "requests.jsonl"))
	if err != nil {
		return nil, err
	}
	defer reqSink.Close()

	// Bindii: external target, or in-process with a captured decision log.
	target := p.Target
	var stop func()
	var engineStats func() proxy.Stats
	if target == "" {
		target, stop, engineStats, err = startBindii(ctx, p, acts, "http://"+upLn.Addr().String(), logBuf, o.Log)
		if err != nil {
			return nil, err
		}
		defer stop()
	}
	if err := CheckTarget(target, o.AllowRemote); err != nil {
		return nil, err
	}

	rec := actors.NewStreamingRecorder(reqSink)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if !o.AllowRemote {
		dialer.Control = localOnlyControl
	}
	base := &http.Transport{Proxy: nil, DialContext: dialer.DialContext, MaxIdleConnsPerHost: 4, DisableCompression: true}
	newClient := func() *http.Client {
		return &http.Client{Transport: base.Clone(),
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	var allActors []*actors.Actor
	closeAll := func() {
		for _, a := range allActors {
			a.CloseIdle()
		}
	}
	// Warm up the wider population of popular fingerprints (not part of
	// the measured run). Every client, population or actor, has its own
	// connection pool built from the same transport, so a fingerprint
	// Bindii takes from a connection belongs to that client alone and the
	// population's browsers match the run's browsers exactly.
	pop := actors.Population(PopulationPerFingerprint)
	allActors = append(append(allActors, pop...), acts...)
	// The population's own requests are not part of the report (its
	// detections come from the decision log by address), so they are
	// discarded rather than held for the whole run.
	popEnv := &actors.Env{Target: strings.TrimRight(target, "/"), NewClient: newClient, Recorder: actors.NewStreamingRecorder(io.Discard), Timeout: 10 * time.Second, Speed: 1}
	actors.Warm(ctx, pop, popEnv)
	env := &actors.Env{Target: strings.TrimRight(target, "/"), NewClient: newClient, Recorder: rec, Timeout: 10 * time.Second, Speed: p.Speed}
	// The idle baseline is taken before the run clock starts.
	t0 := time.Now()
	before := idle(closeAll, t0)
	runCtx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()
	samples := []Sample{before}
	var sampleOut *json.Encoder
	if o.SamplesFile != "" {
		f, err := os.Create(o.SamplesFile) // #nosec G304 -- operator chosen output directory
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		sampleOut = json.NewEncoder(f)
		_ = sampleOut.Encode(before)
	}
	sampleDone := make(chan struct{})
	every := o.SampleEvery
	if every <= 0 {
		every = 10 * time.Second
	}
	go func() {
		defer close(sampleDone)
		tk := time.NewTicker(every)
		defer tk.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-tk.C:
				// Collect first, so each reading is the live set rather
				// than a point on the allocation sawtooth.
				runtime.GC()
				x := sample(t0)
				samples = append(samples, x)
				if sampleOut != nil {
					_ = sampleOut.Encode(x)
				}
			}
		}
	}()
	// The population keeps visiting through the run (each client about
	// every BackgroundPeriod), so popular fingerprints stay common in
	// every identity common_window rather than lapsing after the first.
	bgDone := make(chan struct{})
	go func() {
		defer close(bgDone)
		actors.Background(runCtx, pop, popEnv, BackgroundPeriod)
	}()
	infos := make([]report.ActorInfo, 0, len(acts)+len(pop))
	var wg sync.WaitGroup
	start := time.Now()
	for _, a := range pop {
		info := report.ActorInfo{ID: a.ID, Type: report.PopulationType, Label: string(a.Label), Start: start}
		for _, ip := range a.IPs {
			info.IPs = append(info.IPs, ip.String())
		}
		infos = append(infos, info)
	}
	for i, a := range acts {
		info := report.ActorInfo{ID: a.ID, Type: a.Type, Label: string(a.Label), Start: start}
		for _, ip := range a.IPs {
			info.IPs = append(info.IPs, ip.String())
		}
		infos = append(infos, info)
		wg.Add(1)
		go func(i int, a *actors.Actor) {
			defer wg.Done()
			a.Run(runCtx, env)
		}(i, a)
	}
	wg.Wait()
	cancel()
	<-sampleDone
	<-bgDone
	after := settled(closeAll, t0, before.Goroutines, idleConns)
	samples = append(samples, after)
	if sampleOut != nil {
		_ = sampleOut.Encode(after)
	}
	leak := LeakReport{GoroutinesBefore: before.Goroutines, GoroutinesAfter: after.Goroutines, HeapBeforeMB: before.HeapMB, HeapAfterMB: after.HeapMB}
	leak.HeapEarlyMinMB, leak.HeapLateMinMB = heapTrend(samples)
	var dump bytes.Buffer
	if leak.Leaked() {
		// Grouped stacks, so the report shows what is left running.
		_ = pprof.Lookup("goroutine").WriteTo(&dump, 1)
	}
	if stop != nil {
		stop() // flush the decision log (idempotent; the deferred call is a no-op)
	}
	if err := rec.Err(); err != nil {
		return nil, fmt.Errorf("recording requests: %w", err)
	}
	reqs, err := readRequests(reqSink)
	if err != nil {
		return nil, err
	}
	logBytes, err := logBuf.Contents()
	if err != nil {
		return nil, err
	}
	if p.Target != "" {
		// An external Bindii: read its JSON decision log file.
		if o.DecisionLog == "" {
			o.Log.Warn("external target without a decision log: the report will show no detections")
		} else if logBytes, err = os.ReadFile(o.DecisionLog); err != nil { // #nosec G304 -- operator supplied
			return nil, fmt.Errorf("decision log: %w", err)
		}
	}
	all, err := report.ReadRecords(bytes.NewReader(logBytes))
	if err != nil {
		return nil, err
	}
	// Only records from the measured run count (not the warm-up, or an
	// external log's history).
	recs := all[:0]
	for _, r := range all {
		if !r.Time.Before(start) {
			recs = append(recs, r)
		}
	}
	rep := report.Compute(p.Name, seed, p.Mode, dur, infos, reqs, recs)
	if engineStats != nil {
		st := engineStats()
		rep.InspectedRequests, rep.InspectionBudgetExceeded = st.Requests, st.BudgetExceeded
	}
	reqSink.Close()
	keepSpill = true
	return &Result{Report: rep, Actors: infos, Requests: reqs, RequestLog: reqSink.path, Records: recs, DecisionLog: logBytes,
		Resources: samples, Leak: leak, GoroutineDump: dump.Bytes(), spill: spill}, nil
}

// startBindii starts Bindii in-process on a loopback port.
func startBindii(ctx context.Context, p *Profile, acts []*actors.Actor, upstreamURL string, logW io.Writer, log *slog.Logger) (string, func(), func() proxy.Stats, error) {
	dir, err := os.MkdirTemp("", "bindii-harness-")
	if err != nil {
		return "", nil, nil, err
	}
	cfg := config.Defaults()
	cfg.Mode = p.Mode
	if p.Mode == config.ModeCanary {
		cfg.Rollout.CanaryPercent = 100
	}
	cfg.Server.Listen = "127.0.0.1:0"
	cfg.Server.AdminListen = "127.0.0.1:0"
	cfg.Server.TrustedProxies = []string{"127.0.0.1/32", "::1/128"}
	cfg.Upstream.URL = upstreamURL
	cfg.State.DataDir = dir
	cfg.Admin.Socket = ""
	cfg.Identity.GeoIP = config.GeoIP{}
	cfg.Identity.DatacenterASNsFile = ""
	cfg.Identity.TorExitsFile = ""
	cfg.Identity.PrefixesFile = ""
	cfg.Logging.Level = "error"
	if os.Getenv("BINDII_HARNESS_DEBUG") != "" {
		cfg.Logging.Level = "info"
	}
	cfg.Observability.DecisionsLog = config.DecisionsLog{Enabled: true, Format: "json", File: "stderr", Buffer: 1000000}
	cfg.Observability.Alerts.Rules.CampaignDetected.Enabled = false
	// Enforce-mode runs need decisions immediately (no minimum shadow
	// period) and a tarpit short enough to measure within a run.
	cfg.Rollout.MinShadowPeriod = 0
	cfg.Tarpit.MaxDuration = config.Duration(8 * time.Second)
	cfg.Inspection.Budget = config.Duration(DefaultInspectionBudget)
	if p.InspectionBudget != "" {
		d, err := time.ParseDuration(p.InspectionBudget)
		if err != nil || d <= 0 {
			return "", nil, nil, fmt.Errorf("inspection_budget %q: must be a positive duration", p.InspectionBudget)
		}
		cfg.Inspection.Budget = config.Duration(d)
	}
	allow := map[string]bool{}
	for _, t := range p.Allowlist {
		allow[t] = true
	}
	for _, a := range acts {
		if allow[a.Type] {
			for _, ip := range a.IPs {
				cfg.Allowlist.CIDRs = append(cfg.Allowlist.CIDRs, ip.String()+"/32")
			}
		}
	}
	snap, err := config.FromConfig(cfg)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, nil, fmt.Errorf("harness Bindii configuration: %w", err)
	}
	engine := proxy.NewEngine(proxy.SettingsFromConfig(&cfg), log)
	if os.Getenv("BINDII_HARNESS_DEBUG") != "" {
		log = slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	srv, err := proxy.NewServerWith(config.NewStatic(snap), engine, log, proxy.ServerOptions{Version: "harness", CrawlerResolver: fakeDNS{}})
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, nil, err
	}
	// Capture the decision log in memory.
	if err := srv.Observability().Close(ctx); err != nil {
		log.Warn("closing the default observability service", "error", err.Error())
	}
	obs, err := proxy.NewObservabilityService(&cfg, srv, proxy.ObservabilityOptions{Version: "harness", DecisionLogStderr: logW}, log)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, nil, err
	}
	srv.SetObservability(obs)
	if err := srv.Start(ctx); err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, nil, err
	}
	target := "http://" + srv.Addrs()[0].String()
	// Bindii enables a decoy only once its background conflict check has
	// confirmed the upstream does not serve that path. Wait for it, so the
	// run does not depend on how fast the host is.
	if d := srv.Deception(); d != nil && cfg.Deception.Enabled {
		deadline := time.Now().Add(30 * time.Second)
		for !decoysLive(d.Svc.Decoys()) {
			if time.Now().After(deadline) {
				_ = srv.Stop(context.Background())
				_ = os.RemoveAll(dir)
				return "", nil, nil, errors.New("decoys were not enabled within 30s (the upstream conflict check did not complete)")
			}
			select {
			case <-ctx.Done():
				_ = srv.Stop(context.Background())
				_ = os.RemoveAll(dir)
				return "", nil, nil, ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			_ = srv.Stop(sctx)
			_ = os.RemoveAll(dir)
		})
	}
	return target, stop, srv.Engine().Stats, nil
}

// decoysLive reports whether the conflict check has run: at least one
// decoy is configured and none is still pending.
func decoysLive(ds []*deception.Decoy) bool {
	if len(ds) == 0 {
		return false
	}
	for _, d := range ds {
		if off, reason := d.Disabled(); off && reason == "conflict check pending" {
			return false
		}
	}
	return true
}

// fakeDNS verifies the harness's crawler addresses (66.249.66.0/24) as
// Googlebot with forward-confirmed reverse DNS, and nothing else.
type fakeDNS struct{}

func (fakeDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	a, err := netip.ParseAddr(addr)
	if err != nil || !netip.MustParsePrefix("66.249.66.0/24").Contains(a) {
		return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
	}
	b := a.As4()
	return []string{fmt.Sprintf("crawl-66-249-66-%d.googlebot.com.", b[3])}, nil
}

func (fakeDNS) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	var last int
	if _, err := fmt.Sscanf(strings.TrimSuffix(host, "."), "crawl-66-249-66-%d.googlebot.com", &last); err != nil || last < 0 || last > 255 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return []net.IPAddr{{IP: net.IPv4(66, 249, 66, byte(last))}}, nil
}

// fileSink is a buffered, goroutine-safe file writer.
type fileSink struct {
	mu   sync.Mutex
	f    *os.File
	w    *bufio.Writer
	path string
}

func newFileSink(path string) (*fileSink, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600) // #nosec G304 -- private temporary directory
	if err != nil {
		return nil, err
	}
	return &fileSink{f: f, w: bufio.NewWriterSize(f, 1<<20), path: path}, nil
}

func (s *fileSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// Contents flushes and returns everything written so far.
func (s *fileSink) Contents() ([]byte, error) {
	s.mu.Lock()
	err := s.w.Flush()
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return os.ReadFile(s.path)
}

// Close flushes and closes the file.
func (s *fileSink) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return
	}
	_ = s.w.Flush()
	_ = s.f.Close()
	s.f = nil
}

// readRequests reads the streamed requests back for the report.
func readRequests(s *fileSink) ([]report.Req, error) {
	b, err := s.Contents()
	if err != nil {
		return nil, err
	}
	var out []report.Req
	dec := json.NewDecoder(bytes.NewReader(b))
	for dec.More() {
		var r actors.Request
		if err := dec.Decode(&r); err != nil {
			return nil, fmt.Errorf("requests: %w", err)
		}
		out = append(out, report.Req{Actor: r.Actor, Seq: r.Seq, At: r.At, SrcIP: r.SrcIP, Status: r.Status, Latency: r.Latency,
			Blocked: r.Blocked, Tarpit: r.Tarpit, Challenge: r.Challenge, TimedOut: r.TimedOut})
	}
	return out, nil
}
