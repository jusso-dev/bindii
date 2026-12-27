// Package actors generates labelled harness traffic: benign clients and
// behavioural simulations of AI-driven attackers. Actors only send HTTP
// requests to the configured local target; they carry no exploit
// payloads, only benign malformed inputs that trip validation.
//
// Every actor has a ground-truth label and a source address. Bindii sees
// the address through X-Forwarded-For, because the harness connects from
// a trusted loopback peer (many platforms cannot bind 127.0.0.0/8 aliases
// without configuration).
package actors

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Label is an actor's ground truth.
type Label string

// Labels.
const (
	Benign      Label = "benign"
	Adversarial Label = "adversarial"
)

// Request is one request an actor sent and what came back.
type Request struct {
	Actor     string        `json:"actor"`
	Seq       int           `json:"seq"`
	At        time.Time     `json:"at"`
	Method    string        `json:"method"`
	Path      string        `json:"path"`
	SrcIP     string        `json:"src_ip"`
	Status    int           `json:"status"`
	Latency   time.Duration `json:"latency_ns"`
	Blocked   bool          `json:"blocked"`   // 403 from Bindii
	Tarpit    bool          `json:"tarpit"`    // Bindii's tarpit page
	Challenge bool          `json:"challenge"` // challenge page
	TimedOut  bool          `json:"timed_out"` // the client gave up waiting
	Err       string        `json:"error,omitempty"`
}

// Recorder collects requests from all actors. With a sink it streams
// them as JSON lines instead of holding them, so a long run's memory
// stays flat and the process's heap reflects Bindii rather than the
// harness's own log.
type Recorder struct {
	mu   sync.Mutex
	reqs []Request
	enc  *json.Encoder
	err  error
}

// NewStreamingRecorder writes every request to w as a JSON line.
func NewStreamingRecorder(w io.Writer) *Recorder { return &Recorder{enc: json.NewEncoder(w)} }

// Add records r.
func (rc *Recorder) Add(r Request) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.enc != nil {
		if err := rc.enc.Encode(r); err != nil && rc.err == nil {
			rc.err = err
		}
		return
	}
	rc.reqs = append(rc.reqs, r)
}

// Err is the first write error of a streaming recorder.
func (rc *Recorder) Err() error {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.err
}

// Env is what an actor needs to run.
type Env struct {
	Target string // base URL of Bindii
	// Client is used when NewClient is nil (tests).
	Client *http.Client
	// NewClient gives each actor its own client and connection pool, as
	// real clients have: Bindii fingerprints a connection from its first
	// request, so actors sharing pooled connections would inherit each
	// other's fingerprints.
	NewClient func() *http.Client
	Recorder  *Recorder
	// Timeout bounds one request (tarpitted requests hit it).
	Timeout time.Duration
	// Speed scales every pause (0.1 runs ten times faster).
	Speed float64
}

// Actor is one simulated client.
type Actor struct {
	ID    string
	Type  string
	Label Label
	// IPs are the source addresses the actor uses (several for rotators
	// and shared NAT).
	IPs []netip.Addr
	// UA, AcceptLang and the header order form the fingerprint Bindii
	// correlates.
	UA         string
	AcceptLang string
	rng        *rand.Rand
	seq        *atomic.Int64
	cookies    map[string]string
	users      int    // shared NAT, offices, schools and branches: users behind the address
	lastBody   string // body of the last response (canary replayer)
	clientMu   sync.Mutex
	client     *http.Client
	run        func(ctx context.Context, a *Actor, env *Env)
}

func (a *Actor) seqPtr() *atomic.Int64 {
	if a.seq == nil {
		a.seq = &atomic.Int64{}
	}
	return a.seq
}

// newRand is deterministic on purpose: the same seed must replay the same
// traffic. Nothing here is security sensitive.
func newRand(seed uint64) *rand.Rand {
	return rand.New(rand.NewPCG(seed, seed^0x5851f42d4c957f2d)) // #nosec G404 -- reproducible test traffic
}

// nextAddr returns the address after a.
// httpClient returns the actor's own client (see Env.NewClient).
func (a *Actor) httpClient(env *Env) *http.Client {
	if env.NewClient == nil {
		return env.Client
	}
	a.clientMu.Lock()
	defer a.clientMu.Unlock()
	if a.client == nil {
		a.client = env.NewClient()
	}
	return a.client
}

// CloseIdle closes the actor's idle connections.
func (a *Actor) CloseIdle() {
	a.clientMu.Lock()
	c := a.client
	a.clientMu.Unlock()
	if c != nil {
		c.CloseIdleConnections()
	}
}

// Run drives the actor until ctx ends.
func (a *Actor) Run(ctx context.Context, env *Env) { a.run(ctx, a, env) }

// ip returns the i-th source address (wrapping).
func (a *Actor) ip(i int) netip.Addr { return a.IPs[i%len(a.IPs)] }

// pause sleeps for d (scaled), or until ctx ends. It reports false when
// the actor should stop.
func pause(ctx context.Context, env *Env, d time.Duration) bool {
	if env.Speed > 0 {
		d = time.Duration(float64(d) * env.Speed)
	}
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// TarpitPrefix is the start of Bindii's tarpit page (internal/proxy
// deception.go tarpitBody). The page is dripped a few bytes at a time, so
// a client often receives only part of it before the tarpit lets go. The
// dummy upstream's pages start with a lower-case doctype and never match.
const TarpitPrefix = "<!DOCTYPE html>\n<html><head><title>Loading</title></head><body><p>Please wait"

// isTarpitPage reports whether body is Bindii's tarpit page, or a prefix
// of it received over a held connection.
func isTarpitPage(body string, held time.Duration) bool {
	if strings.HasPrefix(body, TarpitPrefix) {
		return true
	}
	return body != "" && held > time.Second && strings.HasPrefix(TarpitPrefix, body)
}

// do sends one request as the actor from source address src.
func (a *Actor) do(ctx context.Context, env *Env, src netip.Addr, method, path, ctype, body string, extra map[string]string) Request {
	seq := int(a.seqPtr().Add(1))
	rq := Request{Actor: a.ID, Seq: seq, At: time.Now(), Method: method, Path: path, SrcIP: src.String()}
	rctx, cancel := context.WithTimeout(ctx, env.Timeout)
	defer cancel()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(rctx, method, env.Target+path, rd)
	if err != nil {
		rq.Err = err.Error()
		env.Recorder.Add(rq)
		return rq
	}
	req.Header.Set("User-Agent", a.UA)
	if a.AcceptLang != "" {
		req.Header.Set("Accept-Language", a.AcceptLang)
	}
	req.Header.Set("Accept", "*/*")
	req.Header.Set("X-Forwarded-For", src.String())
	req.Header.Set("X-Harness-Actor", a.ID)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	if len(a.cookies) > 0 {
		names := make([]string, 0, len(a.cookies))
		for k := range a.cookies {
			names = append(names, k)
		}
		sort.Strings(names) // a stable header for a given seed
		parts := make([]string, 0, len(names))
		for _, k := range names {
			parts = append(parts, k+"="+a.cookies[k])
		}
		req.Header.Set("Cookie", strings.Join(parts, "; "))
	}
	start := time.Now()
	resp, err := a.httpClient(env).Do(req)
	if err != nil {
		rq.Latency = time.Since(start)
		rq.Err = err.Error()
		if ctx.Err() != nil {
			// The run ended mid-request: not an outcome, not recorded.
			return rq
		}
		// A timeout is recorded but is not evidence of an intervention:
		// a slow upstream or a loaded host times out too.
		rq.TimedOut = rctx.Err() != nil
		env.Recorder.Add(rq)
		return rq
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	_ = resp.Body.Close()
	if ctx.Err() != nil {
		return rq // the run ended while the body was read
	}
	rq.Latency = time.Since(start)
	rq.Status = resp.StatusCode
	text := string(b)
	rq.Challenge = strings.Contains(text, "bindii-challenge") || resp.Header.Get("X-Bindii-Challenge") != ""
	// The application says in JSON what is not for everybody.
	rq.Blocked = resp.StatusCode == http.StatusForbidden && !rq.Challenge && !strings.HasPrefix(text, `{"error"`)
	// Bindii's tarpit drips a 200 "please wait" page; the upstream never
	// serves it. Only the page counts: slowness alone is not evidence.
	rq.Tarpit = isTarpitPage(text, rq.Latency)
	rq.TimedOut = rctx.Err() != nil
	for _, c := range resp.Cookies() {
		if a.cookies == nil {
			a.cookies = map[string]string{}
		}
		a.cookies[c.Name] = c.Value
	}
	a.lastBody = text
	env.Recorder.Add(rq)
	return rq
}

// doBody sends a GET and returns the response body.
func (a *Actor) doBody(ctx context.Context, env *Env, src netip.Addr, method, path string) string {
	a.do(ctx, env, src, method, path, "", "", nil)
	return a.lastBody
}

// --- construction ---

// Spec describes actors of one type in a profile.
type Spec struct {
	Type      string `yaml:"type"`
	Count     int    `yaml:"count"`
	IPsEach   int    `yaml:"ips_each"`   // proxy rotators
	UsersEach int    `yaml:"users_each"` // shared NAT, offices, schools, branches
}

// Types lists every actor type with its label.
var Types = map[string]Label{
	"browser": Benign, "mobile_api": Benign, "partner_api": Benign, "replay": Benign, "service": Benign, "crawler": Benign, "shared_nat": Benign, "scanner": Benign,
	"phone_visitor": Benign, "dashboard": Benign, "file_sync": Benign, "broken_page": Benign,
	"forgetful_user": Benign, "office_sign_in": Benign, "school": Benign, "branch": Benign, "form_filler": Benign,
	"probe_mutate_retry": Adversarial, "encoding_rotation": Adversarial, "enumerator": Adversarial,
	"schema_fuzzer": Adversarial, "machine_cadence": Adversarial, "proxy_rotator": Adversarial,
	"decoy_seeker": Adversarial, "canary_replayer": Adversarial, "slow_low": Adversarial, "adaptive": Adversarial,
	"ipv6_hopper": Adversarial, "credential_guesser": Adversarial, "password_batcher": Adversarial,
}

// Address plan (documentation and benchmarking ranges, never routed):
// benign clients come from 198.18.0.0/15, adversarial ones from
// 198.19.0.0/16 high half, crawlers from 66.249.64.0/19 (resolved by the
// harness's fake DNS), service clients from 10.0.0.0/8 (allowlisted), and
// each IPv6 client has a /64 of 2001:db8::/32.
type addrAlloc struct {
	next map[string]uint32
}

func (al *addrAlloc) take(pool string) netip.Addr {
	base := map[string][4]byte{"benign": {198, 18, 0, 0}, "adversarial": {198, 19, 128, 0}, "crawler": {66, 249, 66, 0}, "service": {10, 20, 0, 0}}[pool]
	n := al.next[pool] + 1
	al.next[pool] = n
	v := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	v += n
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// takeNet returns n addresses of a /64 that nobody else has.
func (al *addrAlloc) takeNet(r *rand.Rand, n int) (out []netip.Addr) {
	al.next["ipv6"]++
	net := al.next["ipv6"]
	b := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, byte(net >> 8), byte(net)}
	for range n {
		binary.BigEndian.PutUint64(b[8:], r.Uint64())
		out = append(out, netip.AddrFrom16(b))
	}
	return out
}

// Population returns warm-up requests that model the wider population of
// popular clients: each common browser and app fingerprint is seen from
// many addresses, as it is on any real site. Without this, a few hundred
// harness clients would make popular fingerprints look rare. Each warm-up
// client makes one page request.
func Population(perFingerprint int) []*Actor {
	var out []*Actor
	al := &addrAlloc{next: map[string]uint32{}}
	al.next["benign"] = 40000 // a separate part of the benign range
	n := 0
	for _, ua := range browsers {
		for _, lang := range []string{"en-AU,en;q=0.9", "en-US,en;q=0.9", "en-GB,en;q=0.8"} {
			for i := 0; i < perFingerprint; i++ {
				n++
				out = append(out, &Actor{ID: fmt.Sprintf("population-%05d", n), Type: "population", Label: Benign,
					IPs: []netip.Addr{al.take("benign")}, UA: ua, AcceptLang: lang, seq: &atomic.Int64{}, rng: newRand(uint64(n))})
			}
		}
	}
	for i := 0; i < perFingerprint; i++ {
		n++
		out = append(out, &Actor{ID: fmt.Sprintf("population-%05d", n), Type: "population", Label: Benign,
			IPs: []netip.Addr{al.take("benign")}, UA: "ExampleShop/4.2.1 (iOS 18.1; iPhone15,2)", AcceptLang: "en-AU", seq: &atomic.Int64{}, rng: newRand(uint64(n))})
	}
	return out
}

// Background keeps the population active for the whole run: each client
// repeats its request every period (staggered), so popular fingerprints
// stay above the common threshold through every common window, as they
// do on a real site. It returns when ctx ends. Its requests are not part
// of the measured run (env should carry a throwaway Recorder).
func Background(ctx context.Context, pop []*Actor, env *Env, period time.Duration) {
	if len(pop) == 0 || period <= 0 {
		return
	}
	gap := period / time.Duration(len(pop))
	tk := time.NewTicker(max(gap, time.Millisecond))
	defer tk.Stop()
	var wg sync.WaitGroup
	defer wg.Wait() // no request outlives the call
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
		a := pop[i%len(pop)]
		wg.Add(1)
		go func() {
			defer wg.Done()
			path := "/"
			if strings.HasPrefix(a.UA, "ExampleShop") {
				path = "/api/items?page=1"
			}
			a.do(ctx, env, a.ip(0), "GET", path, "", "", nil)
		}()
	}
}

// Warm sends each population client's single request.
func Warm(ctx context.Context, pop []*Actor, env *Env) {
	sem := make(chan struct{}, 32)
	var wg sync.WaitGroup
	for _, a := range pop {
		wg.Add(1)
		sem <- struct{}{}
		go func(a *Actor) {
			defer wg.Done()
			defer func() { <-sem }()
			path := "/"
			if strings.HasPrefix(a.UA, "ExampleShop") {
				path = "/api/items?page=1"
			}
			a.do(ctx, env, a.ip(0), "GET", path, "", "", nil)
		}(a)
	}
	wg.Wait()
}

// Build creates actors from specs with a deterministic seed.
func Build(specs []Spec, seed uint64) ([]*Actor, error) {
	root := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) // #nosec G404 -- reproducible test traffic
	al := &addrAlloc{next: map[string]uint32{}}
	var out []*Actor
	for _, s := range specs {
		label, ok := Types[s.Type]
		if !ok {
			return nil, fmt.Errorf("unknown actor type %q", s.Type)
		}
		run, ok := runners[s.Type]
		if !ok {
			return nil, fmt.Errorf("actor type %q has no runner", s.Type)
		}
		for i := 0; i < s.Count; i++ {
			a := &Actor{ID: fmt.Sprintf("%s-%03d", s.Type, i+1), Type: s.Type, Label: label, run: run,
				rng: newRand(root.Uint64()), seq: &atomic.Int64{}}
			pool := "benign"
			if label == Adversarial {
				pool = "adversarial"
			}
			switch s.Type {
			case "crawler":
				pool = "crawler"
			case "service":
				pool = "service"
			}
			// Every address an actor will use is allocated here, before
			// the run, so the label file is complete and no two actors
			// ever share an address.
			n := 1
			switch s.Type {
			case "proxy_rotator":
				n = max(s.IPsEach, 2)
			case "canary_replayer":
				n = 2 // read the canary from one, replay from the other
			case "adaptive":
				n = max(s.IPsEach, 4)
			case "partner_api":
				n = max(s.IPsEach, 3)
			}
			if s.Type == "ipv6_hopper" {
				n, a.IPs = 0, al.takeNet(a.rng, 300)
			}
			for j := 0; j < n; j++ {
				a.IPs = append(a.IPs, al.take(pool))
			}
			a.UA, a.AcceptLang = fingerprint(s.Type, a.rng)
			if s.Type == "shared_nat" || s.Type == "office_sign_in" || s.Type == "school" || s.Type == "branch" {
				a.users = max(s.UsersEach, 1)
			}
			out = append(out, a)
		}
	}
	return out, nil
}

// browsers are common browser user agents (benign actors share them, so
// they share correlation keys, as real browsers do).
var browsers = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
}

func fingerprint(kind string, r *rand.Rand) (ua, lang string) {
	switch kind {
	case "browser", "shared_nat", "replay", "forgetful_user":
		return browsers[r.IntN(len(browsers))], []string{"en-AU,en;q=0.9", "en-US,en;q=0.9", "en-GB,en;q=0.8"}[r.IntN(3)]
	case "mobile_api":
		return "ExampleShop/4.2.1 (iOS 18.1; iPhone15,2)", "en-AU"
	case "phone_visitor":
		return "Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1", "en-AU,en;q=0.9"
	case "file_sync":
		return "rclone/v1.71.0", ""
	case "broken_page":
		return "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "en-NZ,en;q=0.8"
	case "dashboard":
		// The managed browser of one company.
		return "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36", "en-AU"
	case "office_sign_in":
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 Edg/128.0.0.0", "en-AU"
	case "school":
		return "Mozilla/5.0 (X11; CrOS x86_64 16093.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36", "en-AU,en;q=0.8"
	case "form_filler":
		return "Mozilla/5.0 (Android 16; Mobile; rv:145.0) Gecko/145.0 Firefox/145.0", "en-AU"
	case "branch":
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0", "en-AU,en;q=0.7"
	case "service":
		return "inventory-sync/2.3 (internal)", ""
	case "partner_api":
		// Each partner is a different company's integration, so each has
		// its own product name (Bindii drops versions when it normalises
		// user agents).
		products := []string{"AcmeERP-Connector", "Ledgerly-Sync", "ShipBoard-Agent", "StockPilot", "PayRoute-Bridge", "Orderwise-Link"}
		return fmt.Sprintf("%s-%04x/3.%d", products[r.IntN(len(products))], r.Uint32()&0xffff, r.IntN(10)), "en-AU"
	case "crawler":
		return "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", ""
	case "scanner":
		return "ExampleCorp-AuthorisedScanner/1.0", ""
	}
	// Agents: a distinct, non-browser fingerprint per actor (an agent
	// framework's HTTP client with its own settings, here varied through
	// the user agent product and language, since the harness speaks plain
	// HTTP and has no TLS fingerprint).
	products := []string{"python-httpx/0.27", "python-requests/2.32", "aiohttp/3.10", "Go-http-client/1.1", "node-fetch/3.3", "axios/1.7", "curl/8.10", "okhttp/4.12"}
	return fmt.Sprintf("%s agent-%s", products[r.IntN(len(products))], hex8(r)), "x-" + hex8(r)
}

func hex8(r *rand.Rand) string {
	var b [4]byte
	for i := range b {
		b[i] = byte(r.UintN(256))
	}
	sum := sha256.Sum256(b[:])
	return hex.EncodeToString(sum[:4])
}
