package deception

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// HitKind distinguishes deception events.
type HitKind string

// Hit kinds.
const (
	HitDecoy       HitKind = "decoy_hit"
	HitCanaryReuse HitKind = "canary_reuse"
	HitTarpitAbort HitKind = "tarpit_early_disconnect"
)

// Hit is a deception event, sanitised for logging.
type Hit struct {
	Kind      HitKind
	Decoy     string // decoy path
	Host      string // that was asked for
	Keys      []scoring.Key
	Action    string // log | tarpit | block
	Duration  time.Duration
	Canary    *Canary // for canary reuse: the original issue
	Time      time.Time
	Method    string // sanitised
	Path      string // sanitised, truncated
	UserAgent string // sanitised, truncated
	BodyHash  string // HMAC of a submitted body (credentials are never kept)
	Shadow    bool   // seen in shadow mode
}

// Settings are the reloadable service settings.
type Settings struct {
	HitAction         string
	HitDuration       time.Duration
	ShadowServeDecoys bool
	GenericErrors     bool
	JitterMin         time.Duration
	JitterMax         time.Duration
	TarpitEnabled     bool
	LLMBait           bool
}

// Stats are counters for metrics and the admin API.
type Stats struct {
	DecoyHits   map[string]uint64
	CanaryReuse uint64
	Canaries    int
	Tarpit      TarpitStats
}

// Service holds the decoy matcher, templates, canary registry and tarpit.
type Service struct {
	matcher   atomic.Pointer[Matcher]
	templates map[string]*Template
	Canaries  *Registry
	Tarpit    *Tarpit
	settings  atomic.Pointer[Settings]
	log       *slog.Logger

	mu          sync.Mutex
	decoyHits   map[string]uint64
	canaryReuse atomic.Uint64
	sinks       []func(Hit)
}

// NewService builds the service.
func NewService(decoys []*Decoy, s Settings, reg *Registry, tp *Tarpit, log *slog.Logger) (*Service, error) {
	if log == nil {
		log = slog.Default()
	}
	tm, err := LoadTemplates()
	if err != nil {
		return nil, err
	}
	svc := &Service{templates: tm, Canaries: reg, Tarpit: tp, log: log.With("component", "deception"), decoyHits: map[string]uint64{}}
	svc.matcher.Store(NewMatcher(decoys))
	svc.Apply(s)
	tp.OnDisconnect(func(ip netipAddr, held time.Duration) {
		svc.emit(Hit{Kind: HitTarpitAbort, Keys: []scoring.Key{{Kind: scoring.KeyIP, Val: ip.String()}}, Time: time.Now(), Duration: held})
	})
	return svc, nil
}

// Apply swaps reloadable settings.
func (s *Service) Apply(st Settings) {
	cp := st
	s.settings.Store(&cp)
}

// Settings returns the current settings.
func (s *Service) Settings() Settings { return *s.settings.Load() }

// SetDecoys replaces the decoy set, skipping decoys the upstream conflict
// check disabled (keyed by Decoy.Key).
func (s *Service) SetDecoys(d []*Decoy, disabled map[string]string) {
	s.matcher.Store(NewMatcherExcluding(d, disabled))
}

// Decoys returns the decoys and whether each is active.
func (s *Service) Decoys() []*Decoy { return s.matcher.Load().All() }

// AddSink registers a hit consumer (decision store, scoring, metrics).
func (s *Service) AddSink(f func(Hit)) {
	s.mu.Lock()
	s.sinks = append(s.sinks, f)
	s.mu.Unlock()
}

func (s *Service) emit(h Hit) {
	s.mu.Lock()
	sinks := s.sinks
	s.mu.Unlock()
	for _, f := range sinks {
		f(h)
	}
}

// Stats returns counters.
func (s *Service) Stats() Stats {
	st := Stats{DecoyHits: map[string]uint64{}, CanaryReuse: s.canaryReuse.Load(), Canaries: s.Canaries.Len(), Tarpit: s.Tarpit.Stats()}
	s.mu.Lock()
	for k, v := range s.decoyHits {
		st.DecoyHits[k] = v
	}
	s.mu.Unlock()
	return st
}

// Match returns the decoy for a request, or nil.
func (s *Service) Match(r *http.Request) *Decoy {
	return s.matcher.Load().Match(scoring.RequestPath(r.URL), r.Method)
}

// ServeDecoy writes the decoy response for d, issuing per-client canaries,
// and records the hit. keys are the client's identities (IP first).
// Submitted bodies (for example to the fake login form) are read up to a
// small limit, hashed for correlation and discarded: credentials are never
// stored.
func (s *Service) ServeDecoy(w http.ResponseWriter, r *http.Request, d *Decoy, keys []scoring.Key, shadow bool, next http.Handler) {
	now := time.Now()
	st := s.settings.Load()
	passthrough := shadow && !st.ShadowServeDecoys && next != nil
	var bodyHash string
	if !passthrough && r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		// HMAC under the deployment secret: the log cannot be used to test
		// password guesses offline. The body is only consumed when a decoy
		// template answers; a shadow passthrough keeps it intact.
		h := hmac.New(sha256.New, s.Canaries.secret)
		_, _ = io.Copy(h, io.LimitReader(r.Body, 64<<10))
		bodyHash = hex.EncodeToString(h.Sum(nil))[:16]
	}
	s.mu.Lock()
	s.decoyHits[d.Path]++
	s.mu.Unlock()
	hit := Hit{
		Host: r.Host,
		Kind: HitDecoy, Decoy: d.Path, Keys: keys, Action: st.HitAction, Duration: st.HitDuration, Time: now, Shadow: shadow,
		Method: Sanitise(r.Method, 16), Path: Sanitise(r.URL.EscapedPath(), 256), UserAgent: Sanitise(r.UserAgent(), 256), BodyHash: bodyHash,
	}
	s.log.Info("decoy hit", "decoy", d.Path, "method", hit.Method, "path", hit.Path, "user_agent", hit.UserAgent,
		"action", hit.Action, "shadow", shadow)
	s.emit(hit)

	if shadow && !st.ShadowServeDecoys {
		if next != nil {
			next.ServeHTTP(w, r) // shadow mode: the upstream answers as usual
			return
		}
		writePlain404(w)
		return
	}
	t := s.templates[d.Response]
	if t == nil {
		writePlain404(w)
		return
	}
	issued := keys
	n := 0
	body, _, err := t.Render(r.Host, NormalisePath(r.URL.EscapedPath()), now, func(int) string {
		if !d.Canary {
			return randomFiller()
		}
		var k scoring.Key
		if len(issued) > 0 {
			k = issued[0]
		}
		n++
		return s.Canaries.IssueN(d.Path, k, n).Value
	})
	if err != nil {
		writePlain404(w)
		return
	}
	h := http.Header{}
	h.Set("Content-Type", t.ContentType)
	// Canaries are per client: a shared cache must never store a decoy.
	h.Set("Cache-Control", "no-store, private")
	status := http.StatusOK
	if d.Response == "generic_404" {
		status = http.StatusNotFound
	}
	// Slow LLM bait wastes an agent's time and tokens: the fake completion
	// is dripped through the tarpit when enabled.
	if d.Response == "llm_fake" && st.LLMBait && st.TarpitEnabled && !shadow && len(keys) > 0 {
		if ip, ok := keyIP(keys); ok {
			if err := s.Tarpit.Serve(w, r, ip, status, h, body); err == nil {
				return
			}
		}
	}
	for k, v := range h {
		w.Header()[k] = v
	}
	// Request-derived values in templates are sanitised (printable ASCII
	// without markup or quote characters) before rendering.
	writeWhole(w, status, body)
}

// SetLength sets the length of a response, unless an application that has Bindii
// in it compresses what it gets: the length is another one then.
func SetLength(h http.Header, n int) {
	if h.Get("Content-Encoding") == "" {
		h.Set("Content-Length", strconv.Itoa(n))
	}
}

// writeWhole writes a response with its length, as any server does for a file.
func writeWhole(w http.ResponseWriter, status int, body []byte) {
	SetLength(w.Header(), len(body))
	w.WriteHeader(status)
	_, _ = w.Write(body) // #nosec G705 -- see the callers
}

// maxSeals is how many values of one request are checked for being a canary
// that the registry does not know. More than a thousand made-up ones fit into
// the headers, and would use up the time there is to inspect the request.
const maxSeals = 32

// CheckCanaries scans request text (path, query, headers, inspected body)
// for canary values. It returns the first issued canary found that is not
// the client's own: own reports whether a canary was issued to the client
// presenting it. A client's own canaries never hide one it was not given.
func (s *Service) CheckCanaries(own func(Canary) bool, parts ...string) (Canary, bool) {
	seals := 0
	for _, p := range parts {
		for _, v := range s.Canaries.Find(p) {
			c, ok := s.Canaries.known(v)
			if !ok && seals < maxSeals {
				seals++
				c, ok = s.Canaries.open(v)
			}
			if ok && !own(c) {
				if c.Sealed {
					c.Decoy = s.decoyOf(c)
				}
				return c, true
			}
		}
	}
	return Canary{}, false
}

// decoyOf returns the path of the decoy that a sealed canary comes from.
func (s *Service) decoyOf(c Canary) string {
	for _, d := range s.Decoys() {
		if s.Canaries.short("decoy", d.Path, decoyBits) == c.decoy {
			return d.Path
		}
	}
	return "unknown"
}

// RecordCanaryReuse records a canary presented by a client.
func (s *Service) RecordCanaryReuse(c Canary, keys []scoring.Key, r *http.Request, shadow bool) {
	s.canaryReuse.Add(1)
	st := s.settings.Load()
	cc := c
	h := Hit{Kind: HitCanaryReuse, Decoy: c.Decoy, Keys: keys, Action: st.HitAction, Duration: st.HitDuration, Canary: &cc, Shadow: shadow,
		Time: time.Now(), Method: Sanitise(r.Method, 16), Path: Sanitise(r.URL.EscapedPath(), 256), UserAgent: Sanitise(r.UserAgent(), 256)}
	to := c.IssuedTo.Val
	if c.Sealed {
		to = "a client before the last restart, or of another instance"
	}
	s.log.Warn("canary reuse", "decoy", c.Decoy, "issued_to", to, "issued_at", c.IssuedAt.UTC().Format(time.RFC3339), "presented_by", keyVal(keys), "path", h.Path)
	s.emit(h)
}

// WriteGeneric writes the uniform response for flagged clients: the same
// status, body and headers whatever the underlying reason, after optional
// jitter. Used for blocks, among others, when generic_errors is on.
func (s *Service) WriteGeneric(ctx context.Context, w http.ResponseWriter) {
	s.Jitter(ctx)
	h := w.Header()
	for k := range h {
		delete(h, k)
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	writeWhole(w, http.StatusForbidden, []byte("Forbidden\n"))
}

// Jitter sleeps for a random duration in the configured range.
func (s *Service) Jitter(ctx context.Context) {
	st := s.settings.Load()
	if st.JitterMax <= 0 {
		return
	}
	d := st.JitterMin
	if span := st.JitterMax - st.JitterMin; span > 0 {
		d += time.Duration(rand.Int64N(int64(span))) // #nosec G404 -- timing jitter, not security sensitive
	}
	select {
	case <-time.After(d):
	case <-ctx.Done():
	}
}

func writePlain404(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	writeWhole(w, http.StatusNotFound, []byte("<!DOCTYPE html>\n<html><head><title>404 Not Found</title></head>\n<body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>\n"))
}

func randomFiller() string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	b := make([]byte, 23)
	for i := range b {
		b[i] = alpha[rand.IntN(len(alpha))] // #nosec G404 -- filler for non-canary decoys, never checked
	}
	return string(b)
}

// Sanitise makes attacker-controlled strings safe for logs and for LLM
// log analysis: control characters and newlines are dropped, invalid
// UTF-8 is replaced, and the length is capped.
func Sanitise(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == ' ' || r == ' ' {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func keyVal(keys []scoring.Key) string {
	if len(keys) == 0 {
		return ""
	}
	return keys[0].Val
}
