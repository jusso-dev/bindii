package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
)

func TestPrefixMatchSegmentBoundary(t *testing.T) {
	cases := []struct {
		path, prefix string
		want         bool
	}{
		{"/v2", "/v2", true}, {"/v2/x", "/v2", true}, {"/v20", "/v2", false},
		{"/static-private", "/static", false}, {"/static/a", "/static/", true},
		{"/anything", "/", true}, {"/", "/", true}, {"/a", "/b", false},
	}
	for _, c := range cases {
		if got := prefixMatch(c.path, c.prefix); got != c.want {
			t.Errorf("prefixMatch(%q, %q) = %v", c.path, c.prefix, got)
		}
	}
}

type failingReader struct{ n int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errors.New("connection reset")
	}
	k := min(len(p), f.n)
	f.n -= k
	return k, nil
}

func TestClientBodyErrorIs400AndNotInternal(t *testing.T) {
	e := newTestEngine(Settings{ErrorThreshold: 1, Window: time.Minute, Cooldown: time.Minute, MaxBodyInspect: 1024})
	e.SetStages([]Stage{StageFunc{N: "body", Body: true, F: func(context.Context, *RequestContext) (Action, error) {
		return Action{}, nil
	}}})
	called := false
	h := e.Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/", io.NopCloser(&failingReader{n: 10}))
		req.ContentLength = 100 // declared length; the client stops after 10 bytes
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("code %d", rec.Code)
		}
	}
	if called {
		t.Fatal("request with broken body forwarded")
	}
	if st := e.Stats(); st.CircuitOpen || st.InspectionErrors != 0 {
		t.Fatalf("client body errors counted as internal: %+v", st)
	}
}

// lateBody takes an hour, by the engine's clock, to arrive.
type lateBody struct {
	io.Reader
	clock *atomic.Int64
	once  sync.Once
}

func (b *lateBody) Read(p []byte) (int, error) {
	b.once.Do(func() { b.clock.Add(int64(time.Hour)) })
	return b.Reader.Read(p)
}

func TestBodyReadOutsideBudget(t *testing.T) {
	e := newTestEngine(Settings{Budget: time.Minute, MaxBodyInspect: 1024})
	start := time.Now()
	var clock atomic.Int64 // not real time: a busy machine must not fail this
	e.now = func() time.Time { return start.Add(time.Duration(clock.Load())) }
	var got string
	e.SetStages([]Stage{StageFunc{N: "body", Body: true, F: func(_ context.Context, rc *RequestContext) (Action, error) {
		b, err := rc.InspectBody()
		got = string(b)
		return Action{}, err
	}}})
	req := httptest.NewRequest(http.MethodPost, "/", &lateBody{Reader: strings.NewReader("slow-body"), clock: &clock})
	req.ContentLength = int64(len("slow-body"))
	rec := httptest.NewRecorder()
	e.Handler(okHandler()).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || got != "slow-body" || e.Stats().BudgetExceeded != 0 || clock.Load() == 0 {
		t.Fatalf("code %d body %q budget %d", rec.Code, got, e.Stats().BudgetExceeded)
	}
}

func TestDeadlineErrorIsBudgetNotInternal(t *testing.T) {
	e := newTestEngine(Settings{Budget: 5 * time.Millisecond, ErrorThreshold: 1, Window: time.Minute, Cooldown: time.Minute})
	e.SetStages([]Stage{StageFunc{N: "ctx", F: func(ctx context.Context, _ *RequestContext) (Action, error) {
		<-ctx.Done()
		return Action{}, ctx.Err()
	}}})
	for i := 0; i < 3; i++ {
		serve(e.Handler(okHandler()))
	}
	st := e.Stats()
	if st.BudgetExceeded != 3 || st.InspectionErrors != 0 || st.CircuitOpen {
		t.Fatalf("stats %+v", st)
	}
}

func TestClientCancelNotInternal(t *testing.T) {
	e := newTestEngine(Settings{ErrorThreshold: 1, Window: time.Minute, Cooldown: time.Minute})
	e.SetStages([]Stage{StageFunc{N: "ctx", F: func(ctx context.Context, _ *RequestContext) (Action, error) {
		return Action{}, ctx.Err()
	}}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	e.Handler(okHandler()).ServeHTTP(httptest.NewRecorder(), req)
	if st := e.Stats(); st.InspectionErrors != 0 || st.CircuitOpen {
		t.Fatalf("client cancel counted: %+v", st)
	}
}

func TestFromContextClearedAfterRequest(t *testing.T) {
	e := newTestEngine(Settings{})
	var kept context.Context
	h := e.Handler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if _, ok := FromContext(r.Context()); !ok {
			t.Error("missing during request")
		}
		kept = r.Context()
	}))
	serve(h)
	if _, ok := FromContext(kept); ok {
		t.Fatal("RequestContext still reachable after the request completed")
	}
}

func TestResolverPanicContained(t *testing.T) {
	e := newTestEngine(Settings{})
	e.SetResolver(func(*http.Request) identity.Client { panic("bad header") })
	var ip string
	e.AddObserver(ObserverFunc(func(rc *RequestContext) { ip = rc.Client.IP.String() }))
	rec := serve(e.Handler(okHandler()))
	if rec.Code != http.StatusOK || e.Stats().Panics != 1 || ip != "192.0.2.1" {
		t.Fatalf("code %d panics %d ip %q", rec.Code, e.Stats().Panics, ip)
	}
}

func TestResponderPanicContained(t *testing.T) {
	e := newTestEngine(Settings{})
	e.SetStages([]Stage{StageFunc{N: "b", F: func(context.Context, *RequestContext) (Action, error) {
		return Action{Kind: ActionChallenge}, nil
	}}})
	e.SetResponder(ActionChallenge, func(http.ResponseWriter, *http.Request, *RequestContext) { panic("responder") })
	rec := serve(e.Handler(okHandler()))
	if rec.Code != http.StatusForbidden || e.Stats().Panics != 1 {
		t.Fatalf("code %d panics %d", rec.Code, e.Stats().Panics)
	}
}

func TestRouterKeptForUnrelatedReload(t *testing.T) {
	a := config.Defaults()
	b := a
	b.Logging.Level = "debug"
	b.Mode = config.ModeEnforce
	b.Inspection.Budget = config.Duration(2 * time.Millisecond)
	if routerChanged(&a, &b) {
		t.Fatal("router rebuilt for unrelated keys")
	}
	b.Upstream.URL = "http://127.0.0.1:1"
	if !routerChanged(&a, &b) {
		t.Fatal("upstream change missed")
	}
	c := a
	c.Proxy.Routes = []config.Route{{Host: "*", PathPrefix: "/", Upstream: "http://127.0.0.1:2"}}
	if !routerChanged(&a, &c) {
		t.Fatal("route change missed")
	}
}

func TestResolverPanicFailClosed(t *testing.T) {
	e := newTestEngine(Settings{FailClosed: true})
	e.SetResolver(func(*http.Request) identity.Client { panic("bad header") })
	if rec := serve(e.Handler(okHandler())); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code %d", rec.Code)
	}
}

func TestRouterCapturedAtEntry(t *testing.T) {
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "a")
	}))
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "b") }))
	defer a.Close()
	defer b.Close()
	cfg := testDefaults()
	cfg.Upstream.URL = a.URL
	prov := newTestProvider(t, cfg)
	srv, err := NewServer(prov, newTestEngine(Settings{}), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	pr, pw := io.Pipe()
	done := make(chan string)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/", pr)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		done <- rec.Body.String()
	}()
	time.Sleep(50 * time.Millisecond)
	cfg2 := cfg
	cfg2.Upstream.URL = b.URL
	r2, err := srv.buildRouter(&cfg2)
	if err != nil {
		t.Fatal(err)
	}
	srv.router.Store(r2)
	_, _ = io.WriteString(pw, "body")
	_ = pw.Close()
	if got := <-done; got != "a" {
		t.Fatalf("in-flight request retargeted: %q", got)
	}
}

func TestSlowBrokenStageCountsAsInternal(t *testing.T) {
	e := newTestEngine(Settings{Budget: 2 * time.Millisecond, ErrorThreshold: 2, Window: time.Minute, Cooldown: time.Minute})
	e.SetStages([]Stage{StageFunc{N: "slow-broken", F: func(context.Context, *RequestContext) (Action, error) {
		time.Sleep(5 * time.Millisecond)
		return Action{}, errors.New("database unavailable")
	}}})
	h := e.Handler(okHandler())
	serve(h)
	serve(h)
	if st := e.Stats(); st.InspectionErrors != 2 || !st.CircuitOpen {
		t.Fatalf("slow internal errors must reach the breaker: %+v", st)
	}
}

func TestStreamingBodyNotPreRead(t *testing.T) {
	e := newTestEngine(Settings{MaxBodyInspect: 1024})
	var sawBody bool
	e.SetStages([]Stage{StageFunc{N: "body", Body: true, F: func(_ context.Context, rc *RequestContext) (Action, error) {
		sawBody = rc.bodyRead
		return Action{}, nil
	}}})
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	done := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/", pr)
		req.ContentLength = -1 // streaming, e.g. gRPC
		rec := httptest.NewRecorder()
		e.Handler(okHandler()).ServeHTTP(rec, req)
		done <- rec.Code
	}()
	select {
	case code := <-done:
		if code != http.StatusOK || sawBody {
			t.Fatalf("code %d, body pre-read %v", code, sawBody)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("streaming request stalled waiting for a body that never ends")
	}
}
