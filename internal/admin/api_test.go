package admin

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/decision"
)

const token = "bda_0123456789abcdef0123456789abcdef"

// fakeBackend implements Backend over a real decision store.
type fakeBackend struct {
	saving  string // health of the decisions
	store   *decision.Store
	resumed bool
	events  chan Event
	mu      sync.Mutex
}

func newFake() *fakeBackend {
	return &fakeBackend{store: decision.NewStore(decision.Options{}), events: make(chan Event, 8)}
}

func (f *fakeBackend) Status(context.Context) Status {
	return Status{Version: "1.2.3", Mode: "shadow", Uptime: "1h", Health: map[string]string{"proxy": "ok", "decisions": f.saving}}
}
func (f *fakeBackend) Decisions() *decision.Store      { return f.store }
func (f *fakeBackend) Passed(d decision.Decision) bool { return d.Value == "192.0.2.77" }
func (f *fakeBackend) Scenarios() ScenarioReport {
	return ScenarioReport{Scenarios: []ScenarioInfo{{Name: "bindii/x", Matches: 3}}}
}
func (f *fakeBackend) ReloadScenarios() (ScenarioReport, error) { return f.Scenarios(), nil }
func (f *fakeBackend) Feeds() []FeedStatus {
	return []FeedStatus{{Source: "community", Version: "1.0.0", Verified: true}}
}
func (f *fakeBackend) UpdateFeeds(context.Context, string) ([]FeedStatus, error) {
	return f.Feeds(), nil
}
func (f *fakeBackend) RollbackFeed(source, _ string) (string, error) {
	if source != "community" {
		return "", errors.New("unknown source")
	}
	return "0.9.0", nil
}
func (f *fakeBackend) Tarpit() TarpitStatus { return TarpitStatus{Active: 2} }
func (f *fakeBackend) Decoys() DecoyReport {
	return DecoyReport{Decoys: []DecoyInfo{{Path: "/.env", Hits: 4}}}
}
func (f *fakeBackend) Rollout() RollbackStatus { return RollbackStatus{Mode: "shadow"} }
func (f *fakeBackend) ResumeRollout() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	was := !f.resumed
	f.resumed = true
	return was
}
func (f *fakeBackend) Top(time.Duration) Top               { return Top{} }
func (f *fakeBackend) Inspect(key string) (Inspect, error) { return Inspect{Key: key, Kind: "ip"}, nil }
func (f *fakeBackend) AllowList() AllowList                { return AllowList{} }
func (f *fakeBackend) AllowCheck(ip string) (AllowCheck, error) {
	return AllowCheck{IP: ip}, nil
}
func (f *fakeBackend) Subscribe(uint64) (<-chan Event, func()) { return f.events, func() {} }

func setup(t *testing.T, ui bool) (*API, *fakeBackend, *http.ServeMux, string) {
	t.Helper()
	b := newFake()
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	audit, err := OpenAudit(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = audit.Close() })
	a := New(Options{Backend: b, Token: token, Audit: audit, UI: ui, Keepalive: time.Hour})
	mux := http.NewServeMux()
	a.Register(mux)
	return a, b, mux, auditPath
}

func do(t *testing.T, h http.Handler, method, target, tok string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestTCPRequiresToken(t *testing.T) {
	_, _, mux, _ := setup(t, false)
	for _, tok := range []string{"", "wrong-token-value-here-123456"} {
		if w := do(t, mux, http.MethodGet, "/admin/v1/status", tok, nil); w.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: %d", tok, w.Code)
		}
		if w := do(t, mux, http.MethodPost, "/admin/v1/rollout/resume", tok, nil); w.Code != http.StatusUnauthorized {
			t.Fatalf("mutation with token %q: %d", tok, w.Code)
		}
	}
	w := do(t, mux, http.MethodGet, "/admin/v1/status", token, nil)
	var st Status
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &st) != nil || st.Version != "1.2.3" {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
}

func TestDecisionsAndAudit(t *testing.T) {
	_, b, mux, auditPath := setup(t, false)
	w := do(t, mux, http.MethodPost, "/admin/v1/decisions", token,
		strings.NewReader(`{"scope":"ip","value":"203.0.113.7","action":"block","duration":"4h","reason":"test"}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	var d decision.Decision
	_ = json.Unmarshal(w.Body.Bytes(), &d)
	if d.Origin != decision.OriginManual {
		t.Fatalf("origin %q", d.Origin)
	}
	// Invalid input is refused and still audited.
	if w := do(t, mux, http.MethodPost, "/admin/v1/decisions", token, strings.NewReader(`{"scope":"ip","value":"nope","action":"block","duration":"4h"}`)); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid add: %d", w.Code)
	}
	w = do(t, mux, http.MethodGet, "/admin/v1/decisions?scope=ip&action=block", token, nil)
	var list DecisionList
	if json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list.Decisions) != 1 {
		t.Fatalf("list: %s", w.Body)
	}
	if w := do(t, mux, http.MethodGet, "/admin/v1/decisions?scope=planet", token, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("bad scope: %d", w.Code)
	}
	w = do(t, mux, http.MethodDelete, "/admin/v1/decisions?scope=ip&value=203.0.113.7", token, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("delete by value: %d %s", w.Code, w.Body)
	}
	if b.store.Len() != 0 {
		t.Fatal("decision not deleted")
	}
	w = do(t, mux, http.MethodGet, "/admin/v1/decisions?include_expired=true", token, nil)
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if len(list.Expired) != 1 || list.Expired[0].Cause != "deleted" {
		t.Fatalf("include_expired: %s", w.Body)
	}
	// Every mutation is in the audit log, with caller and result.
	raw, _ := os.ReadFile(auditPath)
	// Each call writes an "attempt" record before the change and an
	// outcome record after it.
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.Contains(l, `"result":"attempt"`) {
			continue
		}
		lines = append(lines, l)
	}
	if len(lines) != 3 || strings.Count(string(raw), `"result":"attempt"`) != 3 {
		t.Fatalf("audit lines: %d\n%s", len(lines), raw)
	}
	var rec AuditRecord
	_ = json.Unmarshal([]byte(lines[0]), &rec)
	if rec.Op != "decision.add" || rec.Result != "ok" || !strings.HasPrefix(rec.Caller, "token from ") || rec.Change["value"] != "203.0.113.7" {
		t.Fatalf("audit record: %+v", rec)
	}
	_ = json.Unmarshal([]byte(lines[1]), &rec)
	if rec.Result == "ok" {
		t.Fatal("refused call audited as ok")
	}
	info, _ := os.Stat(auditPath)
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("audit log mode %v", info.Mode().Perm())
	}
	// Reads are not audited.
	do(t, mux, http.MethodGet, "/admin/v1/status", token, nil)
	raw2, _ := os.ReadFile(auditPath)
	if len(raw2) != len(raw) {
		t.Fatal("a read was audited")
	}
}

func TestSocketNeedsNoTokenAndNamesPeer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets")
	}
	_, _, mux, auditPath := setup(t, false)
	dir, err := os.MkdirTemp("/tmp", "bindii-admin-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sock := filepath.Join(dir, "admin.sock")
	ln, err := ListenSocket(context.Background(), sock, "")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux, ConnContext: ConnContext, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	info, err := os.Stat(sock)
	if err != nil || info.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode: %v %v", info.Mode().Perm(), err)
	}
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}}
	resp, err := c.Post("http://bindii/admin/v1/rollout/resume", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("socket resume: %d", resp.StatusCode)
	}
	raw, _ := os.ReadFile(auditPath)
	if !strings.Contains(string(raw), `"caller":"socket`) {
		t.Fatalf("socket caller not audited: %s", raw)
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		if !strings.Contains(string(raw), "uid=") {
			t.Fatalf("peer uid not recorded: %s", raw)
		}
	}
	// A second listener on a live socket is refused; a stale one is replaced.
	if _, err := ListenSocket(context.Background(), sock, ""); err == nil {
		t.Fatal("took over a live socket")
	}
	_ = os.WriteFile(filepath.Join(dir, "file"), nil, 0o600)
	if _, err := ListenSocket(context.Background(), filepath.Join(dir, "file"), ""); err == nil {
		t.Fatal("replaced a regular file")
	}
}

// Whoever has not signed in sees one page. It had no style, because its
// stylesheet was for those who have, and did not say that a token was wrong.
func TestSignInPage(t *testing.T) {
	_, _, mux, _ := setup(t, true)
	if w := do(t, mux, http.MethodGet, "/ui/app.css", "", nil); w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/css") {
		t.Errorf("stylesheet: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	if w := do(t, mux, http.MethodGet, "/ui/app.js", "", nil); w.Code != http.StatusSeeOther {
		t.Errorf("script: %d", w.Code)
	}
	if body := do(t, mux, http.MethodGet, "/ui/login", "", nil).Body.String(); strings.Contains(body, "alert") || strings.Contains(body, "aria-invalid") {
		t.Errorf("a problem before anything was sent: %s", body)
	}
	send := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/ui/login", strings.NewReader("token=nope"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	w := send()
	if w.Code != http.StatusSeeOther {
		t.Fatalf("a wrong token: %d", w.Code)
	}
	if body := do(t, mux, http.MethodGet, w.Header().Get("Location"), "", nil).Body.String(); !strings.Contains(body, `role="alert">Wrong token.`) || !strings.Contains(body, `aria-describedby="error"`) {
		t.Errorf("a wrong token: %s", body)
	}
	if body := do(t, mux, http.MethodGet, "/ui/login?ended", "", nil).Body.String(); !strings.Contains(body, "Your session has ended") {
		t.Errorf("after a session: %s", body)
	}
	if w := send(); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "Wait a second") || !strings.Contains(w.Body.String(), "<form") ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("a second at once: %d %s", w.Code, w.Body)
	}
}

func TestUIHeadersAuthAndReadOnly(t *testing.T) {
	a, _, mux, _ := setup(t, true)
	// Unauthenticated: redirected to sign in.
	if w := do(t, mux, http.MethodGet, "/ui/", "", nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/ui/login" {
		t.Fatalf("unauthenticated UI: %d %s", w.Code, w.Header().Get("Location"))
	}
	w := do(t, mux, http.MethodGet, "/ui/", token, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("UI: %d", w.Code)
	}
	h := w.Header()
	if csp := h.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") ||
		!strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP: %q", csp)
	}
	if h.Get("X-Frame-Options") != "DENY" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("headers: %v", h)
	}
	body := w.Body.String()
	if strings.Contains(body, "<script>") || strings.Contains(body, "style=") || strings.Contains(body, "onload=") {
		t.Fatal("inline script or style in the dashboard")
	}
	// The JavaScript never uses innerHTML or similar sinks.
	js := do(t, mux, http.MethodGet, "/ui/app.js", token, nil).Body.String()
	for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("} {
		if strings.Contains(js, sink) {
			t.Fatalf("dashboard uses %s", sink)
		}
	}
	// Only the known assets are served.
	if w := do(t, mux, http.MethodGet, "/ui/../api.go", token, nil); w.Code == http.StatusOK {
		t.Fatal("served an arbitrary file")
	}
	// Sign in: wrong token fails, right token sets a cookie that reads but
	// cannot mutate.
	form := url.Values{"token": {"nope"}}.Encode()
	req := httptest.NewRequest(http.MethodPost, "/ui/login", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("cookie issued for a wrong token")
	}
	// A second attempt at once from the same address is refused.
	req = httptest.NewRequest(http.MethodPost, "/ui/login", strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("immediate retry after a failed sign-in: %d", rec.Code)
	}
	a.loginFails.mu.Lock()
	a.loginFails.hosts = map[string]failState{} // a second later
	a.loginFails.mu.Unlock()
	req = httptest.NewRequest(http.MethodPost, "/ui/login", strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Value == token {
		t.Fatalf("cookie: %+v", cookies)
	}
	get := httptest.NewRequest(http.MethodGet, "/admin/v1/status", nil)
	get.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, get)
	if rec.Code != http.StatusOK {
		t.Fatalf("cookie read: %d", rec.Code)
	}
	post := httptest.NewRequest(http.MethodPost, "/admin/v1/rollout/resume", nil)
	post.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, post)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("the dashboard cookie could mutate: %d", rec.Code)
	}
}

func TestEventStreamEscapesInjection(t *testing.T) {
	_, b, mux, _ := setup(t, false)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/admin/v1/events/stream", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	evil := "/x\n\nevent: decision\ndata: {\"forged\":true}\n\n<script>alert(1)</script>\x1b[31m"
	b.events <- Event{Time: time.Now(), Kind: "detection", Path: evil}
	sc := bufio.NewScanner(resp.Body)
	var got []string
	for sc.Scan() {
		got = append(got, sc.Text())
		if strings.HasPrefix(sc.Text(), "data:") {
			break
		}
	}
	// Every line of the frame is one of ours: the payload cannot start a
	// new event or field, or carry raw markup or escape sequences.
	for _, l := range got {
		if l != "" && !strings.HasPrefix(l, ":") && !strings.HasPrefix(l, "event: detection") && !strings.HasPrefix(l, "data: {") &&
			!strings.HasPrefix(l, "id: ") {
			t.Fatalf("injected line %q", l)
		}
		if strings.Contains(l, "<script>") || strings.Contains(l, "\x1b") {
			t.Fatalf("unescaped payload in %q", l)
		}
	}
	var ev Event
	data := strings.TrimPrefix(got[len(got)-1], "data: ")
	if json.Unmarshal([]byte(data), &ev) != nil || ev.Path != evil {
		t.Fatalf("event payload not preserved as data: %q", data)
	}
}

func TestTokenFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "admin.token")
	tok, err := LoadOrCreateToken(p)
	if err != nil || len(tok) < 32 {
		t.Fatalf("create: %q %v", tok, err)
	}
	again, _ := LoadOrCreateToken(p)
	if again != tok {
		t.Fatal("token not stable")
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(p); info.Mode().Perm() != 0o600 {
			t.Fatalf("token mode %v", info.Mode().Perm())
		}
	}
	// A hand-written token with a loose mode is tightened on load.
	if runtime.GOOS != "windows" {
		_ = os.Chmod(p, 0o644)
		if _, err := LoadOrCreateToken(p); err != nil {
			t.Fatal(err)
		}
		if info, _ := os.Stat(p); info.Mode().Perm() != 0o600 {
			t.Fatalf("loose token mode kept: %v", info.Mode().Perm())
		}
	}
	// A private token in a read-only directory (a Kubernetes Secret
	// mounted with mode 0400) loads without being touched; a loose one
	// that cannot be tightened is refused.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		ro := filepath.Join(t.TempDir(), "secrets")
		_ = os.MkdirAll(ro, 0o700)
		sp := filepath.Join(ro, "metrics.token")
		_ = os.WriteFile(sp, []byte(strings.Repeat("s", 32)+"\n"), 0o400)
		_ = os.Chmod(ro, 0o500)
		defer func() { _ = os.Chmod(ro, 0o700) }()
		if got, err := LoadOrCreateToken(sp); err != nil || got != strings.Repeat("s", 32) {
			t.Fatalf("read-only private token: %q %v", got, err)
		}
		// Group-readable (a Kubernetes Secret with fsGroup) on a
		// read-only mount: accepted. World-readable: refused.
		_ = os.Chmod(ro, 0o700)
		_ = os.Chmod(sp, 0o440)
		_ = os.Chmod(ro, 0o500)
		if fi, _ := os.Stat(sp); fi.Mode().Perm() == 0o440 {
			if _, err := LoadOrCreateToken(sp); err != nil {
				t.Fatalf("group-readable read-only token refused: %v", err)
			}
		}
		_ = os.Chmod(ro, 0o700)
		_ = os.Chmod(sp, 0o444)
		_ = os.Chmod(ro, 0o500)
		ro2 := filepath.Join(t.TempDir(), "ro2")
		_ = os.MkdirAll(ro2, 0o700)
		wp := filepath.Join(ro2, "world.token")
		_ = os.WriteFile(wp, []byte(strings.Repeat("w", 32)+"\n"), 0o444)
		if err := os.Chmod(wp, 0o444); err == nil {
			// chmod by the owner always works on a writable filesystem,
			// so tightening succeeds here; the refusal path needs a
			// read-only filesystem and is covered by the kind install.
			if _, err := LoadOrCreateToken(wp); err != nil {
				t.Fatalf("tightenable world-readable token: %v", err)
			}
			if fi, _ := os.Stat(wp); fi.Mode().Perm() != 0o600 {
				t.Fatalf("not tightened: %v", fi.Mode().Perm())
			}
		}
	}
	_ = os.WriteFile(p, []byte("short\n"), 0o600)
	if _, err := LoadOrCreateToken(p); err == nil {
		t.Fatal("short token accepted")
	}
}

// Refused mutations are audited (rate limited); a closed audit log makes
// mutations fail closed.
func TestRefusedAndFailClosedAudit(t *testing.T) {
	a, b, mux, auditPath := setup(t, false)
	do(t, mux, http.MethodPost, "/admin/v1/rollout/resume", "", nil)
	raw, _ := os.ReadFile(auditPath)
	if !strings.Contains(string(raw), `"caller":"unauthenticated from`) || !strings.Contains(string(raw), "refused") {
		t.Fatalf("refused attempt not audited: %s", raw)
	}
	// The dashboard cookie cannot mutate (a bearer token is required).
	_ = a.o.Audit.Close()
	w := do(t, mux, http.MethodPost, "/admin/v1/decisions", token,
		strings.NewReader(`{"scope":"ip","value":"203.0.113.8","action":"block","duration":"4h"}`))
	if w.Code != http.StatusServiceUnavailable || b.store.Len() != 0 {
		t.Fatalf("change made without an audit log: %d, %d decisions", w.Code, b.store.Len())
	}
}

func TestShutdownEndsStreams(t *testing.T) {
	a, _, mux, _ := setup(t, false)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/admin/v1/events/stream", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	done := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, resp.Body); close(done) }()
	a.Shutdown()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("event stream still open after Shutdown")
	}
}

func TestDashboardSessionExpires(t *testing.T) {
	now := time.Now()
	v := uiSession(token, now)
	if !validSession(token, v, now.Add(time.Hour)) {
		t.Fatal("fresh session rejected")
	}
	if validSession(token, v, now.Add(13*time.Hour)) {
		t.Fatal("expired session accepted (server side)")
	}
	if validSession("bda_another-token-entirely-000000", v, now) {
		t.Fatal("session valid under another token")
	}
	ts, mac, _ := strings.Cut(v, ".")
	_ = ts
	if validSession(token, fmt.Sprint(now.Add(12*time.Hour).Unix())+"."+mac, now.Add(13*time.Hour)) {
		t.Fatal("re-dated session accepted")
	}
}

// Whoever adds a decision that will not survive a restart is told.
func TestAddedDecisionThatIsNotSaved(t *testing.T) {
	_, b, mux, _ := setup(t, false)
	for health, want := range map[string]string{"ok": "", "": "", "degraded: decisions are not being saved: disk is full": "decisions are not being saved: disk is full"} {
		b.saving = health
		w := do(t, mux, http.MethodPost, "/admin/v1/decisions", token, strings.NewReader(`{"scope":"ip","value":"203.0.113.7","action":"block","duration":"1h"}`))
		var got AddedDecision
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusCreated || got.Value != "203.0.113.7" || got.Warning != want {
			t.Errorf("%q: %d %s", health, w.Code, w.Body)
		}
	}
}

func TestAuditRecordsArePaired(t *testing.T) {
	_, _, mux, auditPath := setup(t, false)
	do(t, mux, http.MethodPost, "/admin/v1/rollout/resume", token, nil)
	raw, _ := os.ReadFile(auditPath)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var a1, a2 AuditRecord
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &a1) != nil || json.Unmarshal([]byte(lines[1]), &a2) != nil {
		t.Fatalf("audit: %s", raw)
	}
	if a1.Result != "attempt" || a1.ID == 0 || a1.ID != a2.ID {
		t.Fatalf("attempt and outcome not paired: %+v %+v", a1, a2)
	}
}

func TestListenSocketKeepsUnknownSockets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets")
	}
	dir, err := os.MkdirTemp("/tmp", "bdk-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sock := filepath.Join(dir, "a.sock")
	// A stale socket (nobody listening) is replaced.
	l, _ := net.Listen("unix", sock)
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = l.Close()
	ln, err := ListenSocket(context.Background(), sock, "")
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	_ = ln.Close()
}

// The event stream outlives the server's write timeout, and events carry
// increasing ids.
func TestStreamOutlivesWriteTimeout(t *testing.T) {
	_, b, mux, _ := setup(t, false)
	a := New(Options{Backend: b, Token: token, Keepalive: 200 * time.Millisecond})
	mux2 := http.NewServeMux()
	a.Register(mux2)
	srv := httptest.NewUnstartedServer(mux2)
	srv.Config.WriteTimeout = 500 * time.Millisecond
	srv.Start()
	defer srv.Close()
	_ = mux
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/admin/v1/events/stream", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	go func() {
		time.Sleep(1500 * time.Millisecond) // three write timeouts later
		b.events <- Event{Seq: 9, Time: time.Now(), Kind: "detection", Path: "/late"}
	}()
	sc := bufio.NewScanner(resp.Body)
	deadline := time.Now().Add(5 * time.Second)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "id: 9") {
			return
		}
		if time.Now().After(deadline) {
			break
		}
	}
	t.Fatalf("stream ended before the late event (scanner: %v)", sc.Err())
}

func TestBearerGuessingIsLimited(t *testing.T) {
	_, _, mux, _ := setup(t, true)
	for range 1000 {
		if w := do(t, mux, "GET", "/admin/v1/status", "wrong-token-wrong-token", nil); w.Code == http.StatusTooManyRequests {
			// Mutating routes share the limit, and nothing is compared.
			if w := do(t, mux, "POST", "/admin/v1/scenarios/reload", token, nil); w.Code != http.StatusTooManyRequests {
				t.Fatalf("a limited address was answered: %d", w.Code)
			}
			return
		}
	}
	t.Fatal("1000 wrong admin tokens in a row from one address were all checked")
}

// Every IPv6 host has a /64 of addresses of its own, and must not get the free
// guesses of each. But others may share the network, an office for example, and
// one of them that goes on with a wrong token must not lock them out.
func TestGuessingFromOneIPv6NetworkIsLimited(t *testing.T) {
	addr := func(network, host int) string { return fmt.Sprintf("2001:db8:0:%x::%x", network, host) }
	for _, free := range []int{0, 10} {
		now := time.Unix(1_800_000_000, 0)
		l := newFailLimit(func() time.Time { return now }, free)
		guesses := 0
		for i := range 5000 {
			if !l.blocked(addr(1, i)) {
				l.fail(addr(1, i))
				guesses++
			}
		}
		if guesses > 200 {
			t.Errorf("free %d: %d guesses at once from the addresses of one network", free, guesses)
		}
		for _, other := range []string{addr(2, 1), "192.0.2.1", "fe80::1%eth0", ""} {
			if l.blocked(other) {
				t.Errorf("free %d: %q is blocked for the guesses of others", free, other)
			}
		}

		l = newFailLimit(func() time.Time { return now }, free)
		for range 600 { // ten minutes of a script that asks every second
			if !l.blocked(addr(3, 1)) {
				l.fail(addr(3, 1))
			}
			if l.blocked(addr(3, 2)) {
				t.Fatalf("free %d: a neighbour is locked out by one wrong script", free)
			}
			now = now.Add(time.Second)
		}
	}
}

// Closing must not remove a socket another daemon has put at the path.
func TestCloseKeepsForeignSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets")
	}
	dir, err := os.MkdirTemp("/tmp", "bdh-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "a.sock")
	old, err := ListenSocket(context.Background(), path, "")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(path) // a tmp cleaner, or an operator following the error text
	cur, err := ListenSocket(context.Background(), path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cur.Close() }()
	_ = old.Close()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("the running daemon's socket is gone: %v", err)
	}
	_ = c.Close()
}
