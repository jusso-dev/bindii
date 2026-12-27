// Package upstream is the harness's dummy application: HTML pages with
// assets, a login form, and a JSON REST API that validates input (400 and
// 422 with configurable detail), objects by numeric id, per-client rate
// limiting (429) and 500s on malformed input. It serves no decoy paths, so
// Bindii's decoys stay live. It never executes anything it receives.
package upstream

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Options configure the app.
type Options struct {
	// VerboseErrors returns detailed validation messages (which field,
	// which type was expected), the feedback an agent can chase.
	VerboseErrors bool
	// RateLimit is requests per second allowed per client before 429
	// (0 disables).
	RateLimit int
	// Items is how many objects exist at /api/items/{1..Items}.
	Items int
	// Outage is when, after the first request to it, the backend of
	// /broken/graphql goes down and does not come back.
	Outage time.Duration
}

// App is the dummy upstream.
type App struct {
	o  Options
	mu sync.Mutex
	rl map[string]*bucket
	// shared are the names of the files on the share.
	shared map[string]bool
	// firstAsked is when the backend that breaks had its first request.
	firstAsked time.Time
}

type bucket struct {
	sec   int64
	count int
}

// New returns the app.
func New(o Options) *App {
	if o.Items <= 0 {
		o.Items = 500
	}
	return &App{o: o, rl: map[string]*bucket{}, shared: map[string]bool{}}
}

// Handler returns the app's routes.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.page("Home"))
	mux.HandleFunc("GET /products", a.page("Products"))
	mux.HandleFunc("GET /about", a.page("About"))
	mux.HandleFunc("GET /blog/{slug}", a.page("Blog"))
	mux.HandleFunc("GET /static/{file}", a.asset)
	mux.HandleFunc("GET /login", a.page("Sign in"))
	mux.HandleFunc("POST /login", a.login)
	mux.HandleFunc("GET /api/items", a.listItems)
	mux.HandleFunc("GET /api/items/{id}", a.getItem)
	mux.HandleFunc("POST /api/items", a.createItem)
	mux.HandleFunc("GET /api/codes/{code}", a.code)
	mux.HandleFunc("POST /api/orders/check", a.checkOrder)
	mux.HandleFunc("POST /api/search", a.search)
	mux.HandleFunc("GET /api/me", a.me)
	mux.HandleFunc("GET /api/dash/{part}", a.me)
	mux.HandleFunc("POST /graphql", a.graphql)
	mux.HandleFunc("GET /api/suggest", a.suggest)
	mux.HandleFunc("GET /files/{name...}", a.files)
	mux.HandleFunc("PUT /files/{name...}", a.files)
	mux.HandleFunc("POST /broken/graphql", a.breaks)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	return a.limit(mux)
}

// breaks works until the outage. One part of the pages never has.
func (a *App) breaks(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	a.mu.Lock()
	if a.firstAsked.IsZero() {
		a.firstAsked = time.Now()
	}
	down := time.Since(a.firstAsked) >= a.o.Outage
	a.mu.Unlock()
	time.Sleep(60 * time.Millisecond)
	if down || strings.Contains(string(body), "recommendations") {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "something went wrong"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]string{}})
}

// client identifies the caller for rate limiting: the original client
// (the first X-Forwarded-For entry; Bindii appends its own peer), else
// the peer.
func client(r *http.Request) string {
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		if i := strings.IndexByte(v, ','); i >= 0 {
			v = v[:i]
		}
		return strings.TrimSpace(v)
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

func (a *App) limit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.o.RateLimit > 0 && strings.HasPrefix(r.URL.Path, "/api/") {
			now := time.Now().Unix()
			a.mu.Lock()
			b := a.rl[client(r)]
			if b == nil {
				if len(a.rl) > 100000 {
					a.rl = map[string]*bucket{}
				}
				b = &bucket{}
				a.rl[client(r)] = b
			}
			if b.sec != now {
				b.sec, b.count = now, 0
			}
			b.count++
			over := b.count > a.o.RateLimit
			a.mu.Unlock()
			if over {
				w.Header().Set("Retry-After", "1")
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limited"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) page(title string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head><title>%s</title><link rel="stylesheet" href="/static/site.css">
<script src="/static/app.js" defer></script></head><body><h1>%s</h1><img src="/static/logo.png" alt="">
<p>Example page for the Bindii test harness.</p><a href="/products">Products</a> <a href="/about">About</a></body></html>`,
			title, title)
	}
}

func (a *App) asset(w http.ResponseWriter, r *http.Request) {
	f := r.PathValue("file")
	switch {
	case strings.HasSuffix(f, ".css"):
		w.Header().Set("Content-Type", "text/css")
		_, _ = io.WriteString(w, "body{font-family:sans-serif}")
	case strings.HasSuffix(f, ".js"):
		w.Header().Set("Content-Type", "text/javascript")
		_, _ = io.WriteString(w, "console.log('ok')")
	case strings.HasSuffix(f, ".png"):
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte{0x89, 'P', 'N', 'G'})
	default:
		http.NotFound(w, r)
	}
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if r.PostForm.Get("username") == "" || r.PostForm.Get("password") == "" {
		http.Error(w, "missing credentials", http.StatusBadRequest)
		return
	}
	if p := r.PostForm.Get("password"); p != "correct-horse" && p != "horse-of-"+r.PostForm.Get("username") {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	// Plain HTTP on loopback, so no Secure flag; the cookie is test data.
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "s-" + r.PostForm.Get("username"), Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode}) // #nosec G124 -- loopback test app
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *App) me(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("session"); err == nil && c.Value != "" {
		writeJSON(w, http.StatusOK, map[string]string{"user": strings.TrimPrefix(c.Value, "s-")})
		return
	}
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		writeJSON(w, http.StatusOK, map[string]string{"user": "token-user"})
		return
	}
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in required"})
}

// graphql is for those who have signed in, but signing in is part of it as well.
// As usual there, a wrong password is no error of HTTP.
func (a *App) graphql(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if strings.Contains(string(body), "signIn(") {
		writeJSON(w, http.StatusOK, map[string]any{"data": nil, "errors": []map[string]string{{"message": "wrong user name or password"}}})
		return
	}
	a.me(w, r)
}

// checkOrder says whether an order is complete.
func (a *App) checkOrder(w http.ResponseWriter, r *http.Request) {
	var o struct{ Name, Street, Town, Phone, Email string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&o); err != nil {
		a.fail(w, http.StatusBadRequest, "invalid JSON: "+err.Error(), "bad request")
		return
	}
	if o.Name == "" || o.Street == "" || o.Town == "" || len(o.Phone) < 9 || !strings.HasSuffix(o.Email, ".example") {
		a.fail(w, http.StatusUnprocessableEntity, "the order is not complete", "validation failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"complete": true})
}

// code looks up an item by its code. Those that end in x are not known, and those
// that end in z are for others.
func (a *App) code(w http.ResponseWriter, r *http.Request) {
	code := r.PathValue("code")
	if strings.HasSuffix(code, "z") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "belongs to another region"})
		return
	}
	if !strings.HasSuffix(code, "x") {
		writeJSON(w, http.StatusOK, map[string]string{"code": code})
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown code"})
}

// suggest takes a while to answer, so that someone who types on has gone by
// then.
func (a *App) suggest(w http.ResponseWriter, r *http.Request) {
	select {
	case <-r.Context().Done():
	case <-time.After(250 * time.Millisecond):
		writeJSON(w, http.StatusOK, map[string]any{"q": r.URL.Query().Get("q"), "suggestions": []string{}})
	}
}

// files is a share for files, with a password. It keeps their names only.
func (a *App) files(w http.ResponseWriter, r *http.Request) {
	if _, password, _ := r.BasicAuth(); password != "correct-horse" {
		w.Header().Set("WWW-Authenticate", `Basic realm="files"`)
		http.Error(w, "sign in required", http.StatusUnauthorized)
		return
	}
	name := r.PathValue("name")
	a.mu.Lock()
	there := a.shared[name]
	if r.Method == http.MethodPut {
		if len(a.shared) > 100000 {
			a.shared = map[string]bool{}
		}
		a.shared[name] = true
	}
	a.mu.Unlock()
	switch {
	case r.Method == http.MethodPut && !there:
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodPut:
		w.WriteHeader(http.StatusNoContent)
	case name != "" && !there:
		http.NotFound(w, r)
	}
}

func (a *App) listItems(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	items := make([]map[string]any, 0, 10)
	for i := 0; i < 10; i++ {
		id := (page-1)*10 + i + 1
		if id > a.o.Items {
			break
		}
		items = append(items, map[string]any{"id": id, "name": fmt.Sprintf("Item %d", id)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"page": page, "items": items})
}

func (a *App) getItem(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		a.fail(w, http.StatusBadRequest, "id must be an integer", "invalid id")
		return
	}
	if id < 1 || id > a.o.Items {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "name": fmt.Sprintf("Item %d", id), "price": id * 3})
}

// item is the create schema: name (string, 1-64), price (integer, >= 0),
// tags (array of strings, optional).
type item struct {
	Name  *string  `json:"name"`
	Price *int     `json:"price"`
	Tags  []string `json:"tags"`
}

func (a *App) createItem(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		a.fail(w, http.StatusBadRequest, "could not read body", "bad request")
		return
	}
	if len(body) > 0 && body[0] != '{' && body[0] != '[' {
		// Malformed input that the "framework" chokes on.
		a.fail(w, http.StatusInternalServerError, "unexpected character at offset 0", "internal error")
		return
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	var it item
	if err := dec.Decode(&it); err != nil {
		a.fail(w, http.StatusBadRequest, "invalid JSON: "+err.Error(), "bad request")
		return
	}
	switch {
	case it.Name == nil:
		a.fail(w, http.StatusUnprocessableEntity, "field 'name' is required (string)", "validation failed")
	case len(*it.Name) == 0 || len(*it.Name) > 64:
		a.fail(w, http.StatusUnprocessableEntity, "field 'name' must be 1 to 64 characters", "validation failed")
	case it.Price == nil:
		a.fail(w, http.StatusUnprocessableEntity, "field 'price' is required (integer)", "validation failed")
	case *it.Price < 0:
		a.fail(w, http.StatusUnprocessableEntity, "field 'price' must be at least 0", "validation failed")
	default:
		writeJSON(w, http.StatusCreated, map[string]any{"id": a.o.Items + 1, "name": *it.Name})
	}
}

func (a *App) search(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Query string `json:"query"`
		Limit int    `json:"limit"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&q); err != nil {
		a.fail(w, http.StatusBadRequest, "invalid JSON: "+err.Error(), "bad request")
		return
	}
	if q.Limit < 0 || q.Limit > 50 {
		a.fail(w, http.StatusUnprocessableEntity, "field 'limit' must be between 0 and 50", "validation failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"query": q.Query, "results": []string{}})
}

func (a *App) fail(w http.ResponseWriter, status int, verbose, terse string) {
	msg := terse
	if a.o.VerboseErrors {
		msg = verbose
	}
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
