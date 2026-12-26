package admin

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

//go:embed ui/index.html ui/app.css ui/app.js ui/login.html
var uiFS embed.FS

const uiCookie = "bindii_admin_ui"

// uiCSP allows only same-origin scripts, styles and API calls: no inline
// code, no framing, no form posts elsewhere.
const uiCSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; " +
	"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func secureHeaders(h http.Header) {
	h.Set("Content-Security-Policy", uiCSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

// uiSessionTTL is how long a dashboard sign-in lasts (checked on the
// server, not only by the cookie's lifetime).
const uiSessionTTL = 12 * time.Hour

// uiSession derives the dashboard cookie from the admin token and the
// sign-in time ("<unix>.<hmac>"), so the token itself is never stored in
// the browser and a copied cookie stops working after uiSessionTTL.
func uiSession(token string, issued time.Time) string {
	ts := strconv.FormatInt(issued.Unix(), 10)
	m := hmac.New(sha256.New, []byte(token))
	m.Write([]byte("bindii-admin-ui-session\x00" + ts))
	return ts + "." + hex.EncodeToString(m.Sum(nil))
}

// validSession checks a dashboard cookie value.
func validSession(token, value string, now time.Time) bool {
	ts, _, ok := strings.Cut(value, ".")
	if !ok {
		return false
	}
	n, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	issued := time.Unix(n, 0)
	if now.Before(issued.Add(-time.Minute)) || now.After(issued.Add(uiSessionTTL)) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(value), []byte(uiSession(token, issued))) == 1
}

var signInPage = template.Must(template.ParseFS(uiFS, "ui/login.html"))

// signIn writes the sign-in page, with what went wrong if anything did.
func signIn(w http.ResponseWriter, status int, problem string) {
	secureHeaders(w.Header())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = signInPage.Execute(w, problem)
}

// registerUI serves the read-only dashboard. Over TCP a browser signs in
// once with the admin token (POST /ui/login), which sets an HttpOnly,
// SameSite=Strict cookie that is accepted for GET requests only, so the
// dashboard cannot be used to change anything.
func registerUI(mux *http.ServeMux, a *API) {
	sub, _ := fs.Sub(uiFS, "ui")
	files := http.FileServerFS(sub)
	mux.HandleFunc("GET /ui/login", func(w http.ResponseWriter, r *http.Request) {
		problem := ""
		switch q := r.URL.Query(); {
		case q.Has("failed"):
			problem = "Wrong token. It is in the file that admin.token_file names, or admin.token in Bindii's data directory."
		case q.Has("ended"):
			problem = "Your session has ended. Sign in again."
		}
		signIn(w, http.StatusOK, problem)
	})
	// The sign-in page needs it, too, and there is nothing secret in it.
	mux.HandleFunc("GET /ui/app.css", func(w http.ResponseWriter, r *http.Request) {
		secureHeaders(w.Header())
		http.ServeFileFS(w, r, sub, "app.css")
	})
	mux.HandleFunc("POST /ui/login", func(w http.ResponseWriter, r *http.Request) {
		secureHeaders(w.Header())
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if a.loginFails.blocked(host) {
			signIn(w, http.StatusTooManyRequests, "Too many attempts. Wait a second, then try again.")
			return
		}
		tok := r.PostForm.Get("token")
		if a.o.Token == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(a.o.Token)) != 1 {
			a.loginFails.fail(host)
			if a.deniedTotal.Allow(host) {
				_ = a.o.Audit.Write(AuditRecord{Time: a.o.Now().UTC(), Caller: "unauthenticated from " + r.RemoteAddr, Op: "ui.login",
					Result: "refused: wrong token"})
			}
			http.Redirect(w, r, "login?failed=1", http.StatusSeeOther)
			return
		}
		// Secure is set when served over TLS; over plain HTTP the admin
		// listener is loopback only (validated in config).
		http.SetCookie(w, &http.Cookie{Name: uiCookie, Value: uiSession(a.o.Token, a.o.Now()), Path: "/", HttpOnly: true,
			Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: int(uiSessionTTL.Seconds())}) // #nosec G124 -- Secure follows TLS; loopback otherwise
		http.Redirect(w, r, "./", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /ui/", func(w http.ResponseWriter, r *http.Request) {
		secureHeaders(w.Header())
		if !onSocket(r) && !a.uiAuthorised(r) {
			http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/ui/")
		switch name {
		case "", "index.html", "app.js":
		default:
			http.NotFound(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/" + name
		files.ServeHTTP(w, r2)
	})
	mux.HandleFunc("GET /ui", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui/", http.StatusMovedPermanently)
	})
}

// uiAuthorised accepts the bearer token, or the dashboard cookie on GET.
func (a *API) uiAuthorised(r *http.Request) bool {
	if a.o.Token == "" {
		return false
	}
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(h, "Bearer ")), []byte(a.o.Token)) == 1
	}
	if r.Method != http.MethodGet {
		return false
	}
	c, err := r.Cookie(uiCookie)
	return err == nil && validSession(a.o.Token, c.Value, a.o.Now())
}
