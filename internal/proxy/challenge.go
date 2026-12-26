package proxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"html/template"
	"math/bits"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
)

// The challenge is a stateless proof of work. Bindii serves a small page
// with a signed nonce; the browser's JavaScript finds a counter whose
// SHA-256 over nonce and counter has the configured number of leading
// zero bits (about 65,000 hashes at the default 16 bits, well under a
// second), posts it back, and receives a signed pass cookie bound to the
// client. No third-party service and no stored state are involved.

// challengePath receives solutions. It is reserved on every host.
const challengePath = "/.bindii/challenge"

// challengeTTL bounds how long a served challenge stays solvable.
const challengeTTL = 5 * time.Minute

type challengeSettings struct {
	difficulty int
	pass       time.Duration
	cookie     string
}

// Challenger issues and verifies challenges and pass cookies.
type Challenger struct {
	key      []byte
	settings atomic.Pointer[challengeSettings]
	now      func() time.Time
}

// NewChallenger derives its key from the deployment secret, so every
// replica accepts the others' passes.
func NewChallenger(secret []byte, c *config.Config) *Challenger {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("bindii-challenge"))
	ch := &Challenger{key: m.Sum(nil), now: time.Now}
	if len(secret) == 0 {
		k := make([]byte, 32)
		_, _ = rand.Read(k)
		ch.key = k
	}
	ch.Apply(c)
	return ch
}

// Apply updates reloadable settings.
func (c *Challenger) Apply(cfg *config.Config) {
	c.settings.Store(&challengeSettings{difficulty: cfg.Challenge.Difficulty, pass: cfg.Challenge.PassDuration.D(), cookie: cfg.Challenge.CookieName})
}

// binding ties nonces and passes to the client: its IP and, when it is
// distinctive, its correlation key.
func binding(cl identity.Client) string {
	b := cl.IP.String()
	if cl.CorrelationKey != "" && !cl.CommonKey {
		b += "|" + cl.CorrelationKey
	}
	return b
}

// boundTo reports whether sig is a MAC of parts for the client. Its
// correlation key may have become common since, or stopped being it, so both
// bindings will do: the one without the key is only given to clients whose
// key is common, or who have none.
func (c *Challenger) boundTo(cl identity.Client, sig string, parts ...string) bool {
	alone, keyed := cl, cl
	alone.CorrelationKey, keyed.CommonKey = "", false
	for _, b := range []string{binding(keyed), binding(alone)} {
		if hmac.Equal([]byte(sig), []byte(c.mac(append(parts[:len(parts):len(parts)], b)...))) {
			return true
		}
	}
	return false
}

func (c *Challenger) mac(parts ...string) string {
	m := hmac.New(sha256.New, c.key)
	for _, p := range parts {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		m.Write(n[:])
		m.Write([]byte(p))
	}
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// nonce returns a signed challenge nonce: random, expiry, difficulty, MAC.
func (c *Challenger) nonce(cl identity.Client, difficulty int) string {
	r := make([]byte, 12)
	_, _ = rand.Read(r)
	exp := strconv.FormatInt(c.now().Add(challengeTTL).Unix(), 10)
	d := strconv.Itoa(difficulty)
	rs := hex.EncodeToString(r)
	return rs + "." + exp + "." + d + "." + c.mac("nonce", rs, exp, d, binding(cl))
}

// verify checks a solution for nonce from cl.
func (c *Challenger) verify(cl identity.Client, nonce, counter string) bool {
	parts := strings.Split(nonce, ".")
	if len(parts) != 4 || len(counter) == 0 || len(counter) > 20 {
		return false
	}
	rs, exp, d, sig := parts[0], parts[1], parts[2], parts[3]
	if !c.boundTo(cl, sig, "nonce", rs, exp, d) {
		return false
	}
	e, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || c.now().Unix() > e {
		return false
	}
	diff, err := strconv.Atoi(d)
	if err != nil || diff < 1 || diff > 32 {
		return false
	}
	if _, err := strconv.ParseUint(counter, 10, 64); err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(nonce + ":" + counter))
	return leadingZeroBits(sum[:]) >= diff
}

func leadingZeroBits(b []byte) int {
	n := 0
	for _, x := range b {
		if x == 0 {
			n += 8
			continue
		}
		return n + bits.LeadingZeros8(x)
	}
	return n
}

// Passed reports whether the request carries a valid pass cookie.
func (c *Challenger) Passed(r *http.Request, cl identity.Client) bool {
	s := c.settings.Load()
	ck, err := r.Cookie(s.cookie)
	if err != nil {
		return false
	}
	exp, sig, ok := strings.Cut(ck.Value, ".")
	if !ok {
		return false
	}
	e, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || c.now().Unix() > e {
		return false
	}
	return c.boundTo(cl, sig, "pass", exp)
}

func (c *Challenger) passCookie(cl identity.Client, secure bool) *http.Cookie {
	s := c.settings.Load()
	exp := c.now().Add(s.pass)
	es := strconv.FormatInt(exp.Unix(), 10)
	// Secure is set whenever the request came over TLS; on plain HTTP
	// deployments the cookie could not be sent back otherwise.
	return &http.Cookie{Name: s.cookie, Value: es + "." + c.mac("pass", es, binding(cl)), Path: "/", Expires: exp, // #nosec G124 -- Secure follows the request scheme
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode}
}

// safeReturn keeps the return target on this site.
func safeReturn(s string) string {
	if s == "" || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") || len(s) > 2048 {
		return "/"
	}
	if u, err := url.Parse(s); err != nil || u.IsAbs() || u.Host != "" {
		return "/"
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c >= 0x7f {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// ServeChallenge writes the challenge page (status 403 for non-GET
// requests, which cannot be replayed transparently; 200 is avoided so
// caches and crawlers never treat the page as content).
func (c *Challenger) ServeChallenge(w http.ResponseWriter, r *http.Request, cl identity.Client) {
	s := c.settings.Load()
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'sha256-"+challengeScriptHash+"'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusForbidden)
	ret := r.URL.RequestURI()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		ret = "/"
	}
	if r.Method == http.MethodHead {
		return
	}
	_ = challengeTmpl.Execute(w, map[string]any{
		"Nonce": c.nonce(cl, s.difficulty), "Difficulty": s.difficulty, "Return": safeReturn(ret), "Action": challengePath,
		"Script": template.JS(challengeScript),
	})
}

// HandleSolution verifies a posted solution and sets the pass cookie.
func (c *Challenger) HandleSolution(w http.ResponseWriter, r *http.Request, cl identity.Client, secure bool) {
	if r.Method != http.MethodPost {
		writeGeneric(w, http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		writeGeneric(w, http.StatusBadRequest)
		return
	}
	if !c.verify(cl, r.PostForm.Get("nonce"), r.PostForm.Get("counter")) {
		writeGeneric(w, http.StatusForbidden)
		return
	}
	http.SetCookie(w, c.passCookie(cl, secure))
	w.Header().Set("Cache-Control", "no-store")
	// Not http.Redirect, which would clean the path: /img/https://host/a.png
	// is another page without its double slash. safeReturn only permits
	// addresses on this site.
	w.Header().Set("Location", safeReturn(r.PostForm.Get("return")))
	w.WriteHeader(http.StatusSeeOther)
}

// challengeScript solves the proof of work with SubtleCrypto. It is
// inline (no external resources) and allowed by its CSP hash.
const challengeScript = `(function(){var f=document.getElementById('f'),n=f.nonce.value,d=+f.getAttribute('data-d'),s=document.getElementById('s');
if(!window.crypto||!crypto.subtle){s.textContent='Your browser cannot complete the automatic check. Please enable JavaScript or try another browser.';return;}
var e=new TextEncoder(),c=0;function z(b){var k=0;for(var i=0;i<b.length;i++){if(b[i]===0){k+=8;continue;}var x=b[i];while(!(x&128)){k++;x<<=1;}return k;}return k;}
function step(){var p=[];for(var i=0;i<512;i++){p.push(crypto.subtle.digest('SHA-256',e.encode(n+':'+(c+i))));}
Promise.all(p).then(function(r){for(var i=0;i<r.length;i++){if(z(new Uint8Array(r[i]))>=d){f.counter.value=String(c+i);f.submit();return;}}c+=512;setTimeout(step,0);});}
step();})();`

var challengeScriptHash = func() string {
	s := sha256.Sum256([]byte(challengeScript))
	return base64.StdEncoding.EncodeToString(s[:])
}()

var challengeTmpl = template.Must(template.New("challenge").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>Checking your browser</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#222;background:#fff}
@media (prefers-color-scheme: dark){body{background:#111;color:#eee}}</style></head>
<body><main><h1>Checking your browser</h1>
<p id="s" role="status" aria-live="polite">This takes about a second and happens automatically. You do not need to do anything.</p>
<form id="f" method="post" action="{{.Action}}" data-d="{{.Difficulty}}">
<input type="hidden" name="nonce" value="{{.Nonce}}"><input type="hidden" name="counter" value="">
<input type="hidden" name="return" value="{{.Return}}">
<noscript><p>This check needs JavaScript. Please enable it and reload the page. If you rely on a browser without JavaScript, contact the site owner.</p></noscript>
</form></main><script>{{.Script}}</script></body></html>
`))

// UseChallenger enables the challenge page on a pipeline.
func UseChallenger(e *Engine, d *DeceptionService, c *Challenger) {
	e.SetChallengeHandler(challengeAdapter{c: c, secure: requestSecure})
	d.SetChallenger(c)
}

// challengeAdapter adapts Challenger to the engine.
type challengeAdapter struct {
	c      *Challenger
	secure func(*RequestContext) bool
}

func (a challengeAdapter) Passed(r *http.Request, rc *RequestContext) bool {
	return a.c.Passed(r, rc.Client)
}

func (a challengeAdapter) Intercept(w http.ResponseWriter, r *http.Request, rc *RequestContext) bool {
	if r.URL.Path != challengePath {
		return false
	}
	a.c.HandleSolution(w, r, rc.Client, a.secure(rc))
	return true
}

// requestSecure reports whether the request came over TLS, directly or via
// a trusted proxy's X-Forwarded-Proto.
func requestSecure(rc *RequestContext) bool {
	r := rc.Request
	if r.TLS != nil {
		return true
	}
	switch rc.Client.IPSource {
	case identity.SourceXForwardedFor, identity.SourceForwarded:
	default:
		return false
	}
	vals := r.Header.Values("X-Forwarded-Proto")
	if len(vals) == 0 {
		return false
	}
	parts := strings.Split(vals[len(vals)-1], ",")
	return strings.EqualFold(strings.TrimSpace(parts[len(parts)-1]), "https")
}
