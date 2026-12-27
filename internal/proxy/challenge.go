package proxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"html/template"
	"maps"
	"math/bits"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/identity"
)

// The challenge is a stateless proof of work. Bindii serves a small page
// with a signed nonce; the browser's JavaScript finds a counter whose
// SHA-256 over nonce and counter has the configured number of leading
// zero bits (about 65,000 hashes at the default 16 bits, well under a
// second), posts it back, and receives a signed pass cookie bound to the
// client. No third-party service is involved, and nothing that has to be stored.
// Who has passed is also remembered for as long as the pass is valid, because
// not every request of a browser can have the cookie: a page may use an API on
// another host, and a preflight never has cookies.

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

	mu     sync.Mutex
	passed map[netip.Prefix]map[string]int64 // host -> browser -> when the pass ends, in seconds
	n      int                               // passes in it
	swept  int64                             // when those that had ended were last removed
}

const (
	// maxPassed bounds the clients that are remembered. When there are more,
	// some are forgotten and need their cookie.
	maxPassed = 100000
	// maxPassedHost is the same for one host. Whoever has one address can
	// claim to be any number of browsers.
	maxPassedHost = 64
)

// remember notes that a client has a pass until exp.
func (c *Challenger) remember(cl identity.Client, exp int64) {
	host, browser := bound(cl)
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.passed[host][browser]; ok {
		c.passed[host][browser] = max(old, exp)
		return
	}
	if now := c.now().Unix(); len(c.passed[host]) >= maxPassedHost {
		for b, exp := range c.passed[host] {
			if exp < now {
				delete(c.passed[host], b)
				c.n--
			}
		}
		if len(c.passed[host]) >= maxPassedHost {
			c.forgetOne(host)
		}
	}
	if now := c.now().Unix(); c.n >= maxPassed && now >= c.swept+60 {
		c.swept, c.n = now, 0
		for h, m := range c.passed {
			maps.DeleteFunc(m, func(_ string, exp int64) bool { return exp < now })
			if c.n += len(m); len(m) == 0 {
				delete(c.passed, h)
			}
		}
	}
	if c.n >= maxPassed {
		for h := range c.passed { // any, as the order is random
			c.forgetOne(h)
			break
		}
	}
	if c.passed == nil {
		c.passed = map[netip.Prefix]map[string]int64{}
	}
	if c.passed[host] == nil {
		c.passed[host] = map[string]int64{}
	}
	c.passed[host][browser] = exp
	c.n++
}

// forgetOne forgets one browser of a host.
func (c *Challenger) forgetOne(host netip.Prefix) {
	for b := range c.passed[host] {
		delete(c.passed[host], b)
		c.n--
		break
	}
	if len(c.passed[host]) == 0 {
		delete(c.passed, host)
	}
}

// passedAt reports whether someone at a host has a pass.
func (c *Challenger) passedAt(host netip.Prefix) bool {
	now := c.now().Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, exp := range c.passed[host] {
		if now <= exp {
			return true
		}
	}
	return false
}

func (c *Challenger) remembered(cl identity.Client) bool {
	host, browser := bound(cl)
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.passed[host][browser]
	return ok && c.now().Unix() <= exp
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

// bound returns what ties nonces and passes to the client. It is the same on
// all its connections: the address, or an IPv6 host's /64, and the ciphers it
// offers or, without TLS, the kind of browser. The correlation key will not do.
// A browser opens a WebSocket on a connection without HTTP/2, which gives it
// another JA4 and so another key. Nor will the ciphers in a JA4 that a load
// balancer sends: it may speak HTTP/3 too, for which browsers offer others.
func bound(cl identity.Client) (host netip.Prefix, browser string) {
	browser = identity.NormaliseUserAgent(cl.UserAgent)
	forwarded := cl.IPSource == identity.SourceXForwardedFor || cl.IPSource == identity.SourceForwarded
	if a, b, ok := strings.Cut(cl.JA4, "_"); ok && a != "" && !forwarded { // extensions follow, which depend on the protocols offered
		browser, _, _ = strings.Cut(b, "_")
	}
	return identity.HostNet(cl.IP), browser
}

func binding(cl identity.Client) string {
	host, browser := bound(cl)
	return host.String() + "|" + browser
}

// boundTo reports whether sig is a MAC of parts for the client.
func (c *Challenger) boundTo(cl identity.Client, sig string, parts ...string) bool {
	return hmac.Equal([]byte(sig), []byte(c.mac(append(parts[:len(parts):len(parts)], binding(cl))...)))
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

// Passed reports whether the request carries a valid pass cookie, or the client
// is remembered to have one.
func (c *Challenger) Passed(r *http.Request, cl identity.Client) bool {
	return c.hasPass(r, cl) || c.remembered(cl)
}

func (c *Challenger) hasPass(r *http.Request, cl identity.Client) bool {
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
	if !c.boundTo(cl, sig, "pass", exp) {
		return false
	}
	c.remember(cl, e) // another replica may have issued it, or this one before a restart
	return true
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

// challengeHeaders sets the headers of a page of the challenge. allow is what
// its content security policy has to permit besides the style.
func challengeHeaders(h http.Header, allow string) {
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; "+allow+"style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
}

// ServeChallenge writes the challenge page (status 403 for non-GET
// requests, which cannot be replayed transparently; 200 is avoided so
// caches and crawlers never treat the page as content).
func (c *Challenger) ServeChallenge(w http.ResponseWriter, r *http.Request, cl identity.Client) {
	s := c.settings.Load()
	challengeHeaders(w.Header(), "script-src 'sha256-"+challengeScriptHash+"'; form-action 'self'; ")
	w.Header().Set("Bindii-Challenge", "required") // for scripts, which do not get to see the page
	ret := r.URL.RequestURI()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		ret = "/"
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	writePage(w, challengeTmpl, map[string]any{
		"Nonce": c.nonce(cl, s.difficulty), "Difficulty": s.difficulty, "Return": safeReturn(ret), "Action": challengePath,
		"Script": template.JS(challengeScript),
	})
}

// writePage writes a page of Bindii's own, with its length.
func writePage(w http.ResponseWriter, t *template.Template, data any) {
	var b bytes.Buffer
	_ = t.Execute(&b, data)
	deception.SetLength(w.Header(), b.Len())
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(b.Bytes())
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
		// The laptop was asleep, say, or the phone has another address now.
		// A link and no redirect: a browser that never passes would go round
		// and round.
		challengeHeaders(w.Header(), "")
		writePage(w, challengeFailedTmpl, safeReturn(r.PostForm.Get("return")))
		return
	}
	http.SetCookie(w, c.passCookie(cl, secure))
	c.remember(cl, c.now().Add(c.settings.Load().pass).Unix())
	w.Header().Set("Cache-Control", "no-store")
	// Not http.Redirect, which would clean the path: /img/https://host/a.png
	// is another page without its double slash. safeReturn only permits
	// addresses on this site.
	w.Header().Set("Location", safeReturn(r.PostForm.Get("return")))
	w.WriteHeader(http.StatusSeeOther)
}

// challengeScript solves the proof of work. It is inline (no external
// resources) and allowed by its CSP hash. Browsers have SubtleCrypto only on
// pages that come over HTTPS; on others the script computes SHA-256 itself
// (u: K and H are the constants of the standard, the first bits of the roots
// of primes; h hashes a short ASCII string and returns the digest's words).
// Neither uses a timer to let the page breathe: in a background tab, browsers
// call it back once a second at most.
const challengeScript = `(function(){var f=document.getElementById('f'),n=f.nonce.value,d=+f.getAttribute('data-d'),c=0;
function done(){f.counter.value=String(c);f.submit();}
function s(){var e=new TextEncoder(),p=[];for(var i=0;i<512;i++){p.push(crypto.subtle.digest('SHA-256',e.encode(n+':'+(c+i))));}
Promise.all(p).then(function(r){for(var i=0;i<r.length;i++,c++){var w=new DataView(r[i]);if(z([w.getUint32(0),w.getUint32(4)])>=d){done();return;}}s();});}
function z(w){return w[0]?Math.clz32(w[0]):32+Math.clz32(w[1]);}
function u(){var K=[],H=[],t,q,m=new MessageChannel();for(var p=2;K.length<64;p++){for(q=2;q*q<=p&&p%q;q++);if(q*q>p){if(H.length<8)H.push(Math.pow(p,1/2)*4294967296|0);K.push(Math.pow(p,1/3)*4294967296|0);}}
function r(x,k){return x>>>k|x<<32-k;}
function h(m){var w=[],l=m.length,N=(l+8>>6)*16+16,v=H.slice(),i,j;for(i=0;i<N;i++)w[i]=0;for(i=0;i<l;i++)w[i>>2]|=m.charCodeAt(i)<<24-i%4*8;w[l>>2]|=128<<24-l%4*8;w[N-1]=l*8;
for(i=0;i<N;i+=16){var W=w.slice(i,i+16),a=v[0],b=v[1],g=v[2],k=v[3],e=v[4],o=v[5],y=v[6],x=v[7];for(j=0;j<64;j++){
if(j>15){var A=W[j-15],B=W[j-2];W[j]=W[j-16]+(r(A,7)^r(A,18)^A>>>3)+W[j-7]+(r(B,17)^r(B,19)^B>>>10)|0;}
var S=x+(r(e,6)^r(e,11)^r(e,25))+(e&o^~e&y)+K[j]+W[j]|0,T=(r(a,2)^r(a,13)^r(a,22))+(a&b^a&g^b&g)|0;x=y;y=o;o=e;e=k+S|0;k=g;g=b;b=a;a=S+T|0;}
v=[v[0]+a|0,v[1]+b|0,v[2]+g|0,v[3]+k|0,v[4]+e|0,v[5]+o|0,v[6]+y|0,v[7]+x|0];}return v;}
m.port1.onmessage=t=function(){for(var i=0;i<2048;i++,c++){if(z(h(n+':'+c))>=d){done();return;}}m.port2.postMessage(0);};t();}
if(window.crypto&&crypto.subtle){s();}else{u();}})();`

var challengeScriptHash = func() string {
	s := sha256.Sum256([]byte(challengeScript))
	return base64.StdEncoding.EncodeToString(s[:])
}()

const challengeHead = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#222;background:#fff}
h1{font-size:1.5rem;line-height:1.2;margin:0 0 .5rem}p{margin:0}a{color:inherit}
@media (prefers-color-scheme: dark){body{background:#111;color:#eee}}</style>`

var challengeTmpl = template.Must(template.New("challenge").Parse(challengeHead + `<noscript><style>#s{display:none}</style></noscript>
<title>Checking your browser</title></head>
<body><main><h1>Checking your browser</h1>
<p id="s" role="status">This takes about a second.</p>
<form id="f" method="post" action="{{.Action}}" data-d="{{.Difficulty}}">
<input type="hidden" name="nonce" value="{{.Nonce}}"><input type="hidden" name="counter" value="">
<input type="hidden" name="return" value="{{.Return}}">
<noscript><p>This check needs JavaScript. Turn it on and reload the page, or contact the owner of the site.</p></noscript>
</form></main><script>{{.Script}}</script></body></html>
`))

// challengeFailedTmpl is for a solution that is not accepted, usually because
// it came too late.
var challengeFailedTmpl = template.Must(template.New("failed").Parse(challengeHead + `
<title>The check did not work</title></head>
<body><main><h1>The check did not work</h1>
<p><a href="{{.}}">Check again</a></p></main></body></html>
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
