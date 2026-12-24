package rollout

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// Web Bot Auth verifies bots that sign requests with HTTP Message
// Signatures (RFC 9421) as profiled by the IETF Web Bot Auth drafts:
//
//   - Signature-Input carries a signature labelled with tag="web-bot-auth",
//     created and expires, and a keyid that is the key's JWK SHA-256
//     thumbprint (RFC 7638, or RFC 8037 for Ed25519).
//   - The covered components include @authority or @target-uri, and the
//     Signature-Agent header (a dictionary member) when it is sent.
//   - Signature-Agent names the agent's key directory.
//
// Keys are fetched only from the operator's trusted directories, over
// HTTPS, with timeouts and a size limit, in the background: a request
// never triggers a fetch to a URL it supplied. Supported algorithms are
// ed25519 and rsa-pss-sha512.

// DefaultMaxValidity caps expires - created by default (the drafts
// recommend at most 24 hours).
const DefaultMaxValidity = 24 * time.Hour

// maxDirectoryBytes bounds a fetched key directory.
const maxDirectoryBytes = 256 << 10

// minRefreshInterval bounds directory refetches triggered by unknown keys.
const minRefreshInterval = time.Minute

type wbaKey struct {
	pub     crypto.PublicKey
	alg     string // ed25519 | rsa-pss-sha512
	nbf     time.Time
	exp     time.Time
	dirHost string
}

type wbaDir struct {
	url     string
	origin  string // scheme://host[:port]
	fetched time.Time
	tried   time.Time
	keys    map[string]*wbaKey
}

// WebBotAuth verifies signed bot requests.
type WebBotAuth struct {
	client  *http.Client
	auths   []string // this site's host names
	ttl     time.Duration
	skew    time.Duration
	maxVal  time.Duration
	now     func() time.Time
	log     *slog.Logger
	refresh chan string

	mu   sync.RWMutex
	dirs map[string]*wbaDir // by origin

	nonceMu sync.Mutex
	nonces  map[string]time.Time
}

// WebBotAuthOptions configure the verifier.
type WebBotAuthOptions struct {
	Directories []string
	// Authorities are the host names this site is served under ("*." for
	// any subdomain). Required: see ownAuthority.
	Authorities []string
	CacheTTL    time.Duration
	ClockSkew   time.Duration
	MaxValidity time.Duration
	Client      *http.Client // tests inject a client trusting a test CA
	Now         func() time.Time
	Log         *slog.Logger
}

// NewWebBotAuth returns a verifier for the trusted directories. Directory
// URLs must use HTTPS.
func NewWebBotAuth(o WebBotAuthOptions) (*WebBotAuth, error) {
	if o.CacheTTL <= 0 {
		o.CacheTTL = time.Hour
	}
	if o.ClockSkew <= 0 {
		o.ClockSkew = time.Minute
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxValidity <= 0 {
		o.MaxValidity = DefaultMaxValidity
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Client == nil {
		o.Client = &http.Client{
			Timeout: 5 * time.Second,
			// Never follow redirects: a trusted directory must not be able to
			// send the fetch somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	w := &WebBotAuth{client: o.Client, ttl: o.CacheTTL, skew: o.ClockSkew, maxVal: o.MaxValidity, now: o.Now, log: o.Log,
		dirs: map[string]*wbaDir{}, nonces: map[string]time.Time{}, refresh: make(chan string, 16)}
	for _, d := range o.Directories {
		origin, err := config.DirectoryOrigin(d)
		if err != nil {
			return nil, fmt.Errorf("trusted directory: %w", err)
		}
		if _, dup := w.dirs[origin]; dup {
			return nil, fmt.Errorf("two trusted directories on %s", origin)
		}
		w.dirs[origin] = &wbaDir{url: d, origin: origin, keys: map[string]*wbaKey{}}
	}
	if len(o.Authorities) == 0 {
		return nil, errors.New("web bot auth needs this site's host names")
	}
	for _, h := range o.Authorities {
		if !config.ValidHostPattern(h) {
			return nil, fmt.Errorf("invalid authority %q", h)
		}
		w.auths = append(w.auths, strings.ToLower(h))
	}
	return w, nil
}

// ownAuthority reports whether the request is addressed to this site. The
// signature proves which host the bot meant to visit, but the client also
// chooses the Host header it is compared with: without this check, a
// signature a bot made for any other site would verify here when replayed
// with that site's name.
func (w *WebBotAuth) ownAuthority(host string) bool {
	host = strings.ToLower(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	for _, a := range w.auths {
		if suffix, ok := strings.CutPrefix(a, "*"); ok {
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		} else if host == a {
			return true
		}
	}
	return false
}

// Run fetches every directory, then refreshes them every cache TTL and on
// demand (unknown key ids, rate limited), until ctx ends.
func (w *WebBotAuth) Run(ctx context.Context) {
	w.mu.RLock()
	origins := make([]string, 0, len(w.dirs))
	for o := range w.dirs {
		origins = append(origins, o)
	}
	w.mu.RUnlock()
	for _, o := range origins {
		w.fetch(ctx, o)
	}
	t := time.NewTicker(refreshInterval(w.ttl))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case o := <-w.refresh:
			w.fetch(ctx, o)
		case <-t.C:
			w.refreshStale(ctx, origins)
			w.sweepNonces(w.now())
		}
	}
}

// refreshInterval is how often directories are checked for age. It is a
// fraction of the TTL: a check every TTL finds a directory fetched just
// after the previous check not quite stale, and leaves it for two TTLs.
func refreshInterval(ttl time.Duration) time.Duration {
	return max(min(ttl/4, 15*time.Minute), time.Millisecond)
}

func (w *WebBotAuth) refreshStale(ctx context.Context, origins []string) {
	now := w.now()
	for _, o := range origins {
		w.mu.RLock()
		stale := now.Sub(w.dirs[o].fetched) >= w.ttl
		w.mu.RUnlock()
		if stale {
			w.fetch(ctx, o)
		}
	}
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	N   string `json:"n"`
	E   string `json:"e"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Nbf int64  `json:"nbf"`
	Exp int64  `json:"exp"`
}

// fetch loads one directory. A failed fetch keeps the previous keys until
// they are a full TTL past their fetch time, then drops them.
func (w *WebBotAuth) fetch(ctx context.Context, origin string) {
	w.mu.Lock()
	d, ok := w.dirs[origin]
	if !ok {
		w.mu.Unlock()
		return
	}
	now := w.now()
	if !d.tried.IsZero() && now.Sub(d.tried) < minRefreshInterval {
		w.mu.Unlock()
		return
	}
	d.tried = now
	target := d.url
	w.mu.Unlock()

	keys, err := w.load(ctx, target, origin)
	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil {
		w.log.Warn("web bot auth key directory fetch failed", "component", "rollout", "directory", origin, "error", err.Error())
		if now.Sub(d.fetched) >= 2*w.ttl {
			d.keys = map[string]*wbaKey{}
		}
		return
	}
	d.keys = keys
	d.fetched = now
}

func (w *WebBotAuth) load(ctx context.Context, target, origin string) (map[string]*wbaKey, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/http-message-signatures-directory+json, application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDirectoryBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDirectoryBytes {
		return nil, errors.New("directory exceeds 256 KiB")
	}
	return parseDirectory(body, origin)
}

func parseDirectory(body []byte, origin string) (map[string]*wbaKey, error) {
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("invalid directory: %w", err)
	}
	if len(doc.Keys) > 64 {
		doc.Keys = doc.Keys[:64]
	}
	out := map[string]*wbaKey{}
	for _, k := range doc.Keys {
		kid, key, err := keyFromJWK(k)
		if err != nil {
			continue
		}
		key.dirHost = origin
		out[kid] = key
	}
	return out, nil
}

func b64url(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// keyFromJWK returns the RFC 7638 thumbprint and the key.
func keyFromJWK(k jwk) (string, *wbaKey, error) {
	if k.Use != "" && k.Use != "sig" {
		return "", nil, errors.New("not a signing key")
	}
	out := &wbaKey{}
	if k.Nbf > 0 {
		out.nbf = time.Unix(k.Nbf, 0)
	}
	if k.Exp > 0 {
		out.exp = time.Unix(k.Exp, 0)
	}
	var canon string
	switch {
	case k.Kty == "OKP" && k.Crv == "Ed25519":
		x, err := b64url(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return "", nil, errors.New("bad Ed25519 key")
		}
		out.pub, out.alg = ed25519.PublicKey(x), "ed25519"
		canon = `{"crv":"Ed25519","kty":"OKP","x":"` + k.X + `"}`
	case k.Kty == "RSA":
		n, err1 := b64url(k.N)
		e, err2 := b64url(k.E)
		if err1 != nil || err2 != nil || len(n) < 256 || len(e) == 0 || len(e) > 4 {
			return "", nil, errors.New("bad RSA key")
		}
		ev := 0
		for _, c := range e {
			ev = ev<<8 | int(c)
		}
		out.pub, out.alg = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: ev}, "rsa-pss-sha512"
		canon = `{"e":"` + k.E + `","kty":"RSA","n":"` + k.N + `"}`
	default:
		return "", nil, errors.New("unsupported key type")
	}
	sum := sha256.Sum256([]byte(canon))
	return base64.RawURLEncoding.EncodeToString(sum[:]), out, nil
}

// Thumbprint returns the RFC 8037 thumbprint of an Ed25519 public key (key
// ids in test fixtures and documentation).
func Thumbprint(pub ed25519.PublicKey) string {
	x := base64.RawURLEncoding.EncodeToString(pub)
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (w *WebBotAuth) lookup(kid, origin string) (*wbaKey, string, bool) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if origin != "" {
		d, ok := w.dirs[origin]
		if !ok {
			return nil, "", false
		}
		k, ok := d.keys[kid]
		return k, origin, ok
	}
	for o, d := range w.dirs {
		if k, ok := d.keys[kid]; ok {
			return k, o, true
		}
	}
	return nil, "", false
}

func (w *WebBotAuth) requestRefresh(origin string) {
	w.mu.RLock()
	_, ok := w.dirs[origin]
	w.mu.RUnlock()
	if !ok {
		return
	}
	select {
	case w.refresh <- origin:
	default:
	}
}

// parseAgents parses Signature-Agent: a dictionary of https URL strings,
// or the legacy bare string form, which the drafts let verifiers accept.
func parseAgents(v string) ([]sfMember, error) {
	if strings.HasPrefix(strings.TrimSpace(v), `"`) {
		p := &sfParser{s: strings.TrimSpace(v)}
		it, err := p.item()
		if err != nil || p.i != len(p.s) {
			return nil, errSF
		}
		return []sfMember{{Key: "", Item: &it}}, nil
	}
	return parseDict(v)
}

// agentURL returns the URL of a Signature-Agent member whose type this
// verifier supports (directory, the default, or jwks_uri).
func agentURL(m sfMember) string {
	if m.Item == nil {
		return ""
	}
	if t, ok := param(m.Item.Params, "type"); ok {
		var tt string
		switch v := t.(type) {
		case sfToken:
			tt = string(v)
		case string:
			tt = v
		}
		if tt != "directory" && tt != "jwks_uri" {
			return ""
		}
	}
	s, _ := m.Item.Val.(string)
	return s
}

// ErrNoSignature reports a request without Web Bot Auth headers.
var ErrNoSignature = errors.New("no web bot auth signature")

// Verify checks the request's Web Bot Auth signature. secure reports that
// the request arrived over TLS (directly or at a trusted proxy); signatures
// on plain HTTP requests are refused, as the drafts recommend. It returns
// the trusted directory origin of the verified agent.
func (w *WebBotAuth) Verify(r *http.Request, secure bool) (string, error) {
	if w == nil {
		return "", ErrNoSignature
	}
	sigInput := r.Header.Values("Signature-Input")
	sigs := r.Header.Values("Signature")
	if len(sigInput) == 0 || len(sigs) == 0 {
		return "", ErrNoSignature
	}
	join := func(v []string) string { return strings.Join(v, ", ") }
	if len(join(sigInput)) > 4096 || len(join(sigs)) > 8192 {
		return "", errors.New("signature headers too large")
	}
	inputs, err := parseDict(join(sigInput))
	if err != nil {
		return "", fmt.Errorf("signature-input header: %w", err)
	}
	sigDict, err := parseDict(join(sigs))
	if err != nil {
		return "", fmt.Errorf("signature header: %w", err)
	}
	var agents []sfMember
	if v := r.Header.Values("Signature-Agent"); len(v) > 0 {
		if agents, err = parseAgents(join(v)); err != nil {
			return "", fmt.Errorf("signature-agent header: %w", err)
		}
	}
	if !secure {
		return "", errors.New("signature over an unsecured channel")
	}
	if !w.ownAuthority(r.Host) {
		return "", errors.New("request is not addressed to one of this site's authorities")
	}
	lastErr := errors.New("no web-bot-auth signature")
	for _, in := range inputs {
		if in.Inner == nil {
			continue
		}
		if tag, _ := param(in.Params, "tag"); sfText(tag) != "web-bot-auth" {
			continue
		}
		var sig []byte
		for _, s := range sigDict {
			if s.Key == in.Key && s.Item != nil {
				sig, _ = s.Item.Val.([]byte)
			}
		}
		if sig == nil {
			lastErr = errors.New("signature missing for label " + in.Key)
			continue
		}
		origin, err := w.verifyOne(r, in, sig, agents, secure)
		if err == nil {
			return origin, nil
		}
		lastErr = err
	}
	return "", lastErr
}

func (w *WebBotAuth) verifyOne(r *http.Request, in sfMember, sig []byte, agents []sfMember, secure bool) (string, error) {
	now := w.now()
	created, ok1 := mustInt(in.Params, "created")
	expires, ok2 := mustInt(in.Params, "expires")
	if !ok1 || !ok2 {
		return "", errors.New("created and expires are required")
	}
	ct, et := time.Unix(created, 0), time.Unix(expires, 0)
	switch {
	case ct.After(now.Add(w.skew)):
		return "", errors.New("signature created in the future")
	case !et.After(now.Add(-w.skew)):
		return "", errors.New("signature expired")
	case et.Sub(ct) > w.maxVal || !et.After(ct):
		return "", fmt.Errorf("signature validity exceeds %s", w.maxVal)
	}
	kidV, _ := param(in.Params, "keyid")
	kid := sfText(kidV)
	if kid == "" {
		return "", errors.New("keyid is required")
	}

	// Covered components: @authority or @target-uri is required, and the
	// Signature-Agent member when the header is present.
	coversTarget, coversAgent := false, false
	agentOrigin := ""
	for _, it := range in.Inner {
		name, _ := it.Val.(string)
		switch name {
		case "@authority", "@target-uri":
			coversTarget = true
		case "signature-agent":
			coversAgent = true
			k, _ := param(it.Params, "key")
			ks, _ := k.(string)
			for _, a := range agents {
				if a.Key == ks {
					agentOrigin = originOf(agentURL(a))
				}
			}
		}
	}
	if !coversTarget {
		return "", errors.New("@authority or @target-uri must be covered")
	}
	if len(agents) > 0 && !coversAgent {
		return "", errors.New("signature-agent must be covered")
	}
	if coversAgent && agentOrigin == "" {
		return "", errors.New("signature-agent member not found")
	}
	if agentOrigin != "" {
		w.mu.RLock()
		_, trusted := w.dirs[agentOrigin]
		w.mu.RUnlock()
		if !trusted {
			return "", errors.New("signature-agent is not a trusted directory")
		}
	}
	key, origin, ok := w.lookup(kid, agentOrigin)
	if !ok {
		if agentOrigin != "" {
			w.requestRefresh(agentOrigin)
		}
		return "", errors.New("unknown keyid")
	}
	if (!key.nbf.IsZero() && now.Before(key.nbf)) || (!key.exp.IsZero() && now.After(key.exp)) {
		return "", errors.New("key is outside its validity period")
	}
	if a, ok := param(in.Params, "alg"); ok {
		var alg string
		switch v := a.(type) {
		case string:
			alg = v
		case sfToken:
			alg = string(v)
		}
		if alg != key.alg {
			return "", errors.New("alg does not match the key")
		}
	}
	base, err := signatureBase(r, in, agents, secure)
	if err != nil {
		return "", err
	}
	switch key.alg {
	case "ed25519":
		if !ed25519.Verify(key.pub.(ed25519.PublicKey), []byte(base), sig) {
			return "", errors.New("bad signature")
		}
	case "rsa-pss-sha512":
		h := sha512.Sum512([]byte(base))
		if rsa.VerifyPSS(key.pub.(*rsa.PublicKey), crypto.SHA512, h[:], sig, &rsa.PSSOptions{SaltLength: 64}) != nil {
			return "", errors.New("bad signature")
		}
	}
	// A nonce may be used once within the validity window.
	if nv, ok := param(in.Params, "nonce"); ok {
		n := sfText(nv)
		if n == "" {
			return "", errors.New("nonce must be a string")
		}
		if !w.useNonce(origin+"|"+n, et.Add(w.skew)) {
			return "", errors.New("nonce replayed")
		}
	}
	return origin, nil
}

func (w *WebBotAuth) useNonce(n string, until time.Time) bool {
	w.nonceMu.Lock()
	defer w.nonceMu.Unlock()
	now := w.now()
	if exp, ok := w.nonces[n]; ok && now.Before(exp) {
		return false
	}
	if len(w.nonces) >= 100000 {
		for k, exp := range w.nonces {
			if !now.Before(exp) {
				delete(w.nonces, k)
			}
		}
		if len(w.nonces) >= 100000 {
			// Still full of live nonces: forget the one closest to expiry
			// from a small sample, so a busy bot fleet keeps verifying. The
			// forgotten nonce could be replayed only until it expires.
			var victim string
			var vexp time.Time
			i := 0
			for k, exp := range w.nonces {
				if victim == "" || exp.Before(vexp) {
					victim, vexp = k, exp
				}
				if i++; i >= 16 {
					break
				}
			}
			delete(w.nonces, victim)
		}
	}
	w.nonces[n] = until
	return true
}

func (w *WebBotAuth) sweepNonces(now time.Time) {
	w.nonceMu.Lock()
	for k, exp := range w.nonces {
		if !now.Before(exp) {
			delete(w.nonces, k)
		}
	}
	w.nonceMu.Unlock()
}

// sfText returns a string or token parameter value, or "".
func sfText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case sfToken:
		return string(x)
	}
	return ""
}

func mustInt(ps []sfParam, k string) (int64, bool) {
	v, ok := param(ps, k)
	if !ok {
		return 0, false
	}
	n, ok := v.(int64)
	return n, ok
}

// originOf returns scheme://host for an https URL, or "".
func originOf(s string) string {
	o, err := config.DirectoryOrigin(s)
	if err != nil {
		return ""
	}
	return o
}

// signatureBase builds the RFC 9421 signature base for the covered
// components.
func signatureBase(r *http.Request, in sfMember, agents []sfMember, secure bool) (string, error) {
	var b strings.Builder
	seen := map[string]bool{}
	for _, it := range in.Inner {
		name, ok := it.Val.(string)
		if !ok {
			return "", errors.New("component names must be strings")
		}
		val, err := componentValue(r, name, it.Params, agents, secure)
		if err != nil {
			return "", err
		}
		var id strings.Builder
		serBare(&id, name)
		serParams(&id, it.Params)
		if seen[id.String()] {
			return "", fmt.Errorf("component %s is covered twice", id.String())
		}
		seen[id.String()] = true
		b.WriteString(id.String())
		b.WriteString(": ")
		b.WriteString(val)
		b.WriteByte('\n')
	}
	b.WriteString(`"@signature-params": `)
	b.WriteString(serInner(in.Inner, in.Params))
	return b.String(), nil
}

func scheme(secure bool) string {
	if secure {
		return "https"
	}
	return "http"
}

func authority(r *http.Request, secure bool) string {
	h := strings.ToLower(r.Host)
	if strings.HasSuffix(h, ":443") && secure || strings.HasSuffix(h, ":80") && !secure {
		h = h[:strings.LastIndexByte(h, ':')]
	}
	return h
}

func componentValue(r *http.Request, name string, ps []sfParam, agents []sfMember, secure bool) (string, error) {
	if strings.HasPrefix(name, "@") && len(ps) > 0 {
		return "", fmt.Errorf("unsupported parameters on %q", name)
	}
	switch name {
	case "@method":
		return r.Method, nil
	case "@authority":
		return authority(r, secure), nil
	case "@scheme":
		return scheme(secure), nil
	case "@path":
		p := r.URL.EscapedPath()
		if p == "" {
			p = "/"
		}
		return p, nil
	case "@query":
		return "?" + r.URL.RawQuery, nil
	case "@target-uri":
		u := scheme(secure) + "://" + authority(r, secure) + r.URL.EscapedPath()
		if r.URL.RawQuery != "" {
			u += "?" + r.URL.RawQuery
		}
		return u, nil
	case "@request-target":
		return r.URL.RequestURI(), nil
	}
	if strings.HasPrefix(name, "@") || name != strings.ToLower(name) {
		return "", fmt.Errorf("unsupported component %q", name)
	}
	if len(ps) > 1 {
		return "", fmt.Errorf("unsupported parameters on %q", name)
	}
	vals := r.Header.Values(name)
	if len(vals) == 0 {
		return "", fmt.Errorf("covered header %q missing", name)
	}
	if k, ok := param(ps, "key"); ok {
		ks, _ := k.(string)
		var dict []sfMember
		if name == "signature-agent" {
			dict = agents // a legacy bare string has no named members
		} else {
			var err error
			if dict, err = parseDict(strings.Join(vals, ", ")); err != nil {
				return "", err
			}
		}
		for _, m := range dict {
			if m.Key != ks {
				continue
			}
			var b strings.Builder
			if m.Inner != nil {
				return serInner(m.Inner, m.Params), nil
			}
			serBare(&b, m.Item.Val)
			serParams(&b, m.Item.Params)
			return b.String(), nil
		}
		return "", fmt.Errorf("dictionary member %q missing from %q", ks, name)
	} else if len(ps) == 1 {
		return "", fmt.Errorf("unsupported parameter on %q", name)
	}
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = strings.TrimSpace(v)
	}
	return strings.Join(out, ", "), nil
}
