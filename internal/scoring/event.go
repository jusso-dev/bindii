// Package scoring implements Bindii's stateful behavioural scoring engine:
// a bounded, sharded state store keyed by several client identities at
// once, and detectors that score how a client behaves across requests.
package scoring

import (
	"hash/maphash"
	"math/bits"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

// Limits on attacker-controlled cardinality.
const (
	MaxRawPath   = 512
	MaxQueryKeys = 32
	maxTokenLen  = 64
	maxTokens    = 256

	// Text beyond these limits is not inspected. A client chooses how much
	// it sends, so without them it could make inspection as slow as it
	// liked. Each part has its own limit: a padded query must not push the
	// body out of view, nor one long parameter the others.
	maxPathText      = 32 << 10 // the proxy's header limit: padding cannot hide the end
	maxPathParams    = 2 << 10
	maxQueryText     = 8 << 10
	maxQueryScan     = 256 << 10 // raw bytes a longer query is sampled from
	maxBodyText      = 8 << 10
	maxBodySignature = 4 << 10
)

// Event describes one completed request. It is emitted after the response
// and consumed by the state store, detectors and (later) the scenario
// engine.
type Event struct {
	Time        time.Time     // when the request came
	Took        time.Duration // until it was answered
	Client      identity.Client
	Method      string
	Host        string
	Path        string   // normalised: ids replaced with placeholders
	RawPath     string   // truncated to MaxRawPath bytes
	QueryKeys   []string // sorted query parameter names, at most MaxQueryKeys
	Status      int
	RespBytes   int64
	bodyBytes   int    // of the body, as far as it was inspected
	PayloadSig  uint64 // simhash of normalised path, query and body prefix
	PayloadHash uint64 // exact hash of the same normalised inputs, for distinct counting
	SessionKey  string // salted hash of the session cookie or Authorization header, never raw
	// SessionEstablished reports that the application accepted this
	// session before (it has drawn a 2xx or 3xx response). Only
	// established sessions count towards the shared IP and multi-session
	// tests, because a client can invent any number of unvalidated tokens.
	SessionEstablished bool
	MatchedRule        string // upstream WAF or app rule id if exposed
	Decoy              bool   // request hit a decoy route
	Broken             bool   // a server error for which the request is not to blame: it worked before, or fails for others, too
	Known              bool   // the application is known to have the endpoint, whatever it answers now
	ByBindii           bool   // answered by Bindii (a decoy, tarpit or block), not the application
	Credentials        bool   // carried a password: basic authentication, or a field for one
	basic              uint64 // a hash of the user name and password of basic authentication
	passwordField      bool
	similar            uint64 // the simhash, whatever the status; see SetStatus

	// Derived attributes used by detectors.
	Encoding      EncodingFlags // encoding indicators seen in path, query and body
	EncodingInURL EncodingFlags // those in the path and the query
	ContentType   string        // request Content-Type media type, lower-case
	IDValue       int64         // last numeric path segment, 0 when none
	IsAsset       bool          // static asset by extension
	AcceptsHTML   bool          // Accept header prefers text/html
	BrowserLike   bool          // user agent looks like a browser
}

// basicSeed keys the hash of basic credentials, so that nothing about them can
// be learned from a payload signature.
var basicSeed = maphash.MakeSeed()

// SetBasicAuth makes basic credentials part of the payload, which they are to
// someone who guesses them. Call it before SetText.
func (ev *Event) SetBasicAuth(user, password string) {
	ev.Credentials = true
	ev.basic = maphash.String(basicSeed, user+"\x00"+password)
}

// PayloadID tells payloads apart, also that of a request that was accepted from
// that of one that was refused: their signatures are made in different ways, see
// SetStatus.
type PayloadID struct {
	Sig  uint64 // Event.PayloadSig
	hash uint32 // of Event.PayloadHash, or 0
}

// PayloadID returns that of the event.
func (ev *Event) PayloadID() PayloadID {
	return PayloadID{ev.PayloadSig, uint32(ev.PayloadHash ^ ev.PayloadHash>>32)} // #nosec G115 -- a hash
}

// Differs reports whether two payloads are materially different.
func (p PayloadID) Differs(q PayloadID) bool {
	return (p.hash == 0 || p.hash != q.hash) && SignaturesDiffer(p.Sig, q.Sig)
}

// SetStatus completes the event with the response. What a 401 judges is the
// credentials. With basic authentication, a client whose password has expired
// sends the same ones again and again, whatever else it has to say, and is not
// trying anything out.
//
// The simhash of a payload hardly changes if most of it stays the same, as when
// a long text is saved every few seconds while the application is down. Whoever
// tries something out can use that, and hide it among other fields. So with a
// password, or if the application refuses a request for what is in it (4xx),
// any other payload is another signature.
func (ev *Event) SetStatus(status int) {
	ev.Status = status
	switch {
	case ev.basicRefused():
		ev.PayloadSig, ev.PayloadHash = ev.basic, ev.basic
	case ev.PayloadHash == 0: // no text
	case status >= 400 && status < 500 || ev.passwordField || ev.basic != 0 && signIn.MatchString(ev.Path):
		ev.PayloadSig = maphash.Comparable(basicSeed, ev.PayloadHash)
	default:
		ev.PayloadSig = ev.similar
	}
}

func (ev *Event) basicRefused() bool {
	return ev.Status == 401 && ev.basic != 0 && !ev.passwordField && !signIn.MatchString(ev.Path)
}

// SetAnswerType tells what the application answered with. If it is a document or
// data, what was asked for is no asset, whatever the end of its name: some
// applications ignore it, and others answer with their start page to
// everything. Call it after SetStatus.
func (ev *Event) SetAnswerType(contentType string) {
	if !ev.IsAsset || ev.Status < 200 || ev.Status >= 300 {
		return
	}
	switch mt := MediaType(contentType); {
	case mt == "text/html", mt == "application/xhtml+xml", mt == "text/xml", mt == "application/xml", mt == "text/csv",
		mt == "application/json" && !strings.HasSuffix(ev.Path, ".map"), strings.HasSuffix(mt, "+json"):
		ev.IsAsset = false
	}
}

// loaded reports an asset that is there. A page loads hundreds of scripts and
// pictures at once, and that is no sign of anything.
func (ev *Event) loaded() bool {
	return ev.IsAsset && !ev.Decoy && !ev.ByBindii && (ev.Status >= 200 && ev.Status < 300 || ev.Status == 304)
}

// Together reports whether the request came before an earlier one, of which the
// time and the duration are given, was answered, and within limit of it. Then it
// cannot be a reaction to the answer: a page sends a dozen requests before it
// has any.
func (ev *Event) Together(at time.Time, took, limit time.Duration) bool {
	since := ev.Time.Sub(at).Abs() // it may be recorded after a later one
	return since < limit && since < took
}

// passwordFields are parts of the names that fields for a password have, in
// several languages. codeFields are names of fields for a code or a password
// that are parts of other words too.
var (
	passwordFields = []string{"passw", "passcode", "passphrase", "pwd", "mot_de_passe", "motdepasse", "kennwort", "contrase", "senha",
		"wachtwoord", "haslo", "heslo", "parola", "salasana", "losenord", "lozinka"}
	codeFields = []string{"pin", "otp", "pass"}
)

// maxSignInText is how much of a request is searched for such a field. Forms
// to sign in are short.
const maxSignInText = 4 << 10

// hasPasswordField reports whether a query, a form, JSON, XML or GraphQL has a
// field for a password or a code. The words alone may be in any text.
func hasPasswordField(text string) bool {
	if text == "" {
		return false
	}
	text = strings.ToLower(text[:min(len(text), maxSignInText)])
	has := func(names []string, code bool) bool {
		for _, name := range names {
			for from := 0; ; {
				i := strings.Index(text[from:], name)
				if i < 0 {
					break
				}
				from += i + len(name)
				if isFieldName(text, from-len(name), from, code) {
					return true
				}
			}
		}
		return false
	}
	return has(passwordFields, false) || has(codeFields, true)
}

// isFieldName reports whether text[from:to] is part of the name of a field. A
// code has to be a word of the name: user_pin and totp, but not pinned.
func isFieldName(text string, from, to int, code bool) bool {
	const longest = 40 // on either side; a client could make this slow otherwise
	start, end := from, to
	for start > max(0, from-longest) && inName(text[start-1]) {
		start--
	}
	for end < min(len(text), to+longest) && inName(text[end]) {
		end++
	}
	if code {
		before, after := strings.TrimSuffix(text[start:from], "t"), strings.TrimPrefix(text[to:end], "code")
		if before != "" && isLetter(before[len(before)-1]) || after != "" && isLetter(after[0]) {
			return false
		}
	}
	tag := start
	if tag > 0 && text[tag-1] == ':' { // a namespace: <wsse:Password>
		for tag--; tag > 0 && inName(text[tag-1]) && start-tag < longest; {
			tag--
		}
	}
	if tag > 0 && text[tag-1] == '<' || strings.HasSuffix(text[:start], `name="`) { // XML, or a multipart form
		return true
	}
	rest := text[end:min(len(text), end+16)]
	for {
		trimmed := strings.TrimLeft(rest, "\\\"'] \t\r\n")
		trimmed = strings.TrimPrefix(strings.TrimPrefix(trimmed, "%22"), "%5d")
		if trimmed == rest {
			break
		}
		rest = trimmed
	}
	return strings.HasPrefix(rest, ":") || strings.HasPrefix(rest, "=") || strings.HasPrefix(rest, "%3a")
}

func isLetter(c byte) bool { return 'a' <= c && c <= 'z' || c >= 0x80 }

func inName(c byte) bool {
	return isLetter(c) || '0' <= c && c <= '9' || c == '_' || c == '-' || c == '.'
}

// SetText fills the fields derived from the request's text: the escaped
// path, the raw query and the inspected body prefix. Its cost is bounded
// whatever their size.
func (ev *Event) SetText(rawPath, rawQuery string, body []byte) {
	ev.bodyBytes = len(body)
	ev.Path, ev.IDValue = NormalisePath(rawPath)
	ev.RawPath = rawPath[:min(len(rawPath), MaxRawPath)]
	ev.IsAsset = IsAssetPath(ev.Path)
	q := sampleQuery(rawQuery)
	ev.QueryKeys = QueryKeys(q)
	ev.passwordField = hasPasswordField(q) || hasPasswordField(string(body[:min(len(body), maxSignInText)]))
	ev.similar, ev.PayloadHash = payload(ev.Path, pathParams(rawPath), q, body, ev.basic, ev.passwordField)
	if len(q) < len(rawQuery) {
		ev.PayloadHash = fnvRest(ev.PayloadHash, rawQuery)
	}
	ev.Credentials = ev.basic != 0 || ev.passwordField
	ev.EncodingInURL = EncodingIndicators(ev.RawPath, q, nil)
	if len(q) < len(rawQuery) {
		// The sample cuts parameters short; read the start in full too.
		ev.EncodingInURL |= EncodingIndicators("", rawQuery, nil)
	}
	ev.Encoding = ev.EncodingInURL | EncodingIndicators("", "", body)
	ev.SetStatus(ev.Status)
}

// signIn matches the paths where a 401 judges what was sent, whatever that
// was.
var signIn = regexp.MustCompile(`(?i)(log-?[io]n|sign-?[io]n|auth|session|token|passw|connexion|anmeld|acceso|ingres|entrar|accedi|inlogg|2fa|mfa|otp|sso|verif|unlock)`)

// Rejected reports that the application turned the request down for what it
// asked, so that a client can learn from the answer. It cannot when its
// session has expired (401, unless it sent a password or people sign in there),
// when it was too slow or too fast (408, 429), when a gateway answers because
// the application is down (from 502), when the same request worked before or fails
// for others as well, or when Bindii answered.
func (ev *Event) Rejected() bool {
	switch {
	case ev.ByBindii || ev.Broken || ev.Status < 400 || ev.Status >= 502 || ev.Status == 408 || ev.Status == 429:
		return false
	case ev.Status == 401:
		return ev.Credentials || signIn.MatchString(ev.Path)
	}
	return true
}

// Created reports that the client put something there. PUT is for that, and 201
// says so.
func (ev *Event) Created() bool {
	return !ev.ByBindii && (ev.Status == 201 || ev.Method == "PUT" && ev.Status >= 200 && ev.Status < 300)
}

// RequestPath returns the escaped path of u for inspection, at most
// maxPathText bytes. URL.EscapedPath re-encodes the whole path on every
// call, which a client can make slow.
func RequestPath(u *url.URL) string {
	if len(u.Path) <= maxPathText && len(u.RawPath) <= maxPathText {
		return truncEscaped(u.EscapedPath(), maxPathText)
	}
	if u.RawPath != "" {
		return truncEscaped(u.RawPath, maxPathText)
	}
	return truncEscaped((&url.URL{Path: u.Path[:maxPathText]}).EscapedPath(), maxPathText)
}

// sampleQuery returns the part of a raw query that is inspected: all of an
// ordinary query, and the start of each parameter of a very long one. The
// parameters share the space, so a long one cannot crowd out the others.
func sampleQuery(raw string) string {
	if len(raw) <= maxQueryText {
		return raw
	}
	raw = raw[:min(len(raw), maxQueryScan)]
	parts := make([]string, 0, 16)
	for len(parts) < maxTokens {
		raw = strings.TrimLeft(raw, "&")
		if raw == "" {
			break
		}
		var part string
		part, raw, _ = strings.Cut(raw, "&")
		parts = append(parts, part)
	}
	// Share the space fairly: parameters that need less than an even share
	// are kept whole, and the longer ones split what those leave.
	lengths := make([]int, len(parts))
	for i, part := range parts {
		lengths[i] = len(part)
	}
	slices.Sort(lengths)
	left, share := maxQueryText-len(parts), 0
	for i, n := range lengths {
		if share = left / (len(parts) - i); n > share {
			break
		}
		left -= n
		share = n
	}
	var b strings.Builder
	b.Grow(maxQueryText)
	for _, part := range parts {
		b.WriteString(truncEscaped(part, share))
		b.WriteByte('&')
	}
	return b.String()
}

// EncodingFlags are indicators of payload encoding and evasion techniques.
type EncodingFlags uint16

// Encoding indicators.
const (
	EncPercent    EncodingFlags = 1 << iota // %xx escapes
	EncDouble                               // %25xx double encoding
	EncUnicode                              // %uXXXX, or \uXXXX for what needs no escape
	EncCaseToggle                           // aLtErNaTiNg case within a word
	EncComment                              // /**/ or a trailing --, as in SQL
	EncTraversal                            // ../ ..;/ %2e%2e and similar
	EncNullByte                             // %00
	EncHTMLEntity                           // &#x..; or &lt;
	EncBase64Blob                           // long base64-like values
)

// maxSnippet is the size from which a body is taken for a document.
const maxSnippet = 2 << 10

// Evasion returns the tricks in a request that may hide a payload. Source code,
// templates and articles about them have all of them, too. They are long, or
// files that are put somewhere, and the application takes them. So in a body
// like that tricks do not count, unless the application refuses it. In the URL,
// where no document would be, they always do.
func (ev *Event) Evasion() EncodingFlags {
	if ev.Rejected() || ev.bodyBytes < maxSnippet && ev.Method != "PUT" {
		return ev.Encoding.Evasion()
	}
	return ev.EncodingInURL.Evasion()
}

// Evasion returns the flags for tricks: ways to write a payload that
// ordinary requests hardly ever have, unlike percent escapes and base64.
func (f EncodingFlags) Evasion() EncodingFlags {
	return f & (EncDouble | EncUnicode | EncCaseToggle | EncComment | EncHTMLEntity)
}

// String lists the set flags.
func (f EncodingFlags) String() string {
	names := []string{"percent", "double", "unicode", "case_toggle", "comment", "traversal", "null_byte", "html_entity", "base64"}
	var out []string
	for i, n := range names {
		if f&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return strings.Join(out, ",")
}

// classify returns the placeholder for an id-like segment, or "".
func classify(seg string) string {
	switch {
	case seg == "":
		return ""
	case isInt(seg):
		return "{int}"
	case isUUID(seg):
		return "{uuid}"
	case len(seg) >= 16 && isHexRun(seg):
		return "{hex}"
	case isBase64(seg) && hasMixedClasses(seg):
		return "{b64}"
	}
	return ""
}

// placeholder is classify for a path segment, which may be the digest of a
// container image (sha256:...) or a file named after a hash or a token.
func placeholder(seg string) string {
	if ph := classify(seg); ph != "" {
		return ph
	}
	if algo, sum, ok := strings.Cut(seg, ":"); ok && isWord(algo) && len(sum) >= 16 && isHexRun(sum) {
		return algo + ":{hex}"
	}
	if len(seg) > 16 && (seg[0] == '!' || seg[0] == '$') { // rooms and events in Matrix: !opaque:example.org
		if id, _, _ := strings.Cut(seg[1:], ":"); len(id) >= 16 && isBase64(id+strings.Repeat("x", 24)) {
			return seg[:1] + "{b64}"
		}
	}
	stem, ext, ok := strings.Cut(seg, ".")
	if !ok || !isWord(strings.ReplaceAll(ext, ".", "")) {
		return ""
	}
	switch {
	case isUUID(stem):
		return "{uuid}." + ext
	case len(stem) >= 16 && isHexRun(stem) && !isInt(stem): // numbers in a row are to be seen
		return "{hex}." + ext
	case isBase64(stem) && isRandom(stem):
		return "{b64}." + ext
	}
	return ""
}

// isWord reports whether s is short, starts with a letter and has nothing but
// letters and digits, as an algorithm or a file extension does.
func isWord(s string) bool {
	if s == "" || len(s) > 12 || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c|0x20 < 'a' || c|0x20 > 'z') {
			return false
		}
	}
	return true
}

// isRandom tells a token from a name with a date or a number in it: letters and
// digits take turns, and nothing separates words.
func isRandom(s string) bool {
	turns := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '-' || s[i] == '_' {
			return false
		}
		if digit := s[i] >= '0' && s[i] <= '9'; i > 0 && digit != (s[i-1] >= '0' && s[i-1] <= '9') {
			turns++
		}
	}
	return turns >= 5
}

func isInt(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func isHexRun(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHex(s[i]) {
			return false
		}
	}
	return s != ""
}

// isUUID matches the 8-4-4-4-12 form.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			if !isHex(s[i]) {
				return false
			}
		}
	}
	return true
}

// isBase64 matches at least 24 base64 or base64url characters with up to
// two padding characters.
func isBase64(s string) bool {
	for i := 0; i < 2 && strings.HasSuffix(s, "="); i++ {
		s = s[:len(s)-1]
	}
	if len(s) < 24 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isBase64Char(s[i]) {
			return false
		}
	}
	return true
}

func isBase64Char(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '+' || c == '/'
}

// hasMixedClasses avoids treating long plain words (for example a slug
// like "getting-started-with-bindii") as base64: real tokens mix digits or
// case.
func hasMixedClasses(s string) bool {
	var lower, upper, digit bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	n := 0
	for _, b := range []bool{lower, upper, digit} {
		if b {
			n++
		}
	}
	return n >= 2
}

// CleanPath reads a path the way servers do, so that one resource has one
// name: percent-encoding is decoded once, path parameters are dropped,
// backslashes count as slashes, and empty and dot segments are resolved.
func CleanPath(p string) string {
	c, _ := cleanPath(p)
	return c
}

// pathParams returns the path parameters CleanPath drops, joined by "&".
func pathParams(rawPath string) string {
	if !strings.Contains(rawPath, ";") && !strings.Contains(rawPath, "%3") {
		return ""
	}
	_, params := cleanPath(truncEscaped(rawPath, maxPathText))
	return params[:min(len(params), maxPathParams)]
}

func cleanPath(p string) (clean, params string) {
	if !strings.ContainsAny(p, "%;\\") && !strings.Contains(p, "//") && !strings.Contains(p, "/.") {
		return p, ""
	}
	if dec, err := url.PathUnescape(p); err == nil {
		p = dec
	}
	segs := strings.Split(strings.ReplaceAll(p, "\\", "/"), "/")
	var dropped []string
	for i, s := range segs {
		var rest string
		if segs[i], rest, _ = strings.Cut(s, ";"); rest != "" {
			dropped = append(dropped, rest)
		}
	}
	p = strings.Join(segs, "/")
	c := path.Clean("/" + p)
	if strings.HasSuffix(p, "/") && c != "/" {
		c += "/"
	}
	return c, strings.Join(dropped, "&")
}

// maxShards is how many directories in front of a digest belong to it.
const maxShards = 3

// NormalisePath cleans a path (see CleanPath) and replaces numeric, UUID, long
// hex and base64-like segments with placeholders, so "/users/123" and
// "/users/456" both become "/users/{int}". Git, PyPI and many caches keep files
// that are named after a digest in directories named after its first letters,
// as in "/objects/3f/2b9c...", which belong to it. It also returns the value of
// the last numeric segment.
// The input is truncated to MaxRawPath bytes and at most 32 segments are
// kept.
func NormalisePath(p string) (string, int64) {
	// Cleaned before it is cut, or "/x/../" repeated would push the rest out.
	p = CleanPath(truncEscaped(p, maxPathText))
	p = p[:min(len(p), MaxRawPath)]
	if p == "" {
		return "/", 0
	}
	segs := strings.Split(p, "/")
	if len(segs) > 33 {
		segs = segs[:33]
	}
	var id int64
	numbered := false
	shards := 0 // how many directories may still belong to the digest after them
	for i := len(segs) - 1; i >= 0; i-- {
		s := segs[i]
		ph := placeholder(s)
		if ph == "{int}" && !numbered {
			if v, err := strconv.ParseInt(s, 10, 64); err == nil {
				id, numbered = v, true
			}
		}
		if shards > 0 && (len(s) == 1 || len(s) == 2) && isHexRun(s) {
			segs[i] = "{hex}"
			shards--
			continue
		}
		shards = 0
		if ph != "" {
			segs[i] = ph
			if strings.HasPrefix(ph, "{hex}") {
				shards = maxShards
			}
		}
	}
	out := strings.Join(segs, "/")
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	return out, id
}

// QueryKeys returns the sorted, de-duplicated parameter names of a raw
// query string, separated by "&" or, as some frameworks read it, ";"
// (where only "name=" counts: ";" also separates the values of a list), at most MaxQueryKeys, each truncated. At most maxTokens
// named parameters are examined.
func QueryKeys(rawQuery string) []string {
	if rawQuery == "" {
		return nil
	}
	rest := truncEscaped(rawQuery, maxQueryText)
	seen := map[string]bool{}
	var keys []string
	inList := false // the part follows a ";"
	for n := 0; rest != "" && n < maxTokens && len(keys) < MaxQueryKeys; {
		var part string
		afterSemicolon := inList
		if i := strings.IndexAny(rest, "&;"); i >= 0 {
			inList = rest[i] == ';'
			part, rest = rest[:i], rest[i+1:]
		} else {
			part, rest = rest, ""
		}
		k, _, named := strings.Cut(part, "=")
		if k == "" || afterSemicolon && !named {
			continue
		}
		n++
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		if len(k) > maxTokenLen {
			k = k[:maxTokenLen]
		}
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// truncEscaped cuts s to at most n bytes without splitting a percent
// escape, so the result still decodes.
func truncEscaped(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	if i := strings.LastIndexByte(s, '%'); i >= 0 && i > n-3 {
		s = s[:i]
	}
	return s
}

// EncodingIndicators inspects the raw (undecoded) path, query and body for
// encoding and evasion indicators.
func EncodingIndicators(rawPath, rawQuery string, body []byte) EncodingFlags {
	return textIndicators(rawPath[:min(len(rawPath), MaxRawPath)]) |
		textIndicators(rawQuery[:min(len(rawQuery), maxQueryText)]) |
		textIndicators(string(body[:min(len(body), maxBodyText)]))
}

func textIndicators(raw string) EncodingFlags {
	if raw == "" {
		return 0
	}
	var f EncodingFlags
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "%") && hasPercentEscape(lower) {
		f |= EncPercent
	}
	if hasDoubleEscape(lower) {
		f |= EncDouble
	}
	if strings.Contains(lower, "%u") && hasUnicodePercent(lower) || hasNeedlessEscape(lower) {
		f |= EncUnicode
	}
	if hasInlineComment(lower) || hasTrailingComment(lower) {
		f |= EncComment
	}
	for _, t := range []string{"../", "..\\", "..;/", "%2e%2e", "..%2f", "%2e./", ".%2e", "%c0%ae", "..%5c"} {
		if strings.Contains(lower, t) {
			f |= EncTraversal
			break
		}
	}
	if strings.Contains(lower, "%00") || strings.Contains(raw, "\x00") {
		f |= EncNullByte
	}
	if hasHTMLEntity(raw) {
		f |= EncHTMLEntity
	}
	if hasCaseToggle(raw) {
		f |= EncCaseToggle
	}
	words, _ := tokens(raw)
	for _, w := range words {
		if tok := w.text; len(tok) >= 40 && isBase64(tok) && hasMixedClasses(tok) {
			f |= EncBase64Blob
			break
		}
	}
	return f
}

// hasDoubleEscape reports an escape that is escaped itself (%2527). A
// percent sign alone is %25.
func hasDoubleEscape(s string) bool {
	for {
		i := strings.Index(s, "%25")
		if i < 0 {
			return false
		}
		s = s[i+3:]
		if len(s) >= 2 && isHex(s[0]) && isHex(s[1]) {
			return true
		}
	}
}

// hasNeedlessEscape reports a JSON escape (\u0053) of a printable ASCII
// character that encoders leave alone. Some escape those that matter in
// HTML, which are not reported.
func hasNeedlessEscape(s string) bool {
	for {
		i := strings.Index(s, `\u00`)
		if i < 0 {
			return false
		}
		s = s[i+4:]
		if len(s) < 2 || s[0] < '2' || s[0] > '7' || !isHex(s[1]) {
			continue
		}
		switch s[:2] {
		case "22", "26", "27", "2b", "3c", "3d", "3e", "60", "7f":
		default:
			return true
		}
	}
}

var plainComment = strings.NewReplacer("%2f", "/", "%2a", "*")

// hasInlineComment reports an empty comment, which separates words in SQL
// without a space (1/**/union), or one that MySQL runs (/*!50000union*/).
func hasInlineComment(s string) bool {
	if strings.Contains(s, "%2a") || strings.Contains(s, "%2f") {
		s = plainComment.Replace(s)
	}
	return strings.Contains(s, "/**/") || strings.Contains(s, "/*!")
}

// hasTrailingComment reports "--" where it cuts off the rest of an SQL
// statement: after a quote, a bracket, a digit or an escape, and at the end
// of a value or before a space. Elsewhere it is in slugs, options, style
// sheets, comments in HTML and the boundaries of forms.
func hasTrailingComment(s string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], "--")
		if j < 0 {
			return false
		}
		start := i + j
		end := start + 2
		for end < len(s) && s[end] == '-' {
			end++
		}
		i = end
		if end-start > 2 || end < len(s) && strings.IndexByte(" +%&\"'", s[end]) < 0 {
			continue
		}
		before := strings.TrimRight(s[:start], " +")
		before = strings.TrimSuffix(before, "%20")
		if n := len(before); n > 0 && (strings.IndexByte("'\"`);0123456789", before[n-1]) >= 0 || n > 2 && hasPercentEscape(before[n-3:])) {
			return true
		}
	}
}

// hasHTMLEntity reports a numeric character reference (&#60; or &#x3c;) or
// one of the named entities that matter in markup, other than &amp;, which
// is also in links that were escaped once too often.
func hasHTMLEntity(s string) bool {
	for {
		i := strings.IndexByte(s, '&')
		if i < 0 {
			return false
		}
		s = s[i+1:]
		if !strings.HasPrefix(s, "#") {
			for _, n := range []string{"lt;", "gt;", "quot;", "apos;"} {
				if strings.HasPrefix(s, n) {
					return true
				}
			}
			continue
		}
		s = s[1:]
		if s != "" && (s[0] == 'x' || s[0] == 'X') {
			s = s[1:]
		}
		n := 0
		for n < len(s) && isHex(s[n]) {
			n++
		}
		if n > 0 && n < len(s) && s[n] == ';' {
			return true
		}
		s = s[n:]
	}
}

func hasPercentEscape(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '%' && isHex(s[i+1]) && isHex(s[i+2]) {
			return true
		}
	}
	return false
}

func hasUnicodePercent(s string) bool {
	for i := 0; i+5 < len(s); i++ {
		if s[i] == '%' && s[i+1] == 'u' && isHex(s[i+2]) && isHex(s[i+3]) && isHex(s[i+4]) && isHex(s[i+5]) {
			return true
		}
	}
	return false
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

// hasCaseToggle reports a word of five or more letters written in
// alternating case (for example "SeLeCt" or "uNiOn"), a common
// filter-evasion mutation: the case changes with each letter but one, and
// there are two of each at least. Names such as "getUserById", "GitHub" and
// "MacOS" change less often. Letters next to a digit, a hyphen or an
// underscore are no word, nor next to an escaped plus or slash: random tokens,
// such as the codes and signatures in links, are full of them.
func hasCaseToggle(s string) bool {
	word, upper, changes := 0, 0, 0
	prevUpper, token := false, false
	for i := 0; i <= len(s); {
		n := 0
		if i < len(s) {
			n = escapeLen(s[i:])
		}
		if n == 3 && s[i+1] == '2' && strings.IndexByte("BbFf", s[i+2]) >= 0 {
			token = true
			i += n
			continue
		}
		if i == len(s) || n > 0 || !isAlnum(s[i]) && s[i] != '-' && s[i] != '_' {
			if !token && word >= 5 && changes >= word-2 && upper >= 2 && word-upper >= 2 {
				return true
			}
			word, upper, changes, token = 0, 0, 0, false
			i += max(n, 1)
			continue
		}
		c := s[i]
		i++
		isU := c >= 'A' && c <= 'Z'
		if !isU && (c < 'a' || c > 'z') {
			token = true
			continue
		}
		if word > 0 && isU != prevUpper {
			changes++
		}
		if isU {
			upper++
		}
		prevUpper = isU
		word++
	}
	return false
}

// escapeLen returns the length of the escaped character that s starts with
// (%27, %2527, %u0027 or \u0027), or 0.
func escapeLen(s string) int {
	hex := func(from, n int) bool { return len(s) >= from+n && isHexRun(s[from:from+n]) }
	switch {
	case len(s) < 3 || s[0] != '%' && s[0] != '\\':
		return 0
	case (s[1] == 'u' || s[1] == 'U') && hex(2, 4):
		return 6
	case s[0] != '%' || !hex(1, 2):
		return 0
	}
	n := 3
	for s[n-2:n] == "25" && hex(n, 2) {
		n += 2
	}
	return n
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// word is a part of a text between delimiters.
type word struct {
	text  string
	value bool // of the word before, which is its name: a=b, "a":"b"
}

// tokens splits text on common delimiters, and returns what is left after
// maxTokens.
func tokens(s string) (out []word, rest string) {
	out = make([]word, 0, 16)
	start, end := -1, 0
	for i := 0; i <= len(s); i++ {
		delim := i == len(s)
		if !delim {
			switch s[i] {
			case '/', '?', '&', '=', ',', ';', ' ', '"', '\'', '{', '}', '[', ']', ':', '\n', '\r', '\t', '<', '>', '(', ')':
				delim = true
			}
		}
		if delim {
			if start >= 0 {
				w := word{text: s[start:i]}
				switch s[end:start] {
				case "=", `":"`, `": "`, `":`, `": `:
					w.value = len(out) > 0
				}
				out = append(out, w)
				if len(out) >= maxTokens {
					return out, s[i:]
				}
				start, end = -1, i
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	return out, ""
}

// normToken replaces id-like values so cache busters, timestamps and
// object ids do not change the payload signature. name is the word before.
func normToken(name string, w word) string {
	t := w.text
	switch ph := classify(t); {
	case ph != "":
		return ph
	case isTime(t):
		return "{time}"
	case w.value && numbersRequests[strings.ToLower(name)] && isPlain(t):
		return "{id}"
	}
	return strings.ToLower(t)
}

// takesCodes matches the paths where a code is one that somebody has to know. In
// other places it may be that of a country or of goods.
var takesCodes = regexp.MustCompile(signIn.String() + `|(?i)(confirm|activat)`)

// isSecret reports whether a name is that of a field for a password or a code.
// Every digit counts in its value.
func isSecret(name string, codes bool) bool {
	if name == "" {
		return false
	}
	name = strings.ToLower(name[:min(len(name), 40)])
	return hasPasswordField(name+":") || codes && (strings.HasSuffix(name, "code") || name == "token" || strings.Contains(name, "secret"))
}

// numbersRequests are names of values that are new with every request, whatever
// it is about. An application has no use for them but to tell requests apart, or
// to name a function in the answer.
var numbersRequests = map[string]bool{
	"requestid": true, "request_id": true, "request-id": true, "reqid": true, "req_id": true, "x-request-id": true,
	"correlationid": true, "correlation_id": true, "traceid": true, "trace_id": true, "spanid": true, "span_id": true,
	"nonce": true, "cachebuster": true, "cache_buster": true, "callback": true, "jsonp": true, "_": true,
}

// isPlain reports a word of letters, digits, hyphens and underscores.
func isPlain(t string) bool {
	for i := range len(t) {
		if !isAlnum(t[i]) && t[i] != '-' && t[i] != '_' {
			return false
		}
	}
	return true
}

// isTime reports a date and a time as tokens leaves them, in ISO format
// (2026-12-26T08, 07.123Z, 07-05, 20261226T080007Z) or in fractions of seconds
// since 1970 with their unit (1735200000000ms). Other numbers with a hyphen or
// a point may be codes, or a part of an address.
func isTime(t string) bool {
	digits := func(s string) int {
		n := 0
		for n < len(s) && s[n] >= '0' && s[n] <= '9' {
			n++
		}
		return n
	}
	n := digits(t)
	rest := t[n:]
	switch {
	case n == 4 && len(rest) >= 6 && rest[0] == '-' && digits(rest[1:]) == 2 && rest[3] == '-' && digits(rest[4:]) == 2:
		rest = rest[6:]
		return rest == "" || len(rest) == 3 && rest[0]|0x20 == 't' && digits(rest[1:]) == 2
	case n == 8 && len(rest) >= 7 && rest[0]|0x20 == 't' && digits(rest[1:]) == 6:
		return rest[7:] == "" || strings.EqualFold(rest[7:], "z")
	case n >= 10:
		return rest == "ms" || rest == "us" || rest == "ns" || rest == "s"
	case n != 2 || t[:2] > "60" || rest == "":
		return false
	}
	// Seconds, and what follows them. A fraction alone has to be a usual one.
	exact := false
	if rest[0] == '.' {
		n = digits(rest[1:])
		exact, rest = n == 3 || n == 6 || n == 9, rest[1+n:]
	}
	return rest == "" && exact || strings.EqualFold(rest, "z") ||
		len(rest) == 3 && (rest[0] == '+' || rest[0] == '-') && digits(rest[1:]) == 2 && rest[1:] <= "14"
}

// Payload fingerprints the normalised path, query and body prefix in two
// ways. Id-like values are normalised first, so cache busters, timestamps
// and object ids change neither.
//
// sig is a 64-bit simhash: structural or payload mutations move it, and the
// Hamming distance measures how different two payloads are. hash is exact:
// any other change gives a new value, for distinct counting.
func Payload(normPath, rawQuery string, body []byte) (sig, hash uint64) {
	return payload(normPath, "", rawQuery, body, 0, false)
}

// payload is Payload with the path parameters that Path leaves out. They
// have a section and limits of their own, like the query and the body, so
// that filling one does not push out another. basic is a hash of basic
// credentials, or 0, and password whether there is a field for one.
//
// A token counts once in sig, however often it is there. What comes after
// the limits counts in hash as it is.
func payload(normPath, params, rawQuery string, body []byte, basic uint64, password bool) (sig, hash uint64) {
	var v [64]int32
	var seen [4 * maxTokens]uint64 // an open hash table, never more than three quarters full
	add := func(prefix, tok string, weight int32) {
		x := fnvString(fnvString(fnvOffset, prefix), tok)
		for i := x; ; i++ {
			switch p := &seen[i%uint64(len(seen))]; *p {
			case x:
				return
			case 0:
				*p = x
			default:
				continue
			}
			break
		}
		for i := range v {
			v[i] += weight * (int32(x>>uint(i)&1)*2 - 1)
		}
	}
	add("p:", normPath, 2)
	hash = fnvString(fnvOffset, normPath)
	if basic != 0 {
		add("a:", strconv.FormatUint(basic, 36), 3) // more than the path: often nothing else differs
		hash = (hash ^ basic) * fnvPrime
	}
	codes := (rawQuery != "" || len(body) > 0) && takesCodes.MatchString(normPath)
	section := func(prefix, text string) {
		words, rest := tokens(text)
		name := ""
		for _, w := range words {
			t := normToken(name, w)
			if (password || codes) && isSecret(name, codes) {
				t = w.text
			}
			name = w.text
			add(prefix, t, 1)
			hash = fnvString(fnvByte(hash, 0), t)
		}
		hash = fnvRest(hash, rest)
	}
	if params != "" {
		hash = fnvByte(hash, 2)
		section("m:", params)
	}
	q := truncEscaped(rawQuery, maxQueryText)
	if dq, err := url.QueryUnescape(q); err == nil {
		q = dq
	}
	section("q:", q)
	if len(body) > 0 {
		hash = fnvByte(hash, 1)
		n := min(len(body), maxBodySignature)
		section("b:", string(body[:n]))
		hash = fnvRest(hash, string(body[n:]))
	}
	for i := range v {
		if v[i] > 0 {
			sig |= 1 << uint(i)
		}
	}
	return sig, hash
}

// PayloadSignature returns the simhash part of Payload.
func PayloadSignature(normPath, rawQuery string, body []byte) uint64 {
	sig, _ := Payload(normPath, rawQuery, body)
	return sig
}

// FNV-1a, inlined so hashing a token does not allocate.
const (
	fnvOffset uint64 = 14695981039346656037
	fnvPrime  uint64 = 1099511628211
)

func fnvByte(h uint64, c byte) uint64 { return (h ^ uint64(c)) * fnvPrime }

// fnvRest adds text that is only compared as a whole.
func fnvRest(h uint64, s string) uint64 {
	if s == "" {
		return h
	}
	return (h ^ maphash.String(basicSeed, s)) * fnvPrime
}

func fnvString(h uint64, s string) uint64 {
	for i := 0; i < len(s); i++ {
		h = fnvByte(h, s[i])
	}
	return h
}

// Hamming returns the number of differing bits between two signatures.
func Hamming(a, b uint64) int { return bits.OnesCount64(a ^ b) }

// SignaturesDiffer reports whether two payload signatures represent
// materially different payloads.
func SignaturesDiffer(a, b uint64) bool { return Hamming(a, b) >= mutationDistance }

// mutationDistance is the simhash distance that counts as a mutation.
const mutationDistance = 4

var assetExt = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".webp": true, ".avif": true, ".ico": true, ".woff": true, ".woff2": true,
	".ttf": true, ".otf": true, ".map": true, ".mp4": true, ".webm": true, ".mp3": true,
}

// IsAssetPath reports whether a path looks like a static asset.
func IsAssetPath(p string) bool {
	i := strings.LastIndexByte(p, '.')
	if i < 0 || strings.Contains(p[i:], "/") {
		return false
	}
	return assetExt[strings.ToLower(p[i:])]
}

// IsBrowserLike reports whether a user agent claims to be a browser.
func IsBrowserLike(ua string) bool {
	return strings.HasPrefix(ua, "Mozilla/") && !strings.Contains(strings.ToLower(ua), "bot")
}

// MediaType returns the lower-cased media type of a Content-Type value.
func MediaType(ct string) string {
	mt, _, _ := strings.Cut(ct[:min(len(ct), 256)], ";")
	mt = strings.ToLower(strings.TrimSpace(mt))
	if len(mt) > 64 {
		mt = mt[:64]
	}
	return mt
}

// AcceptsHTML reports whether an Accept header asks for HTML.
func AcceptsHTML(accept string) bool { return strings.Contains(accept, "text/html") }
