// Package scoring implements Bindii's stateful behavioural scoring engine:
// a bounded, sharded state store keyed by several client identities at
// once, and detectors that score how a client behaves across requests.
package scoring

import (
	"hash/maphash"
	"math/bits"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
	// Apart is set for an allowlisted client. What it does says nothing about
	// others who have its fingerprint or its /64.
	Apart bool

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
	PayloadHash uint64 // exact hash of the same inputs, for distinct counting
	SessionKey  string // salted hash of the session cookie or Authorization header, never raw
	// SessionEstablished reports that the application accepted this
	// session before (it has drawn a 2xx or 3xx response). Only
	// established sessions count towards the shared IP and multi-session
	// tests, because a client can invent any number of unvalidated tokens.
	SessionEstablished bool
	MatchedRule        string // upstream WAF or app rule id if exposed
	Decoy              bool   // request hit a decoy route
	Broken             bool   // an error for which the request is not to blame: it worked before, or fails for others, too
	Worked             int    // of a server error: how often exactly the same, but for times, worked before (2 is more than once)
	Known              bool   // the application is known to have the endpoint, whatever it answers now
	Had                bool   // it has served exactly the same page to the same address before
	ByBindii           bool   // answered by Bindii (a decoy, tarpit or block), not the application
	Credentials        bool   // carried a password: basic authentication, or a field for one
	basic              uint64 // a hash of the user name and password of basic authentication
	passwordField      bool
	passwordInURL      bool
	credentials        credentials
	attempt            *attempt    // once it is answered, if it has a password
	sender             uint64      // a hash of what the header says about who it is
	numbers            uint64      // see the function of that name
	tricks             uint64      // see HeaderTricks
	cameFrom           uint64      // a hash of the page that the Referer field names
	key                uint64      // a hash of an API key in the header
	queryKey           uint64      // the same for the query
	boundary           string      // between the parts of a form
	unreadable         bool        // a form in an alphabet that is not made of ASCII
	fullType           string      // the content type with its parameters
	passed             bool        // the password may have been refused all the same, see mayHaveRefused
	formAgain          bool        // a form was answered with a page, see SetAnswer
	sentBack           bool        // or by sending the visitor back to it
	searched           bool        // by SearchGuess
	draft              []formValue // see Drafts
	draftAt            uint64      // a hash of the path and the query of that, as they are
	like               uint64      // of all in a request with a password but that, who signs in, and tokens; 0 if that is not known. See Crowds

	// Derived attributes used by detectors.
	Encoding      EncodingFlags // encoding indicators seen in path, query and body
	EncodingInURL EncodingFlags // those in the path and the query
	ContentType   string        // request Content-Type media type, lower-case
	IDValue       int64         // last numeric path segment, 0 when none
	Object        uint64        // a hash of the endpoint and the numbers that say which object of it is meant, 0 without any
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

// SetHeaders makes what may be an attack in the header fields and cookies part of
// the payload. Call it before SetText.
func (ev *Event) SetHeaders(header http.Header) {
	ev.tricks, ev.key, ev.cameFrom, ev.boundary = HeaderTricks(header), headerKey(header), 0, boundaryOf(header)
	ev.fullType = header.Get("Content-Type")
	ev.unreadable = !readable(ev.fullType)
	ev.sender = maphash.String(basicSeed, strings.Join(header["Authorization"], ",")+"\x00"+strings.Join(header["Cookie"], ";"))
	if from := header.Get("Referer"); from != "" {
		from = from[:min(len(from), maxPathText)]
		if u, err := url.Parse(from); err == nil {
			ev.cameFrom = page(u)
		} else { // an application may send whoever is wrong back there all the same
			ev.cameFrom = maphash.String(basicSeed, from)
		}
	}
}

// asciiMade matches names of character sets in which ASCII letters are what they
// are, or no name at all.
var asciiMade = regexp.MustCompile(`(?i)utf[-_]?[78]|ascii|8859|latin|125[0-8]$|koi8|euc|jis|932|936|949|950|gb|big5|hz|2022|874|tis|mac|none|default|binary|^\W*$`)

// wideForm matches the character sets with more than one byte for each letter.
var wideForm = regexp.MustCompile(`(?i)(utf|ucs|unicode)[-_]?(16|32|2|4)`)

// hidesNames reports whether a form that says it is in an unusual character set
// has a field whose name cannot be read. Some servers read forms in whatever
// character set they say, even those of mainframes, in which the names say nothing
// to us. No browser sends such a form, so whoever does has something to hide, and
// all of it may be the password. Programs that name a character set that does not
// exist send what others do.
func hidesNames(form []byte, contentType string) bool {
	if wideForm.MatchString(contentType) {
		return len(form) > 0
	}
	n := 0
	for field := range strings.SplitSeq(string(form), "&") {
		if n++; n > 500 { // nobody reads so many
			return true
		}
		name, _, _ := strings.Cut(field, "=")
		if name, err := url.QueryUnescape(name); err == nil && name != "" && !utf8.ValidString(name) && !strings.ContainsAny(lowerASCII(name), "abcdefghijklmnopqrstuvwxyz") {
			return true
		}
	}
	return false
}

// readable reports whether the text of a body can be read here, by what the
// content type says about it.
func readable(contentType string) bool {
	text := lowerASCII(contentType[:min(len(contentType), 256)])
	for {
		_, after, found := strings.Cut(text, "charset=")
		if !found {
			return true
		}
		var name string
		name, text, _ = strings.Cut(after, ";")
		if strings.Contains(name, "ebcdic") || !asciiMade.MatchString(strings.Trim(name, " \t\"'")) {
			return false
		}
	}
}

// page returns a hash of what an address says apart from the site.
func page(u *url.URL) uint64 { return maphash.String(basicSeed, u.EscapedPath()+"?"+u.RawQuery) }

// SetStatus completes the event with the response. What a 401 judges is the
// credentials. With basic authentication, a client whose password has expired
// sends the same ones again and again, whatever else it has to say, and is not
// trying anything out.
func (ev *Event) SetStatus(status int) {
	ev.Status = status
	if ev.basicRefused() {
		ev.PayloadSig, ev.PayloadHash = ev.basic, ev.basic
	}
	// What else is in a form does not matter if it may be one to sign in: some
	// have a field for that on every page.
	ev.passed = ev.mayHaveRefused()
	if ev.passed {
		ev.PayloadSig, ev.PayloadHash = ev.credentials.all, ev.credentials.all
	}
}

// mayHaveRefused reports whether the application has answered a password with
// something other than an error. Many say with 200 and the form again that one
// is wrong, or send the visitor back to it, or have it in JSON. See Guesses,
// which tells that from a success. Codes are left out: they are new each time,
// at a second step to sign in as well as at a terminal or a gate.
func (ev *Event) mayHaveRefused() bool {
	return ev.credentials.password != 0 && (ev.Status >= 200 && ev.Status < 300 || ev.Status >= 301 && ev.Status <= 303) &&
		(ev.isForm() || signIn.MatchString(ev.Path))
}

// guess returns a hash of the credentials, or 0.
func (ev *Event) guess() uint64 {
	if g := ev.credentials.all; g != 0 && !ev.basicRefused() {
		return g
	}
	return ev.basic
}

// judged reports whether the answer says that a password or a code is wrong, if
// there was one.
func (ev *Event) judged() bool {
	switch ev.Status {
	case 400, 401, 402, 403, 422:
		return true
	}
	return ev.passed
}

// Guess returns a hash of the user name and the password or code, if there was one
// and the answer says something about it, or 0. It has a seed that is new at
// every start and leaves nothing to learn about them.
func (ev *Event) Guess() uint64 {
	if !ev.judged() {
		return 0
	}
	return ev.guess()
}

// Key returns a hash of the API key that was refused, if there was one, or 0.
func (ev *Event) Key() uint64 {
	if ev.Status != 401 && ev.Status != 403 || ev.ByBindii {
		return 0
	}
	return ev.key ^ ev.queryKey
}

func (ev *Event) basicRefused() bool {
	return ev.Status == 401 && ev.basic != 0 && !ev.passwordField && !signIn.MatchString(ev.Path)
}

// SetAnswer tells the Content-Type that the application answered with. Call it
// after SetStatus.
//
// If the answer is a document or data, what was asked for is no asset, whatever
// the end of its name: some applications ignore it, and others answer with their
// start page to everything.
//
// location is where it sends the visitor. After a form to sign in most of them
// send whoever got it right on to another page, and show the form again, or send
// the visitor back to it, if a password was wrong.
func (ev *Event) SetAnswer(contentType, location string) {
	if ev.isForm() || (ev.Method == "POST" || ev.passwordField) && signIn.MatchString(ev.Path) {
		mt := MediaType(contentType)
		ev.formAgain = ev.Status == 200 && ev.isForm() && (mt == "text/html" || mt == "application/xhtml+xml")
		ev.sentBack = ev.Status >= 301 && ev.Status <= 303 && ev.leadsBack(location)
	}
	if !ev.IsAsset || ev.Status < 200 || ev.Status >= 300 {
		return
	}
	switch mt := MediaType(contentType); {
	case mt == "text/html", mt == "application/xhtml+xml", mt == "text/xml", mt == "application/xml", mt == "text/csv",
		mt == "application/json" && !strings.HasSuffix(ev.Path, ".map"), strings.HasSuffix(mt, "+json"):
		ev.IsAsset = false
	}
}

// signInPage matches the paths of pages with a form to sign in, and wentWrong the
// words in an address that say so.
var (
	signInPage = regexp.MustCompile(`(?i)(^|[^a-z])(log[-_]?[io]n|sign[-_]?[io]n|session/new|auth|connexion|anmeld[a-z]*|acceso|ingresar|entrar|accedi|inloggen)([^a-z]|$)`)
	wentWrong  = regexp.MustCompile(`(?i)(^|[^a-z])(err|error|errors|fail|failed|failure|invalid|incorrect|wrong|denied|unauthori[sz]ed|badlogin)([^a-z]|$)`)
)

// moodleTest matches what Moodle adds to the address of its page to sign in when
// somebody has got in: it looks whether their cookie comes back.
var moodleTest = regexp.MustCompile(`^testsession=\d+$`)

// leadsBack reports whether an address is that of the form that was sent, of a
// page to sign in, of where the client says it came from, which is up to it, or
// says that something went wrong.
func (ev *Event) leadsBack(location string) bool {
	u, err := url.Parse(location[:min(len(location), maxPathText)])
	if location == "" {
		return false
	}
	if err != nil {
		return maphash.String(basicSeed, location[:min(len(location), maxPathText)]) == ev.cameFrom
	}
	if u.Path == "" && u.Host == "" { // ?error=1
		return true
	}
	path, _ := NormalisePath(u.EscapedPath())
	if path == ev.Path && page(u) != ev.cameFrom && strings.HasSuffix(path, "/login/index.php") && moodleTest.MatchString(u.RawQuery) {
		return false
	}
	// Whoever signs in for another site is sent there, often to /auth/callback.
	elsewhere := u.Host != "" && ev.Host != "" && !strings.EqualFold(u.Hostname(), hostname(ev.Host))
	return path == ev.Path || page(u) == ev.cameFrom || !elsewhere && signInPage.MatchString(path) || wentWrong.MatchString(path) || wentWrong.MatchString(u.RawQuery)
}

func hostname(host string) string { return (&url.URL{Host: host}).Hostname() }

// loaded reports an asset that is there. A page loads hundreds of scripts and
// pictures at once, and that is no sign of anything.
func (ev *Event) loaded() bool {
	return ev.IsAsset && !ev.Decoy && !ev.ByBindii && (ev.Status >= 200 && ev.Status < 300 || ev.Status == 304)
}

// HostName returns what stands for the client where it is counted by address: see
// identity.HostName. What pages of other sites make a browser send is counted
// apart from what its user does.
func (ev *Event) HostName() string {
	switch {
	case !ev.Client.IP.IsValid():
		return ""
	case ev.Apart:
		return ev.Client.IP.Unmap().String()
	case ev.Client.Embedded:
		return identity.HostName(ev.Client.IP) + "|" + identity.Embedded
	}
	return identity.HostName(ev.Client.IP)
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
	codeFields = []string{"pin", "otp", "pass", "pw", "cvv", "cvc"}
)

// maxSignInText is how much of a request is searched for such a field. Forms
// to sign in are short.
const maxSignInText = 4 << 10

// hasPasswordField reports whether a query, a form, JSON, XML or GraphQL has a
// field for a password or a code. The words alone may be in any text.
func hasPasswordField(text string) bool {
	return passwordFieldAt(text[:min(len(text), maxSignInText)]) >= 0
}

// passwordFieldAt returns where the name of such a field ends, or -1.
func passwordFieldAt(written string) int {
	if i := fieldAt(written, passwordFields, false); i >= 0 {
		return i
	}
	return fieldAt(written, codeFields, true)
}

// fieldAt returns where the first field ends whose name has one of these in it,
// or -1. See isFieldName for codes.
func fieldAt(written string, names []string, code bool) int {
	text := lowerASCII(written)
	for _, name := range names {
		for from := 0; ; {
			i := strings.Index(text[from:], name)
			if i < 0 {
				break
			}
			from += i + len(name)
			if isFieldName(text, written, from-len(name), from, code) {
				return from
			}
		}
	}
	return -1
}

// lowerASCII leaves every byte in its place.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c | 0x20
		}
	}
	return string(b)
}

// isFieldName reports whether text[from:to] is part of the name of a field. A
// code has to be a word of the name: user_pin, userPin and totp, but not
// pinned. written is the text before it was put in lower case.
func isFieldName(text, written string, from, to int, code bool) bool {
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
		capital := func(i int) bool {
			return i > 0 && i < len(written) && written[i] != text[i] && written[i-1] == text[i-1]
		}
		if before != "" && isLetter(before[len(before)-1]) && !capital(start+len(before)) || after != "" && isLetter(after[0]) && !capital(end-len(after)) {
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
	first, other := readings(body, ev.fullType)
	body = both(first, other)
	ev.bodyBytes, ev.searched = len(body), false
	ev.Path, ev.IDValue = NormalisePath(rawPath)
	ev.RawPath = rawPath[:min(len(rawPath), MaxRawPath)]
	ev.IsAsset = IsAssetPath(ev.Path)
	q := sampleQuery(rawQuery)
	ev.QueryKeys = QueryKeys(q)
	ev.passwordInURL = hasPasswordField(plainLetters(q))
	ev.passwordField = ev.passwordInURL || hasPasswordField(plainLetters(string(body[:min(len(body), maxSignInText)]))) ||
		len(body) > maxSignInText && hasPasswordField(plainLetters(string(body[max(maxSignInText, len(body)-maxTail):])))
	ev.queryKey = 0
	for pair := range strings.SplitSeq(q, "&") {
		if name, value, _ := strings.Cut(pair, "="); isKeyName(name) {
			ev.queryKey += keyHash(value)
		}
	}
	object := newObjectID(ev.Path, ev.RawPath)
	ev.PayloadSig, ev.PayloadHash, ev.credentials = payload(ev.Path, pathParams(rawPath), rawQuery, body, ev.basic, ev.ContentType, ev.boundary, &object)
	if ev.unreadable && ev.isForm() && hidesNames(body, ev.fullType) {
		h := hash32(string(body))
		ev.credentials = credentials{all: uint64(h), password: h, users: [maxUsers]uint32{1}}
		ev.passwordField = true
	}
	ev.Object = object.sum()
	ev.numbers = numbers(ev.RawPath, rawQuery, body, ev.ContentType) ^ ev.tricks
	ev.PayloadHash ^= ev.tricks
	if code := codeInPath(ev.RawPath); code != "" {
		ev.credentials.all ^= maphash.String(basicSeed, code)
		ev.PayloadHash ^= ev.credentials.all
	}
	ev.Credentials = ev.basic != 0 || ev.passwordField
	ev.EncodingInURL = EncodingIndicators(ev.RawPath, q, nil)
	if len(q) < len(rawQuery) {
		// The sample cuts parameters short; read the start in full too.
		ev.EncodingInURL |= EncodingIndicators("", rawQuery, nil)
	}
	ev.Encoding = ev.EncodingInURL | EncodingIndicators("", "", first)
	ev.SetStatus(ev.Status)
}

// signIn matches the paths where a 401 judges what was sent, whatever that
// was.
var signIn = regexp.MustCompile(`(?i)(login|logon|(^|[^a-z])(log[-_][io]n|sign[-_]?[io]n|t?otp|[2m]fa|sso)|auth($|[^o]|ori[sz])|security_check|session|token|passw|connexion|anmeld|acceso|ingres|entrar|accedi|inlogg)`)

// Rejected reports that the application turned the request down for what it
// asked, so that a client can learn from the answer. It cannot when its
// session has expired (401, unless it sent a password or people sign in there),
// when it was too slow, too large or too fast (408, 413, 429), when a gateway answers because
// the application is down (from 502), when the same request worked before or fails
// for others as well, or when Bindii answered.
func (ev *Event) Rejected() bool {
	switch {
	case ev.ByBindii || ev.Broken || ev.Status < 400 || ev.Status >= 502 || ev.Status == 408 || ev.Status == 413 || ev.Status == 429:
		return false
	case ev.Status == 401:
		return ev.Credentials || ev.guess() != 0 || signIn.MatchString(ev.Path)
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
	case isBase64(seg) && hasMixedClasses(seg), isJWT(seg):
		return "{b64}"
	}
	return ""
}

// isJWT reports a token with claims in it. Nobody can write one that an
// application takes, and everybody has another one.
func isJWT(s string) bool {
	if !strings.HasPrefix(s, "eyJ") || strings.Count(s, ".") < 2 {
		return false
	}
	for i := range len(s) {
		if !isAlnum(s[i]) && strings.IndexByte(".-_=", s[i]) < 0 {
			return false
		}
	}
	return true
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
// as in "/objects/3f/2b9c...", which belong to it. The packages that build tools
// ask a repository for become "{package}". It also returns the value of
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
	segs = hidePackage(segs)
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

// FNV-1a, inlined so hashing a token does not allocate.
const (
	fnvOffset uint64 = 14695981039346656037
	fnvPrime  uint64 = 1099511628211
)

func fnvByte(h uint64, c byte) uint64 { return (h ^ uint64(c)) * fnvPrime }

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
	mt := strings.TrimSpace(ct[:min(len(ct), 256)])
	if i := strings.IndexAny(mt, ";, \t"); i >= 0 { // some parsers take the first word as well
		mt = mt[:i]
	}
	mt = strings.ToLower(mt)
	if len(mt) > 64 {
		mt = mt[:64]
	}
	return mt
}

// AcceptsHTML reports whether an Accept header asks for HTML.
func AcceptsHTML(accept string) bool { return strings.Contains(accept, "text/html") }
