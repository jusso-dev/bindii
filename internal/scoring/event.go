// Package scoring implements Bindii's stateful behavioural scoring engine:
// a bounded, sharded state store keyed by several client identities at
// once, and detectors that score how a client behaves across requests.
package scoring

import (
	"hash/fnv"
	"math/bits"
	"net/url"
	"regexp"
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
)

// Event describes one completed request. It is emitted after the response
// and consumed by the state store, detectors and (later) the scenario
// engine.
type Event struct {
	Time        time.Time
	Client      identity.Client
	Method      string
	Host        string
	Path        string   // normalised: ids replaced with placeholders
	RawPath     string   // truncated to MaxRawPath bytes
	QueryKeys   []string // sorted query parameter names, at most MaxQueryKeys
	Status      int
	RespBytes   int64
	ReqBodyHash uint64 // FNV-1a of the inspected body prefix, 0 when none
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

	// Derived attributes used by detectors.
	Encoding    EncodingFlags // encoding indicators seen in path, query and body
	ContentType string        // request Content-Type media type, lower-case
	IDValue     int64         // last numeric path segment, 0 when none
	IsAsset     bool          // static asset by extension
	AcceptsHTML bool          // Accept header prefers text/html
	BrowserLike bool          // user agent looks like a browser
}

// EncodingFlags are indicators of payload encoding and evasion techniques.
type EncodingFlags uint16

// Encoding indicators.
const (
	EncPercent    EncodingFlags = 1 << iota // %xx escapes
	EncDouble                               // %25xx double encoding
	EncUnicode                              // %uXXXX or \uXXXX escapes
	EncCaseToggle                           // aLtErNaTiNg case within a word
	EncComment                              // /**/ or -- comment insertion
	EncTraversal                            // ../ ..;/ %2e%2e and similar
	EncNullByte                             // %00
	EncHTMLEntity                           // &#x..; or &lt;
	EncBase64Blob                           // long base64-like values
)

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

var (
	reUUID  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reHex   = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reB64   = regexp.MustCompile(`^[A-Za-z0-9_\-+/]{24,}={0,2}$`)
	reInt   = regexp.MustCompile(`^[0-9]+$`)
	reHTMLE = regexp.MustCompile(`&#[xX]?[0-9a-fA-F]+;|&(lt|gt|quot|amp|apos);`)
)

// classify returns the placeholder for an id-like segment, or "".
func classify(seg string) string {
	switch {
	case seg == "":
		return ""
	case reInt.MatchString(seg):
		return "{int}"
	case len(seg) == 36 && reUUID.MatchString(seg):
		return "{uuid}"
	case reHex.MatchString(seg):
		return "{hex}"
	case reB64.MatchString(seg) && hasMixedClasses(seg):
		return "{b64}"
	}
	return ""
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

// NormalisePath replaces numeric, UUID, long hex and base64-like segments
// with placeholders, so "/users/123" and "/users/456" both become
// "/users/{int}". It also returns the value of the last numeric segment.
// The input is truncated to MaxRawPath bytes and at most 32 segments are
// kept.
func NormalisePath(p string) (string, int64) {
	if len(p) > MaxRawPath {
		p = p[:MaxRawPath]
	}
	if p == "" {
		return "/", 0
	}
	segs := strings.Split(p, "/")
	if len(segs) > 33 {
		segs = segs[:33]
	}
	var id int64
	for i, s := range segs {
		if ph := classify(s); ph != "" {
			if ph == "{int}" {
				if v, err := strconv.ParseInt(s, 10, 64); err == nil {
					id = v
				}
			}
			segs[i] = ph
		}
	}
	out := strings.Join(segs, "/")
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	return out, id
}

// QueryKeys returns the sorted, de-duplicated parameter names of a raw
// query string, at most MaxQueryKeys, each truncated.
func QueryKeys(rawQuery string) []string {
	if rawQuery == "" {
		return nil
	}
	seen := map[string]bool{}
	var keys []string
	for _, part := range strings.Split(rawQuery, "&") {
		if len(keys) >= MaxQueryKeys {
			break
		}
		k, _, _ := strings.Cut(part, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		if k == "" || seen[k] {
			continue
		}
		if len(k) > maxTokenLen {
			k = k[:maxTokenLen]
		}
		seen[k] = true
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// EncodingIndicators inspects raw (undecoded) request text for encoding
// and evasion indicators.
func EncodingIndicators(raw string) EncodingFlags {
	if len(raw) > 8<<10 {
		raw = raw[:8<<10]
	}
	var f EncodingFlags
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "%") && hasPercentEscape(lower) {
		f |= EncPercent
	}
	if strings.Contains(lower, "%25") {
		f |= EncDouble
	}
	if strings.Contains(lower, "%u") && hasUnicodePercent(lower) || strings.Contains(lower, `\u00`) {
		f |= EncUnicode
	}
	if strings.Contains(lower, "/**/") || strings.Contains(lower, "--") || strings.Contains(lower, "%2f%2a") {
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
	if reHTMLE.MatchString(raw) {
		f |= EncHTMLEntity
	}
	if hasCaseToggle(raw) {
		f |= EncCaseToggle
	}
	for _, tok := range tokens(raw) {
		if len(tok) >= 40 && reB64.MatchString(tok) && hasMixedClasses(tok) {
			f |= EncBase64Blob
			break
		}
	}
	return f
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
// filter-evasion mutation: at least three upper-case and three lower-case
// letters and no run of more than two letters of the same case.
// camelCase identifiers such as "getUserById" have longer runs.
func hasCaseToggle(s string) bool {
	word, upper, lower, run, maxRun := 0, 0, 0, 0, 0
	prevUpper := false
	check := func() bool {
		return word >= 5 && upper >= 3 && lower >= 2 && maxRun <= 2
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isU, isL := c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z'
		if !isU && !isL {
			if check() {
				return true
			}
			word, upper, lower, run, maxRun = 0, 0, 0, 0, 0
			continue
		}
		if word > 0 && isU == prevUpper {
			run++
		} else {
			run = 1
		}
		maxRun = max(maxRun, run)
		if isU {
			upper++
		} else {
			lower++
		}
		prevUpper = isU
		word++
	}
	return check()
}

// tokens splits text into bounded tokens on common delimiters.
func tokens(s string) []string {
	out := make([]string, 0, 16)
	start := -1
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
				t := s[start:i]
				if len(t) > maxTokenLen {
					t = t[:maxTokenLen]
				}
				out = append(out, t)
				if len(out) >= maxTokens {
					return out
				}
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	return out
}

// normToken replaces id-like values so cache busters, timestamps and
// object ids do not change the payload signature.
func normToken(t string) string {
	if ph := classify(t); ph != "" {
		return ph
	}
	return strings.ToLower(t)
}

// PayloadSignature is a 64-bit simhash over the normalised tokens of the
// path, query and body prefix. Requests that differ only in id-like values
// share a signature; structural or payload mutations move it. Hamming
// distance measures how different two payloads are.
func PayloadSignature(normPath, rawQuery string, body []byte) uint64 {
	var v [64]int
	add := func(tok string, weight int) {
		h := fnv.New64a()
		_, _ = h.Write([]byte(tok))
		x := h.Sum64()
		for i := 0; i < 64; i++ {
			if x&(1<<uint(i)) != 0 {
				v[i] += weight
			} else {
				v[i] -= weight
			}
		}
	}
	add("p:"+normPath, 2)
	q := rawQuery
	if dq, err := url.QueryUnescape(q); err == nil {
		q = dq
	}
	for _, t := range tokens(q) {
		add("q:"+normToken(t), 1)
	}
	if len(body) > 0 {
		b := body
		if len(b) > 4096 {
			b = b[:4096]
		}
		for _, t := range tokens(string(b)) {
			add("b:"+normToken(t), 1)
		}
	}
	var sig uint64
	for i := 0; i < 64; i++ {
		if v[i] > 0 {
			sig |= 1 << uint(i)
		}
	}
	return sig
}

// PayloadHash is an exact hash of the normalised path, query tokens and
// body tokens. Id-like values are normalised as in PayloadSignature, so
// cache busters do not count as new payloads, but any other change does.
func PayloadHash(normPath, rawQuery string, body []byte) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(normPath))
	q := rawQuery
	if dq, err := url.QueryUnescape(q); err == nil {
		q = dq
	}
	for _, t := range tokens(q) {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(normToken(t)))
	}
	if len(body) > 0 {
		b := body
		if len(b) > 4096 {
			b = b[:4096]
		}
		_, _ = h.Write([]byte{1})
		for _, t := range tokens(string(b)) {
			_, _ = h.Write([]byte{0})
			_, _ = h.Write([]byte(normToken(t)))
		}
	}
	return h.Sum64()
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
	mt, _, _ := strings.Cut(ct, ";")
	mt = strings.ToLower(strings.TrimSpace(mt))
	if len(mt) > 64 {
		mt = mt[:64]
	}
	return mt
}

// AcceptsHTML reports whether an Accept header asks for HTML.
func AcceptsHTML(accept string) bool { return strings.Contains(accept, "text/html") }

// HashBytes hashes b with FNV-1a, returning 0 for an empty slice.
func HashBytes(b []byte) uint64 {
	if len(b) == 0 {
		return 0
	}
	h := fnv.New64a()
	_, _ = h.Write(b)
	return h.Sum64()
}
