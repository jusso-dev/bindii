package scoring

import (
	"hash/maphash"
	"net/http"
	"regexp"
	"strings"
)

// maxHeaderText is how much of the header fields is read for HeaderTricks.
const maxHeaderText = 32 << 10

// notTricks are fields that have quotes and function calls for other reasons:
// addresses, names of files, and what programs tell about themselves. Passwords
// are looked at elsewhere.
var notTricks = map[string]bool{
	"Authorization": true, "Proxy-Authorization": true, "Referer": true, "Destination": true, "Content-Disposition": true, "Slug": true,
	"Baggage": true, "Tracestate": true, "X-File-Name": true, "X-Filename": true, "If-Match": true, "If-None-Match": true,
}

// HeaderTricks returns a hash of the header fields and cookies that may tell a
// database or a shell to do something, or 0 if there are none: 1' or sleep(5).
// Others do not count, because cookies are new all the time.
func HeaderTricks(header http.Header) (sum uint64) {
	left := maxHeaderText
	for name, values := range header {
		if notTricks[name] || strings.HasPrefix(name, "Sec-") { // which a browser fills in as it likes
			continue
		}
		for _, v := range values {
			if v = v[:min(len(v), left)]; v == "" || !isTrick(v) {
				left -= len(v)
				continue
			}
			left -= len(v)
			if name != "Cookie" {
				sum += maphash.String(basicSeed, name+"\x00"+v)
				continue
			}
			for c := range strings.SplitSeq(v, ";") {
				if isTrick(c) {
					sum += maphash.String(basicSeed, strings.TrimSpace(c))
				}
			}
		}
	}
	return sum // in any order, as a map has none
}

// afterQuote matches a quote and what may come after it in a query. A quote alone
// is in many cookies: {stamp:'ab==',necessary:true}.
var afterQuote = regexp.MustCompile(`(?i)(?:'|%27)(?:\s|\+|%20|%09|%0a|/\*.*?\*/)*(?:(?:x?or|and|union|order|having|r?like|between|waitfor|limit|group|is|in|div)(?:[^a-z0-9]|$)|\)|%29|--|#|%23|\|\||%7c%7c|;\s*[a-z]+\s|%3b)`)

// isTrick reports the end of a string in a query, a function call or a template
// in a value. A word in parentheses is none: every browser has one in its name,
// and some cookies have a time zone.
func isTrick(s string) bool {
	if strings.Contains(s, "${") || strings.Contains(s, "{{") {
		return true
	}
	if (strings.IndexByte(s, '\'') >= 0 || strings.Contains(s, "%27")) && afterQuote.MatchString(s) {
		return true
	}
	return calls(s, "(") || calls(s, "%28")
}

// calls reports whether a name comes right before an opening parenthesis.
func calls(s, open string) bool {
	for from := 0; ; {
		i := strings.Index(s[from:], open)
		if i < 0 {
			return false
		}
		i += from
		from = i + len(open)
		if i >= 2 && isWord(s[i-2:i]) && (i < 3 || s[i-3] != '%') {
			return true
		}
	}
}

// keyFields are header fields that hold a key and nothing else.
var keyFields = []string{"X-Api-Key", "Api-Key", "X-Apikey", "X-Auth-Token", "X-Access-Token", "Private-Token", "X-Token"}

// isKeyName reports whether a field of a query is for a key.
func isKeyName(name string) bool {
	switch lowerASCII(name) {
	case "api_key", "apikey", "api-key", "access_token", "auth_token", "private_token", "key", "token":
		return true
	}
	return false
}

// headerKey returns a hash of the key that a program identifies itself with, or
// 0. Other ways to sign a request are new each time.
func headerKey(header http.Header) uint64 {
	for _, name := range keyFields {
		if v := header.Get(name); v != "" {
			return keyHash(v)
		}
	}
	scheme, token, ok := strings.Cut(header.Get("Authorization"), " ")
	if !ok {
		return 0
	}
	switch lowerASCII(scheme) {
	case "bearer", "token", "apikey", "api-key", "key":
		return keyHash(strings.TrimPrefix(strings.TrimSpace(token), "token="))
	}
	return 0
}

// keyHash returns a hash of a key that somebody could have found or guessed, or
// 0. A token with claims in it (eyJ...) is neither. Those of a whole office
// expire over night.
func keyHash(key string) uint64 {
	if len(key) < 8 || len(key) > 512 || strings.HasPrefix(key, "eyJ") {
		return 0
	}
	return maphash.String(basicSeed, key) | 1
}
