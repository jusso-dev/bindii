package scoring

import (
	"hash/maphash"
	"net/http"
	"strings"
)

// maxHeaderText is how much of the header fields is read for HeaderTricks.
const maxHeaderText = 32 << 10

// notTricks are fields that have quotes and function calls for other reasons:
// addresses, names of files, and what programs tell about themselves. Passwords
// are looked at elsewhere.
var notTricks = map[string]bool{
	"Authorization": true, "Proxy-Authorization": true, "Referer": true, "Destination": true, "Content-Disposition": true, "Slug": true,
	"Baggage": true, "Tracestate": true, "X-File-Name": true, "X-Filename": true,
}

// HeaderTricks returns a hash of the header fields and cookies that may tell a
// database or a shell to do something, or 0 if there are none: 1' or sleep(5).
// Others do not count, because cookies are new all the time.
func HeaderTricks(header http.Header) (sum uint64) {
	left := maxHeaderText
	for name, values := range header {
		if notTricks[name] {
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

// isTrick reports a quote, a function call or a template in a value. A word in
// parentheses is none: every browser has one in its name, and some cookies have
// a time zone.
func isTrick(s string) bool {
	if strings.IndexByte(s, '\'') >= 0 || strings.Contains(s, "%27") || strings.Contains(s, "${") || strings.Contains(s, "{{") {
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
