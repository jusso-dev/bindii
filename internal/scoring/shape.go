package scoring

import (
	"hash/maphash"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Likeness is how much two requests have to have in common for the same shape.
type Likeness uint8

const (
	// ShapeUsual is what Shape describes.
	ShapeUsual Likeness = iota
	// ShapeWords leaves out all numbers, also those to calculate with. Without
	// any of the latter it is the same as ShapeUsual.
	ShapeWords
	// ShapeExact leaves out times, and what only numbers requests.
	ShapeExact
)

// Shape hashes a request with everything that is in it, except which numbers
// and ids: two visitors who open the same page send the same shape. Unlike the
// payload hash of an event, which tells whether a client tries something else,
// it is as strict as can be. A quote more is another shape, and so is a value
// that looks like base64, which can hold anything, or another address: numbers
// count in a URL and in an IP address, or one that worked would stand for a
// whole network. So they do next to what a database or a shell may calculate
// with: whoever reads a password letter by letter asks the same question again
// and again, each time with other numbers, and only some of them fail. kind is
// what else has to be the same.
func Shape(seed maphash.Seed, like Likeness, method, path, rawQuery, body, kind string, form bool) uint64 {
	h := shaper{like: like}
	h.SetSeed(seed)
	if like == ShapeExact {
		_ = h.WriteByte(1)
	}
	_, _ = h.WriteString(method)
	_ = h.WriteByte(0)
	_, _ = h.WriteString(kind)
	_ = h.WriteByte(0)
	h.value(path, keyInPath.ReplaceAllString(path, ""))
	_ = h.WriteByte(0)
	h.form(rawQuery)
	_ = h.WriteByte(0)
	if form {
		h.form(body)
	} else {
		h.body(body)
	}
	return h.Sum64()
}

type shaper struct {
	maphash.Hash
	like Likeness
}

// keyInPath matches the key of an entity as OData has it: /Orders(7).
var keyInPath = regexp.MustCompile(`\((?:[0-9]+|'[A-Za-z0-9 _-]*')\)`)

// body hashes a body value by value, the strings of JSON and the texts of
// XML, and any other all at once.
func (h *shaper) body(s string) {
	text := strings.TrimLeft(s, " \t\r\n")
	switch {
	case text == "" || h.like == ShapeExact:
	case isJSON(text):
		eachString(s, func(part string) { h.value(part, part) })
		return
	case text[0] == '<' && !strings.Contains(s, "<![CDATA["): // where a text may have one, too
		for part := range strings.SplitAfterSeq(s, "<") {
			h.value(part, part)
		}
		return
	}
	h.value(s, s)
}

func isJSON(text string) bool {
	return text != "" && (text[0] == '{' || text[0] == '[' || text[0] == '"')
}

// eachString calls f for each string in JSON, and for what is between them.
func eachString(s string, f func(string)) {
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++ // so is what comes after it
		case '"':
			f(s[start : i+1])
			start = i + 1
		}
	}
	f(s[start:])
}

// value hashes a value as it is if part, which is most of it, may tell a
// program to calculate something, and else like any text.
func (h *shaper) value(s, part string) {
	switch {
	case h.like == ShapeExact:
		h.exact(s)
	case h.like == ShapeUsual && mayCalculate(part):
		_ = h.WriteByte(7)
		h.literal(s)
	default:
		h.text(s)
	}
}

// exact hashes a value as it is, apart from times and from what only numbers
// requests. A page may ask for the last hour again, but no visitor for page
// 99999999999999999999.
func (h *shaper) exact(s string) {
	last, clock := "", false
	end := eachToken(s, func(w word) bool {
		h.literal(w.before)
		clock = clock && (w.before == ":" || w.before == "T" || w.before == " ") && len(w.text) >= 2 && w.text[:2] < "60" || isDate(w.text)
		switch {
		case clock, w.value() && numbersRequests[lowerASCII(last)]:
			_ = h.WriteByte(3)
		case isInt(w.text) && w.text[0] == '1' && (len(w.text) == 10 || len(w.text) == 13 || len(w.text) == 16 || len(w.text) == 19):
			_ = h.WriteByte(3)
		default:
			h.literal(w.text)
		}
		last = w.text
		return true
	})
	h.literal(s[end:])
}

// isDate reports a day that there is, maybe with the hour after it: 2026-12-27,
// 2026-12-27T08.
func isDate(s string) bool {
	if len(s) < len(time.DateOnly) {
		return false
	}
	if _, err := time.Parse(time.DateOnly, s[:len(time.DateOnly)]); err != nil {
		return false
	}
	rest := s[len(time.DateOnly):]
	return rest == "" || len(rest) == 3 && rest[0] == 'T' && isInt(rest[1:]) && rest[1:] < "24"
}

// mayCalculate reports whether a text has what it takes for a function, a
// comment, or to end a string or a statement, in a database or a shell.
func mayCalculate(s string) bool {
	const chars = "'(;`"
	if strings.ContainsAny(s, chars) || strings.Contains(s, "--") || strings.Contains(s, "/*") || strings.Contains(s, `\u00`) {
		return true
	}
	for i := strings.IndexByte(s, '%'); i >= 0 && i+2 < len(s); {
		if c, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil && (strings.IndexByte(chars, byte(c)) >= 0 || c == '%') {
			return true
		}
		n := strings.IndexByte(s[i+1:], '%')
		if n < 0 {
			break
		}
		i += 1 + n
	}
	return false
}

// form hashes names and values that are escaped. What separates them is
// kept apart from the same characters inside them.
func (h *shaper) form(raw string) {
	if h.like == ShapeExact {
		if s, err := url.QueryUnescape(raw); err == nil {
			raw = s
		}
		h.exact(raw)
		return
	}
	for pair := range strings.SplitSeq(raw, "&") {
		for part := range strings.SplitSeq(pair, "=") {
			if s, err := url.QueryUnescape(part); err == nil {
				part = s
			} else {
				_ = h.WriteByte(6) // as it is
			}
			h.value(part, part)
			_ = h.WriteByte(1)
		}
		_ = h.WriteByte(2)
	}
}

// text hashes text with the numbers and ids in it replaced by a byte less
// than 8. Such a byte in the text itself gets another one in front.
func (h *shaper) text(s string) {
	start := 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && (isAlnum(s[i]) || s[i] == '-' || s[i] == '_' || s[i] == '.' || s[i] == '+') {
			continue
		}
		if w := s[start:i]; isDotted(w) || i < len(s) && startsAddress(s[i:]) {
			// An address: as it is, to its end.
			end := start + len(w)
			for end < len(s) && !strings.ContainsRune(" \t\r\n\"'<>&", rune(s[end])) {
				end++
			}
			h.literal(s[start:end])
			i = end
		} else {
			h.word(w)
		}
		if i < len(s) {
			h.literal(s[i : i+1])
		}
		start = i + 1
	}
}

// startsAddress reports whether a URL goes on here after its scheme, also with
// escapes as in JSON or in another URL.
func startsAddress(s string) bool {
	return strings.HasPrefix(s, "://") || strings.HasPrefix(s, `:\/\/`) || len(s) >= 9 && strings.EqualFold(s[:9], "%3A%2F%2F")
}

// isDotted reports a number with more than one dot, such as an IPv4 address.
func isDotted(w string) bool {
	return w != "" && w[0] >= '0' && w[0] <= '9' && strings.Count(w, ".") > 1
}

func (h *shaper) literal(s string) {
	for i := range len(s) {
		if s[i] < 8 {
			_ = h.WriteByte(5)
		}
		_ = h.WriteByte(s[i])
	}
}

func (h *shaper) word(w string) {
	switch {
	case isUUID(w) || len(w) >= 16 && len(w) <= 64 && isHexRun(w) && !isInt(w):
		_ = h.WriteByte(4)
	case w != "" && (w[0] < 'A' || w[0] > 'z'): // a number, a date, a time: the digits do not count
		for i := range len(w) {
			if w[i] < '0' || w[i] > '9' {
				_ = h.WriteByte(w[i])
			} else if i == 0 || w[i-1] < '0' || w[i-1] > '9' {
				_ = h.WriteByte(3)
			}
		}
	default:
		_, _ = h.WriteString(w)
	}
}
