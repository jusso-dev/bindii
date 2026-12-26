package scoring

import (
	"hash/maphash"
	"net/url"
	"regexp"
	"strconv"
	"strings"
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
func Shape(seed maphash.Seed, method, path, rawQuery, body, kind string, form bool) uint64 {
	var h maphash.Hash
	h.SetSeed(seed)
	_, _ = h.WriteString(method)
	_ = h.WriteByte(0)
	_, _ = h.WriteString(kind)
	_ = h.WriteByte(0)
	shapeValue(&h, path, keyInPath.ReplaceAllString(path, ""))
	_ = h.WriteByte(0)
	shapeForm(&h, rawQuery)
	_ = h.WriteByte(0)
	if form {
		shapeForm(&h, body)
	} else {
		shapeBody(&h, body)
	}
	return h.Sum64()
}

// keyInPath matches the key of an entity as OData has it: /Orders(7).
var keyInPath = regexp.MustCompile(`\((?:[0-9]+|'[A-Za-z0-9 _-]*')\)`)

// shapeBody hashes a body value by value, the strings of JSON and the texts of
// XML, and any other all at once.
func shapeBody(h *maphash.Hash, s string) {
	text := strings.TrimLeft(s, " \t\r\n")
	switch {
	case text == "":
	case isJSON(text):
		eachString(s, func(part string) { shapeValue(h, part, part) })
		return
	case text[0] == '<' && !strings.Contains(s, "<![CDATA["): // where a text may have one, too
		for part := range strings.SplitAfterSeq(s, "<") {
			shapeValue(h, part, part)
		}
		return
	}
	shapeValue(h, s, s)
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

// shapeValue hashes a value as it is if part, which is most of it, may tell a
// program to calculate something, and else like any text.
func shapeValue(h *maphash.Hash, s, part string) {
	if mayCalculate(part) {
		_ = h.WriteByte(7)
		shapeLiteral(h, s)
		return
	}
	shapeText(h, s)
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

// shapeForm hashes names and values that are escaped. What separates them is
// kept apart from the same characters inside them.
func shapeForm(h *maphash.Hash, raw string) {
	for pair := range strings.SplitSeq(raw, "&") {
		for part := range strings.SplitSeq(pair, "=") {
			if s, err := url.QueryUnescape(part); err == nil {
				part = s
			} else {
				_ = h.WriteByte(6) // as it is
			}
			shapeValue(h, part, part)
			_ = h.WriteByte(1)
		}
		_ = h.WriteByte(2)
	}
}

// shapeText hashes text with the numbers and ids in it replaced by a byte less
// than 8. Such a byte in the text itself gets another one in front.
func shapeText(h *maphash.Hash, s string) {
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
			shapeLiteral(h, s[start:end])
			i = end
		} else {
			shapeWord(h, w)
		}
		if i < len(s) {
			shapeLiteral(h, s[i:i+1])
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

func shapeLiteral(h *maphash.Hash, s string) {
	for i := range len(s) {
		if s[i] < 8 {
			_ = h.WriteByte(5)
		}
		_ = h.WriteByte(s[i])
	}
}

func shapeWord(h *maphash.Hash, w string) {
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
