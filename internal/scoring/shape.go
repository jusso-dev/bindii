package scoring

import (
	"hash/maphash"
	"net/url"
	"strings"
)

// Shape hashes a request with everything that is in it, except which numbers
// and ids: two visitors who open the same page send the same shape. Unlike the
// payload hash of an event, which tells whether a client tries something else,
// it is as strict as can be. A quote more is another shape, and so is a value
// that looks like base64, which can hold anything.
func Shape(seed maphash.Seed, method, path, rawQuery, body string, form bool) uint64 {
	var h maphash.Hash
	h.SetSeed(seed)
	_, _ = h.WriteString(method)
	_ = h.WriteByte(0)
	shapeText(&h, path)
	_ = h.WriteByte(0)
	shapeForm(&h, rawQuery)
	_ = h.WriteByte(0)
	if form {
		shapeForm(&h, body)
	} else {
		shapeText(&h, body)
	}
	return h.Sum64()
}

// shapeForm hashes names and values that are escaped. What separates them is
// kept apart from the same characters inside them.
func shapeForm(h *maphash.Hash, raw string) {
	for pair := range strings.SplitSeq(raw, "&") {
		for part := range strings.SplitSeq(pair, "=") {
			if s, err := url.QueryUnescape(part); err == nil {
				part = s
			}
			shapeText(h, part)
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
		shapeWord(h, s[start:i])
		if i < len(s) {
			if s[i] < 8 {
				_ = h.WriteByte(5)
			}
			_ = h.WriteByte(s[i])
		}
		start = i + 1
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
