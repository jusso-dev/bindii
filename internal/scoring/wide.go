package scoring

import (
	"bytes"
	"encoding/binary"
	"unicode/utf16"
	"unicode/utf8"
)

// Text returns the text of a request body in UTF-8. JSON and XML readers take
// UTF-16 and UTF-32 as well, whatever the content type says, and tell them by the
// first bytes (RFC 4627): both formats begin with two ASCII characters. For
// everything here that reads words, such a body would be one letter after
// another, and one like the next. Anything else is returned as it is.
func Text(body []byte) []byte {
	order, size := binary.ByteOrder(binary.LittleEndian), 0
	switch {
	case bytes.HasPrefix(body, []byte{0xff, 0xfe, 0, 0}):
		size, body = 4, body[4:]
	case bytes.HasPrefix(body, []byte{0, 0, 0xfe, 0xff}):
		order, size, body = binary.BigEndian, 4, body[4:]
	case bytes.HasPrefix(body, []byte{0xff, 0xfe}):
		size, body = 2, body[2:]
	case bytes.HasPrefix(body, []byte{0xfe, 0xff}):
		order, size, body = binary.BigEndian, 2, body[2:]
	default:
		for _, o := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			if len(body) >= 8 && asciiIn(o.Uint32(body)) && asciiIn(o.Uint32(body[4:])) {
				order, size = o, 4
			} else if len(body) >= 4 && asciiIn(uint32(o.Uint16(body))) && asciiIn(uint32(o.Uint16(body[2:]))) {
				order, size = o, 2
			}
		}
	}
	if size == 0 {
		return body
	}
	out := make([]byte, 0, len(body)/size+8)
	for ; len(body) >= size; body = body[size:] {
		if size == 4 {
			out = utf8.AppendRune(out, rune(min(order.Uint32(body), utf8.MaxRune+1))) // #nosec G115 -- bounded
			continue
		}
		r := rune(order.Uint16(body))
		if utf16.IsSurrogate(r) && len(body) >= 4 {
			if pair := utf16.DecodeRune(r, rune(order.Uint16(body[2:]))); pair != utf8.RuneError {
				r, body = pair, body[2:]
			}
		}
		out = utf8.AppendRune(out, r)
	}
	return out
}

// asciiIn reports a character that is ASCII, and no control character but the
// white space that text may begin with.
func asciiIn(c uint32) bool { return c >= ' ' && c < 0x7f || c == '\t' || c == '\n' || c == '\r' }
