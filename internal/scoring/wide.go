package scoring

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Text returns the text of a request body in UTF-8. JSON and XML readers take
// UTF-16 and UTF-32 as well, whatever the content type says, and tell them by the
// first bytes (RFC 4627): both formats begin with two ASCII characters. For
// everything here that reads words, such a body would be one letter after
// another, and one like the next. Some servers also read a body in whatever
// character set the content type names, even those of mainframes. Anything else is
// returned as it is.
//
// The first bytes are up to the client. A form is read as it is, whatever it
// begins with: \xff\xfe&user=cook&password=kettle has a field with a strange name.
// So where the body could be plain text as well, it is read both ways.
func Text(body []byte, contentType string) []byte { return both(readings(body, contentType)) }

func both(first, other []byte) []byte {
	if other == nil {
		return first
	}
	return append(append(slices.Clone(first), '\n'), other...)
}

// readings returns what a body most likely says, and what else it may.
func readings(body []byte, contentType string) (first, other []byte) {
	whole := body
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
		return fromMainframe(body, contentType), nil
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
	out = append(out, body...) // what is left is no character
	switch mt := MediaType(contentType); {
	case mt == "application/x-www-form-urlencoded" || mt == "multipart/form-data":
		return whole, out
	case hasWord(whole):
		return out, whole
	}
	return out, nil
}

// hasWord reports twelve letters, digits or the like in a row, less than any JSON
// with a password has. In UTF-16 there is a zero between them, except in Chinese,
// where there are a few in a row now and then.
func hasWord(b []byte) bool {
	n := 0
	for _, c := range b {
		if n++; c <= ' ' || c >= 0x7f {
			n = 0
		}
		if n == 12 {
			return true
		}
	}
	return false
}

// asciiIn reports a character that is ASCII, and no control character but the
// white space that text may begin with.
func asciiIn(c uint32) bool { return c >= ' ' && c < 0x7f || c == '\t' || c == '\n' || c == '\r' }

// fromMainframe reads a body in one of the EBCDIC character sets. Letters, digits
// and most of the punctuation are at the same places in all of them. In a form
// they are escaped: see Event.unreadable.
func fromMainframe(body []byte, contentType string) []byte {
	if readable(contentType) || strings.Contains(lowerASCII(contentType), "utf") || strings.HasSuffix(MediaType(contentType), "form-urlencoded") {
		return body
	}
	// Most servers do not care about the character set, so it is what the body looks
	// like that counts. In EBCDIC, letters and digits have the highest bit, and JSON
	// and XML begin with something else than in ASCII.
	text := bytes.TrimLeft(body, "\ufeff \t\r\n")
	if len(text) == 0 || strings.IndexByte("{[\"<-/", text[0]) >= 0 || !slices.ContainsFunc(body, func(c byte) bool { return c >= 0x80 }) {
		return body
	}
	out := make([]byte, 0, 2*len(body)+len(body)/8)
	for _, c := range body {
		out = utf8.AppendRune(out, rune(ebcdic[c]))
	}
	if text[0] >= ' ' && text[0] < 0x7f { // it could be either
		out = append(append(out, '\n'), body...)
	}
	return out
}

// ebcdic has the character of each byte in IBM037, in ISO 8859-1.
const ebcdic = "" +
	"\x00\x01\x02\x03\x9c\x09\x86\x7f\x97\x8d\x8e\x0b\x0c\x0d\x0e\x0f" +
	"\x10\x11\x12\x13\x9d\x85\x08\x87\x18\x19\x92\x8f\x1c\x1d\x1e\x1f" +
	"\x80\x81\x82\x83\x84\x0a\x17\x1b\x88\x89\x8a\x8b\x8c\x05\x06\x07" +
	"\x90\x91\x16\x93\x94\x95\x96\x04\x98\x99\x9a\x9b\x14\x15\x9e\x1a" +
	" \xa0\xe2\xe4\xe0\xe1\xe3\xe5\xe7\xf1\xa2.<(+|" +
	"&\xe9\xea\xeb\xe8\xed\xee\xef\xec\xdf!$*);\xac" +
	"-/\xc2\xc4\xc0\xc1\xc3\xc5\xc7\xd1\xa6,%_>?" +
	"\xf8\xc9\xca\xcb\xc8\xcd\xce\xcf\xcc`:#@'=\x22" +
	"\xd8abcdefghi\xab\xbb\xf0\xfd\xfe\xb1" +
	"\xb0jklmnopqr\xaa\xba\xe6\xb8\xc6\xa4" +
	"\xb5~stuvwxyz\xa1\xbf\xd0\xdd\xde\xae" +
	"^\xa3\xa5\xb7\xa9\xa7\xb6\xbc\xbd\xbe[]\xaf\xa8\xb4\xd7" +
	"{ABCDEFGHI\xad\xf4\xf6\xf2\xf3\xf5" +
	"}JKLMNOPQR\xb9\xfb\xfc\xf9\xfa\xff" +
	"\x5c\xf7STUVWXYZ\xb2\xd4\xd6\xd2\xd3\xd5" +
	"0123456789\xb3\xdb\xdc\xd9\xda\x9f"
