package scoring

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

// wide encodes text in UTF-16 or UTF-32.
func wide(s string, bits int, order binary.AppendByteOrder, mark bool) (b []byte) {
	if mark {
		s = "\ufeff" + s
	}
	if bits == 32 {
		for _, r := range s {
			b = order.AppendUint32(b, uint32(r)) // #nosec G115 -- a character
		}
		return b
	}
	for _, u := range utf16.Encode([]rune(s)) {
		b = order.AppendUint16(b, u)
	}
	return b
}

// JSON readers take UTF-16 and UTF-32 for what they are by how a body begins.
// In them, all text would look the same to us, letter by letter.
func TestWideText(t *testing.T) {
	for _, s := range []string{`{"user":"cook","password":"kettle"}`, `["x"]`, " {}", `<?xml version="1.0"?>`, `{"q":"Fr\u00fchstück 早餐 🫖"}`} {
		for _, bits := range []int{16, 32} {
			for _, order := range []binary.AppendByteOrder{binary.LittleEndian, binary.BigEndian} {
				for _, mark := range []bool{false, true} {
					if got := string(Text(wide(s, bits, order, mark))); got != s {
						t.Errorf("%q in UTF-%d, %v, mark %t: %q", s, bits, order, mark, got)
					}
				}
			}
		}
	}
	// Half a character at the end, where the body was cut.
	if got := string(Text(wide("kettle", 16, binary.LittleEndian, false)[:11])); got != "kettl" {
		t.Errorf("cut: %q", got)
	}
	for _, b := range []string{"", "k", "ke", "kettle", "\x00", "k\x00", "\x00\x00\x00\x18ftypheic", "RIFF\x24\x08\x00\x00WAVE", "\x01\x00\x02\x00\x03\x00\x04\x00", "\xff\xfe", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "\xff\xd8\xff\xe0\x00\x10JFIF"} {
		if got := Text([]byte(b)); len(got) > 0 && !bytes.Equal(got, []byte(b)) {
			t.Errorf("%q became %q", b, got)
		}
	}
}

// Whoever tries things out in UTF-16 is no better off than others.
func TestWideRequests(t *testing.T) {
	send := func(body string) *Event {
		ev := req(client("203.0.113.9", "x"), "POST", "/api/items", "", "", 422)
		ev.ContentType = "application/json"
		ev.SetText("/api/items", "", wide(body, 16, binary.LittleEndian, false))
		return &ev
	}
	a, b := send(`{"user":"cook","password":"kettle"}`), send(`{"user":"cook","password":"teapot"}`)
	if !a.Credentials || a.Guess() == 0 || a.Guess() == b.Guess() {
		t.Errorf("two passwords: %t, %d and %d", a.Credentials, a.Guess(), b.Guess())
	}
	if c := send(`{"q":"kettle and teapot"}`).PayloadID().Change(send(`{"q":"sugar or spoon"}`).PayloadID()); c != Different {
		t.Errorf("two questions: %v", c)
	}
}
