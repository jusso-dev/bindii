package scoring

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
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
					if got := string(Text(wide(s, bits, order, mark), "application/json")); got != s {
						t.Errorf("%q in UTF-%d, %v, mark %t: %q", s, bits, order, mark, got)
					}
				}
			}
		}
	}
	// Half a character at the end, where the body was cut, stays what it is.
	if got := string(Text(wide("kettle", 16, binary.LittleEndian, false)[:11], "")); got != "kettle" {
		t.Errorf("cut: %q", got)
	}
	for _, b := range []string{"", "k", "ke", "kettle", "\x00", "k\x00", "\x00\x00\x00\x18ftypheic", "RIFF\x24\x08\x00\x00WAVE", "\x01\x00\x02\x00\x03\x00\x04\x00", "\xff\xfe", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "\xff\xd8\xff\xe0\x00\x10JFIF"} {
		if got := Text([]byte(b), ""); len(got) > 0 && !bytes.Equal(got, []byte(b)) {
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

// Spring reads JSON in the character set that the content type names, and there
// are some in which no letter is where it is in ASCII.
func TestTextOfMainframes(t *testing.T) {
	kettle := "\xc0\x7f\x97\x7f\x7a\x7f\x92\x85\xa3\xa3\x93\x85\x7d\x7f\xd0" // {"p":"kettle'"}
	for contentType, want := range map[string]string{
		"application/json; charset=ibm037": `{"p":"kettle'"}`, "application/json;charset=\"cp500\"": `{"p":"kettle'"}`, "text/xml; charset=ebcdic-cp-us": `{"p":"kettle'"}`,
		"application/json": kettle, "": kettle, "application/json; charset=utf-8": kettle, "application/json; charset=utf-16": kettle, "application/json; charset=latin1": kettle,
		asForm + "; charset=ibm037": kettle, // where it is escaped
	} {
		if got := string(Text([]byte(kettle), contentType)); got != want {
			t.Errorf("%s: %q", contentType, got)
		}
	}
	// Most servers do not care about the name, so it must not hide anything.
	for _, body := range []string{`{"p":"kettle"}`, "\n [1]", `"kettle"`, "<a/>", "--b\r\n", "/* tea */ {}", "\ufeff{}", "query { kettles }", "p: kettle", "42", ""} {
		for _, name := range []string{"ibm037", "undefined", "utf_8", "x"} {
			if got := string(Text([]byte(body), "application/json; charset="+name)); got != body {
				t.Errorf("%q, %s: %q", body, name, got)
			}
		}
	}
	// What can be read either way is read both ways.
	if got := string(Text([]byte("query { früh kettle }"), "text/plain; charset=ibm037")); !strings.Contains(got, "kettle") {
		t.Errorf("%q", got)
	}
	for i, c := range "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" {
		if n := strings.IndexByte(ebcdic, byte(c)); n < 0x81 || n > 0xf9 { // #nosec G115 -- ASCII
			t.Errorf("%d: %c is at %x", i, c, n)
		}
	}
	if len(ebcdic) != 256 {
		t.Errorf("%d characters", len(ebcdic))
	}
}

// Strangers choose the bytes and the character set.
// A form is one whatever it begins with, and so is JSON that somebody makes look
// like something else.
func TestStrangeBeginningsHideNothing(t *testing.T) {
	for _, first := range []string{"\x000\x00&", "0\x00&\x00", "\xff\xfe&", "\xfe\xff&", "\xff\xfe\x00\x00&", "\x00\x00\xfe\xff&", "a\x00\x00\x00&\x00\x00\x00&", "\x00\x00\x00a\x00\x00\x00&"} {
		seen := map[uint64]bool{}
		for _, password := range []string{"kettle", "teapot", "saucer"} {
			ev := &Event{Method: "POST", ContentType: asForm}
			ev.SetText("/enter", "", []byte(first+"log=cook&pwd="+password))
			ev.SetStatus(200)
			seen[ev.Guess()] = true
		}
		if len(seen) != 3 || seen[0] {
			t.Errorf("%q: %d of 3 passwords in a form", first, len(seen))
		}
		if got := string(Text([]byte(first+`{"q":"kettle"}`), "application/json")); !strings.Contains(got, `{"q":"kettle"}`) {
			t.Errorf("%q: JSON is read as %q", first, got)
		}
	}
}

func FuzzText(f *testing.F) {
	f.Add([]byte(`{"q":"kettle"}`), "application/json; charset=ibm037")
	f.Add(wide(`{"q":"\U0001fad6"}`, 16, binary.BigEndian, true), "application/json; charset=utf-16")
	f.Add(wide("<a/>", 32, binary.LittleEndian, false), "text/xml")
	f.Add([]byte("\x000\x00000\xd8"), "0")
	f.Fuzz(func(t *testing.T, body []byte, contentType string) {
		before := string(body)
		out := Text(body, contentType)
		if string(body) != before {
			t.Error("the body itself was changed")
		}
		if len(out) > 3*len(body)+8 {
			t.Errorf("%d bytes became %d", len(body), len(out))
		}
		read, _ := bytes.CutSuffix(out, append([]byte("\n"), body...)) // read both ways
		read, _ = bytes.CutPrefix(read, append(bytes.Clone(body), '\n'))
		for range 3 { // and what is left at the end is no character
			if len(read) > 0 && !utf8.Valid(read) {
				read = read[:len(read)-1]
			}
		}
		if string(out) != before && !utf8.Valid(read) {
			t.Errorf("%q", out)
		}
	})
}
