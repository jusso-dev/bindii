package cli

import "testing"

// Values from clients must not drive the terminal, nor read as anything but
// what they are: a right-to-left override turns "txt.exe" around, and
// invisible characters make two names look the same.
func TestSafe(t *testing.T) {
	for in, want := range map[string]string{
		"/caf\u00e9/\u6771\u4eac":    "/caf\u00e9/\u6771\u4eac",
		"a\x1b[2Jb\tc\nd":            `a\u001b[2Jb\u0009c\u000ad`,
		"agent \u202egnp.exe":        `agent \u202egnp.exe`,
		"ad\u200bmin \u2066x\u2069":  `ad\u200bmin \u2066x\u2069`,
		"one\u2028two\u2029three":    `one\u2028two\u2029three`,
		"tag \U000e0041 \ufeffstart": `tag \U000e0041 \ufeffstart`,
		"a\u3164b\u115f \u2800c":     `a\u3164b\u115f \u2800c`,
		"bad \xff byte":              `bad \ufffd byte`,
	} {
		if got := safe(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
