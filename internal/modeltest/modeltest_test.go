package modeltest

import "testing"

func TestSeeds(t *testing.T) {
	for s, want := range map[string][2]int{"": {0, 7}, "500": {0, 500}, "9000:500": {9000, 9500}, "9123:1": {9123, 9124}} {
		t.Setenv(Env, s)
		if first, end := Seeds(t, 7); first != want[0] || end != want[1] {
			t.Errorf("%q: %d to %d, want %v", s, first, end, want)
		}
	}
}

// TestSeedsRefusesTypos: a range that is only half understood would run other
// seeds than asked for, and pass.
func TestSeedsRefusesTypos(t *testing.T) {
	for _, s := range []string{"0", "-5", "x", "500x", "1.3e+06:1000", "9123:", "9123:x", "9123:1x", "9123:0", "-1:5", ":5", "1:2:3", " 5", "9223372036854775807:1"} {
		if first, end, ok := parse(s); ok {
			t.Errorf("%q accepted: %d to %d", s, first, end)
		}
	}
}
