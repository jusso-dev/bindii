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
