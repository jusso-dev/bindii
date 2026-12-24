// Package modeltest picks the seeds of the randomised tests, which compare
// code with a plain model of what it should do.
package modeltest

import (
	"fmt"
	"os"
	"testing"
)

// Env names the variable that overrides the seeds: "500" runs the first 500,
// "9000:500" runs 500 from 9000 on. A failing test names its seed, so
// "9123:1" repeats it.
const Env = "MODEL_SEEDS"

// Seeds returns the first seed and the one after the last: def of them,
// unless Env says otherwise.
func Seeds(t testing.TB, def int) (first, end int) {
	t.Helper()
	s := os.Getenv(Env)
	if s == "" {
		return 0, def
	}
	n := 0
	if _, err := fmt.Sscanf(s, "%d:%d", &first, &n); err == nil && first >= 0 && n > 0 {
		return first, first + n
	}
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n <= 0 {
		t.Fatalf("%s=%q: want a number of seeds, or first:number", Env, s)
	}
	return 0, n
}
