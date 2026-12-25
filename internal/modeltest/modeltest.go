// Package modeltest picks the seeds of the randomised tests, which compare
// code with a plain model of what it should do.
package modeltest

import (
	"math"
	"os"
	"strconv"
	"strings"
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
	first, end, ok := parse(s)
	if !ok {
		t.Fatalf("%s=%q: want a number of seeds, or first:number", Env, s)
	}
	return first, end
}

// parse reads "number" or "first:number", and nothing that only starts so.
func parse(s string) (first, end int, ok bool) {
	from, count, ranged := strings.Cut(s, ":")
	if !ranged {
		from, count = "0", s
	}
	first, err1 := strconv.Atoi(from)
	n, err2 := strconv.Atoi(count)
	if err1 != nil || err2 != nil || first < 0 || n <= 0 || first > math.MaxInt-n {
		return 0, 0, false
	}
	return first, first + n, true
}
