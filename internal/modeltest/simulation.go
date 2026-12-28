package modeltest

import "testing"

// Simulation skips a test that computes much and has nothing concurrent in it while
// the race detector is on. That finds nothing there, and takes 25 times as long: on
// a small machine, a few of them use up the ten minutes that a package has.
func Simulation(t testing.TB) {
	t.Helper()
	if racing {
		t.Skip("nothing is concurrent here, and the race detector makes it slow")
	}
}
