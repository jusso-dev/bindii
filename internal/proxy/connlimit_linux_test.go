package proxy

import "testing"

// Nothing is unknown on the machine that the tests run on.
func TestLimitsOfThisMachine(t *testing.T) {
	if systemMemory() == 0 {
		t.Error("the memory is unknown")
	}
	if a, b := fileLimit(), openFiles("/proc/self/limits"); a == 0 || a != b {
		t.Errorf("%d descriptors, or %d", a, b)
	}
}
