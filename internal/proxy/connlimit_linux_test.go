package proxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCgroupMemory(t *testing.T) {
	for name, c := range map[string]struct {
		self  string
		files map[string]string
		want  uint64
	}{
		"container":            {"0::/\n", map[string]string{"memory.max": "536870912\n"}, 512 << 20},
		"container, unlimited": {"0::/\n", map[string]string{"memory.max": "max\n"}, 0},
		"service": {"0::/system.slice/bindii.service\n", map[string]string{
			"system.slice/memory.max": "1073741824\n", "system.slice/bindii.service/memory.max": "max\n"}, 1 << 30},
		"version 1": {"5:cpu:/x\n4:memory:/docker/ab\n", map[string]string{
			"memory/memory.limit_in_bytes": "9223372036854771712\n", "memory/docker/ab/memory.limit_in_bytes": "268435456\n"}, 256 << 20},
		"none": {"", nil, 0},
	} {
		dir := t.TempDir()
		for f, content := range c.files {
			f = filepath.Join(dir, "cg", f)
			_ = os.MkdirAll(filepath.Dir(f), 0o700)
			if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		self := filepath.Join(dir, "self")
		if err := os.WriteFile(self, []byte(c.self), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := cgroupMemory(filepath.Join(dir, "cg"), self); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	if systemMemory() == 0 {
		t.Error("the memory of this machine is unknown")
	}
}
