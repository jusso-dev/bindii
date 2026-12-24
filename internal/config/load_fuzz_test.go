package config

import (
	"os"
	"path/filepath"
	"testing"
)

// A file is either refused or gives a configuration that validates.
func FuzzLoad(f *testing.F) {
	if b, err := os.ReadFile("../../docs/examples/bindii.yaml"); err == nil {
		f.Add(b)
	}
	for _, s := range []string{"mode: enforce\n", "a: &a [*a]\n", "scoring: {thresholds: {block: .nan}}\n", "? [x]\n: y\n", "server: null\n", "feeds: {sources: [{}]}\n", "--- \n...\n", "<<: {mode: canary}\n"} {
		f.Add([]byte(s))
	}
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, b []byte) {
		p := filepath.Join(dir, "bindii.yaml")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		snap, err := Load(p, nil, nil)
		if err != nil {
			return
		}
		if errs := Validate(snap.Config()); len(errs) > 0 {
			t.Fatalf("loaded, but does not validate: %v", errs)
		}
	})
}
