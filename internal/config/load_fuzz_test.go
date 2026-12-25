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
	for _, s := range []string{"mode: enforce\n", "a: &a [*a]\n", "scoring: {thresholds: {block: .nan}}\n", "? [x]\n: y\n", "server: null\n", "scoring:\n", "scoring: {}\nserver: ~\n", "feeds: {sources: [{}]}\n", "--- \n...\n", "<<: {mode: canary}\n"} {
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
		// Whatever the file says, or leaves empty, an override of a valid
		// value takes effect and changes nothing else.
		over, err := Load(p, []string{"BINDII_SCORING__QUEUE_SIZE=4242"}, nil)
		if err != nil || over.Config().Scoring.QueueSize != 4242 {
			t.Fatalf("override: %v", err)
		}
		for _, k := range ChangedKeys(snap.Config(), over.Config()) {
			if k != "scoring.queue_size" {
				t.Fatalf("the override changed %s", k)
			}
		}
	})
}
