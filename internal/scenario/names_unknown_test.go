package scenario

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeScenario(t *testing.T, dir, file, name string, version string) string {
	t.Helper()
	p := filepath.Join(dir, file)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("name: "+name+"\ntype: trigger\nversion: "+version+"\nfilter: 'evt.Decoy'\ndecision: {action: log}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A copied file whose name was not changed is not loaded, which nobody
// noticed: the first one goes on as it was.
func TestTwoOfOneNameAreReported(t *testing.T) {
	load := func(dirs ...string) LoadReport {
		var o LoaderOptions
		for _, d := range dirs {
			o.Sources = append(o.Sources, Source{Dir: d, Origin: "local"})
		}
		return NewLoader(o).Load()
	}
	dir := t.TempDir()
	first := writeScenario(t, dir, "a.yaml", "local/x", "2")
	second := writeScenario(t, dir, "b.yaml", "local/x", "2")
	rep := load(dir)
	if len(rep.Loaded) != 1 || rep.Loaded[0].Source != first || len(rep.Errors) != 1 || rep.Errors[0].File != second || !strings.Contains(rep.Errors[0].Msg, first) {
		t.Errorf("one version twice: %d loaded, errors %v", len(rep.Loaded), rep.Errors)
	}
	// Which one counts is clear if the versions differ, in either order.
	for _, v := range []string{"1", "3"} {
		writeScenario(t, dir, "b.yaml", "local/x", v)
		if rep = load(dir); len(rep.Loaded) != 1 || len(rep.Errors) > 0 {
			t.Errorf("version %s beside 2: %d loaded, errors %v", v, len(rep.Loaded), rep.Errors)
		}
	}
	// In one file, whatever the versions are.
	b, err := os.ReadFile(first) // #nosec G304 -- written above
	if err != nil {
		t.Fatal(err)
	}
	both := t.TempDir()
	if err := os.WriteFile(filepath.Join(both, "a.yaml"), append(append(b, "---\n"...), strings.Replace(string(b), "version: 2", "version: 3", 1)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep = load(both); len(rep.Loaded) != 1 || len(rep.Errors) != 1 || rep.Errors[0].Line != 7 {
		t.Errorf("twice in one file: %d loaded, errors %v", len(rep.Loaded), rep.Errors)
	}
	// One file that is reached in two ways is no second definition.
	one := t.TempDir()
	writeScenario(t, one, "sub/a.yaml", "local/x", "2")
	if rep = load(one, filepath.Join(one, "sub")); len(rep.Loaded) != 1 || len(rep.Errors) > 0 {
		t.Errorf("a directory in another: %d loaded, errors %v", len(rep.Loaded), rep.Errors)
	}
	if err := os.Symlink("sub", filepath.Join(one, "link")); err != nil {
		t.Skip("no symbolic links:", err)
	}
	if rep = load(one); len(rep.Loaded) != 1 || len(rep.Errors) > 0 {
		t.Errorf("a link beside the file: %d loaded, errors %v", len(rep.Loaded), rep.Errors)
	}
}

// Whoever switches a scenario off and mistypes its name has to hear that it
// is still on.
func TestSettingsForNoScenarioAreReported(t *testing.T) {
	dir, staged := t.TempDir(), t.TempDir()
	writeScenario(t, dir, "a.yaml", "local/there", "1")
	writeScenario(t, staged, "a.yaml", "vendor/staged", "1")
	l := NewLoader(LoaderOptions{
		Sources:   []Source{{Dir: dir, Origin: "local"}, {Dir: staged, Origin: "feed", NameSuffix: "@staged"}},
		Disabled:  []string{"local/there", "local/their", "vendor/staged"},
		Overrides: map[string]Override{"local/there": {Disabled: true}, "local/tehre": {Disabled: true}, "local/a": {Disabled: true}},
	})
	rep := l.Load()
	want := []string{`scenarios.disabled has "local/their"`, `scenarios.overrides has "local/a"`, `scenarios.overrides has "local/tehre"`}
	if len(rep.Warnings) != len(want) {
		t.Fatalf("warnings %q", rep.Warnings)
	}
	for i, w := range want {
		if !strings.HasPrefix(rep.Warnings[i], w) {
			t.Errorf("warning %d is %q, want %q", i, rep.Warnings[i], w)
		}
	}
}
