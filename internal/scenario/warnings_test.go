package scenario

import (
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/scenarios"
)

// What loads and then does nothing has to be said: an operator would think that it
// protects them.
func TestScenariosThatDoNothingAreNamed(t *testing.T) {
	const head = "type: counter\nversion: 1\nwindow: 1m\nthreshold: 3\n"
	for name, c := range map[string]struct {
		text, want string
		override   *DecisionDef
	}{
		"block without a duration":     {"filter: 'evt.Status == 404'\ndecision: {action: block}\n", "decision.duration", nil},
		"with one":                     {"filter: 'evt.Status == 404'\ndecision: {action: block, duration: 1h}\n", "", nil},
		"only logged":                  {"filter: 'evt.Status == 404'\ndecision: {action: log}\n", "", nil},
		"a duration in the settings":   {"filter: 'evt.Status == 404'\ndecision: {action: block}\n", "", &DecisionDef{Duration: Duration(time.Hour)}},
		"to log in the settings":       {"filter: 'evt.Status == 404'\ndecision: {action: block}\n", "", &DecisionDef{Action: "log"}},
		"passwords by path":            {"filter: 'evt.Method == \"POST\" && evt.PasswordRetried'\ngroupby: evt.Path\ndecision: {action: log}\n", "groupby", nil},
		"one password for many users":  {"filter: 'evt.Sprayed'\ngroupby: evt.Client.ASN\ndecision: {action: log}\n", "groupby", nil},
		"passwords by address":         {"filter: 'evt.PasswordRetried || evt.Sprayed'\ndecision: {action: log}\n", "", nil},
		"passwords by session":         {"filter: 'evt.PasswordRetried'\ngroupby: evt.SessionKey\ndecision: {action: log}\n", "", nil},
		"the name of one, in a string": {"filter: 'evt.Path == \"/Sprayed\"'\ngroupby: evt.Path\ndecision: {action: log}\n", "", nil},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.yaml"), []byte("name: t/a\n"+head+c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		o := LoaderOptions{Sources: []Source{{Dir: dir, Origin: "local"}}, Log: slog.New(slog.DiscardHandler)}
		if c.override != nil {
			o.Overrides = map[string]Override{"t/a": {Decision: c.override}}
		}
		rep := NewLoader(o).Load()
		if len(rep.Loaded) != 1 || len(rep.Errors) > 0 {
			t.Errorf("%s: %d loaded, %v", name, len(rep.Loaded), rep.Errors)
		}
		got := strings.Join(rep.Warnings, "\n")
		if (got != "") != (c.want != "") || !strings.Contains(got, c.want) || c.want != "" && !strings.Contains(got, "t/a") {
			t.Errorf("%s: warned %q, want %q", name, got, c.want)
		}
	}
	sub, _ := fs.Sub(scenarios.Bundled, ".")
	if rep := NewLoader(LoaderOptions{Sources: []Source{{Origin: "bundled", FS: sub}}, Log: slog.New(slog.DiscardHandler)}).Load(); len(rep.Warnings) > 0 || len(rep.Loaded) == 0 {
		t.Errorf("bundled: %d loaded, %v", len(rep.Loaded), rep.Warnings)
	}
}
