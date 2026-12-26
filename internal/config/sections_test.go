package config

import (
	"strings"
	"testing"
)

// A second document is refused whether or not it can be read: settings in it
// would be ignored without a word.
func TestBrokenSecondDocumentIsRefused(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"valid":  "mode: shadow\n---\nmode: enforce\n",
		"broken": "mode: shadow\n---\nmode: [enforce\n",
	} {
		if _, err := Load(writeFile(t, dir, "two.yaml", text), nil, nil); err == nil {
			t.Errorf("%s second document ignored", name)
		}
	}
	if _, err := Load(writeFile(t, dir, "one.yaml", "---\nmode: enforce\n...\n"), nil, nil); err != nil {
		t.Errorf("one document with markers refused: %v", err)
	}
}

// Commenting out every setting of a section leaves "scoring:", which means
// the defaults, as it does for a list, and can still be overridden.
func TestEmptySectionMeansDefaults(t *testing.T) {
	path := writeFile(t, t.TempDir(), "bindii.yaml", "mode: enforce\nscoring:\n  # enabled: false\nserver: ~\nupstream:\n  url: http://127.0.0.1:3000\n")
	s, err := Load(path, []string{"BINDII_SERVER__LISTEN=127.0.0.1:8181"}, map[string]string{"scoring.queue_size": "128"})
	if err != nil {
		t.Fatal(err)
	}
	c, def := s.Config(), Defaults()
	if c.Mode != ModeEnforce || c.Scoring.Enabled != def.Scoring.Enabled || c.Scoring.QueueSize != 128 ||
		c.Server.Listen != "127.0.0.1:8181" || c.Server.AdminListen != def.Server.AdminListen {
		t.Fatalf("mode %q, scoring %+v, server %+v", c.Mode, c.Scoring, c.Server)
	}
	for _, bad := range []string{"scoring: yes\n", "scoring: []\n", "scoring: \"\"\n", "deception:\n  decoys:\n    -\n"} {
		if _, err := Load(writeFile(t, t.TempDir(), "bad.yaml", bad), nil, nil); err == nil || !strings.Contains(err.Error(), "expected a mapping") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestCommentsAnywhereInASection(t *testing.T) {
	for _, text := range []string{
		"scoring: # tuned later\n",
		"scoring: # tuned later\n  # enabled: false\nmode: enforce\n",
		"mode: enforce\nrollback: ~ # defaults\n",
		"scoring:\n  # enabled: false\nmode: enforce\n",
		"scoring: {} # defaults\n",
		"scoring: # tuned\n  # a note\n  enabled: false\n",
		"scoring: # tuned\n# a note\n  enabled: false # really\n# the end\n",
		"allowlist:\n  cidrs: # offices\n    # Sydney\n    - 192.0.2.0/24 # main\n    # - 198.51.100.0/24\n",
	} {
		if _, err := Load(writeFile(t, t.TempDir(), "c.yaml", text), nil, nil); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
}
