package proxy

import (
	"net/http"
	"testing"
)

// Some servers for Python cut what these say off the path, after Bindii has compared
// it with the allowlist.
func TestNobodySaysWhereTheApplicationIsMounted(t *testing.T) {
	for _, trusted := range []bool{false, true} {
		h := http.Header{}
		for _, name := range []string{"SCRIPT_NAME", "script_name", "PATH_INFO", "Daphne-Root-Path", "daphne_root_path"} {
			h.Set(name, "/status")
		}
		h.Set("Script-Name", "kept") // nobody reads this one
		StripForwarded(h, trusted)
		if len(h) != 1 || h.Get("Script-Name") != "kept" {
			t.Errorf("trusted %t: %v is passed on", trusted, h)
		}
	}
}
