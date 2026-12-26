package scoring

import (
	"fmt"
	"testing"
	"time"
)

// Whoever creates files as it asks for them is copying, but someone who saves
// one setting after every few guesses is not.
func TestSavingASettingHidesNoEnumeration(t *testing.T) {
	for name, guess := range map[string]func(i int) (string, int){
		"a scan": func(i int) (string, int) { return fmt.Sprintf("/%s/%s", letters(i/20), letters(i)), 404 },
		"a walk": func(i int) (string, int) { return fmt.Sprintf("/api/orders/%d", 1000+i), 200 },
	} {
		peak := func(save string, all bool) (peak float64) {
			s := newSim(t)
			c := client("198.51.100.77", "scanner")
			for i := range 300 {
				path, status := guess(i)
				peak = max(peak, s.step(req(c, "GET", path, "", "", status), 100*time.Millisecond).Score)
				if save != "" && i%3 == 2 {
					if all {
						save = fmt.Sprintf("/files/%s", letters(i))
					}
					s.step(req(c, "PUT", save, "", `{"theme":"dark"}`, 200), 100*time.Millisecond)
				}
			}
			return peak
		}
		plain, setting, files := peak("", false), peak("/api/me/settings", false), peak("/", true)
		if setting < plain*0.9 {
			t.Errorf("%s scores %.1f, and %.1f with a setting saved now and then", name, plain, setting)
		}
		if files > plain/2 {
			t.Errorf("%s scores %.1f, and %.1f with files created", name, plain, files)
		}
	}
}
