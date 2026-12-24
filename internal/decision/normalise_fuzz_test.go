package decision

import (
	"testing"
	"time"
)

// A decision is found again by its key, so normalising must settle at once.
func FuzzNormaliseIsStable(f *testing.F) {
	for _, s := range []string{"203.0.113.7", "::ffff:203.0.113.7", "203.0.113.7/24", "2001:DB8::/32", "AS64500", " 64500 ", "abc", ""} {
		for i := range AllScopes {
			f.Add(i, s)
		}
	}
	now := time.Unix(1_800_000_000, 0)
	f.Fuzz(func(t *testing.T, scope int, value string) {
		if scope < 0 || scope >= len(AllScopes) {
			t.Skip()
		}
		d := Decision{Scope: AllScopes[scope], Value: value, Action: "block", Origin: OriginManual, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		if Normalise(&d) != nil {
			return
		}
		key := KeyOf(d)
		if err := Normalise(&d); err != nil || KeyOf(d) != key {
			t.Fatalf("%s %q: %+v, then %+v (%v)", AllScopes[scope], value, key, KeyOf(d), err)
		}
	})
}
