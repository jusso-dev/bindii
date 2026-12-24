package rollout

import (
	"reflect"
	"testing"
)

// What a signature covers is serialised from the parsed field, so parsing
// that text again must give the same field.
func FuzzStructuredFieldRoundTrip(f *testing.F) {
	for _, s := range []string{`sig1=("@authority" "signature-agent";key="a");created=1;expires=2;keyid="k";tag="web-bot-auth"`, `a=1;b;c="x\"y", d=:AAEC:`, `a=(), b=?0`, `x=(a b;q=-1);r`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		members, err := parseDict(s)
		if err != nil {
			return
		}
		for _, m := range members {
			if m.Inner == nil {
				continue
			}
			text := m.Key + "=" + serInner(m.Inner, m.Params)
			again, err := parseDict(text)
			if err != nil || len(again) != 1 || !reflect.DeepEqual(again[0], m) {
				t.Fatalf("%q serialises to %q, which parses to %+v (%v), not %+v", s, text, again, err, m)
			}
		}
	})
}
