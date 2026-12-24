package identity

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

// Whatever a client puts into the forwarding headers, the address used is
// the one the trusted proxy saw and appended after it.
func FuzzClientCannotChooseItsAddress(f *testing.F) {
	for _, s := range []string{"", "192.0.2.1", `for=192.0.2.1;x="`, `for="[2001:db8::1]:80`, "unknown, _hidden", `";for=1.1.1.1;"`, "10.0.0.1, 10.0.0.2", `\"`, ",,,", "for=10.0.0.9"} {
		f.Add(s)
	}
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	peer := netip.MustParseAddr("10.0.0.1")
	f.Fuzz(func(t *testing.T, sent string) {
		if strings.ContainsAny(sent, "\r\n\x00") {
			t.Skip("not a header value")
		}
		for _, real := range []string{"203.0.113.66", "2001:db8::66"} {
			forwarded := "for=" + real
			if strings.Contains(real, ":") {
				forwarded = `for="[` + real + `]:4711";proto=https`
			}
			for name, c := range map[string]struct {
				header, appended string
				order            []string
			}{
				"X-Forwarded-For": {"X-Forwarded-For", real, nil},
				"Forwarded":       {"Forwarded", forwarded, []string{HeaderForwarded}},
			} {
				for _, values := range [][]string{{sent + ", " + c.appended}, {sent, c.appended}} {
					got, _ := ClientIPFrom(peer, SourceRemoteAddr, http.Header{c.header: values}, trusted, c.order)
					if got.String() != real {
						t.Fatalf("%s %q gives %s, the proxy saw %s", name, values, got, real)
					}
				}
			}
		}
	})
}
