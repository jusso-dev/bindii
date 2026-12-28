package proxy

import (
	"net/http"
	"testing"
)

// Many applications believe one of these before X-Forwarded-For. In front of them,
// a visitor could choose an address: to get round a limit, or onto a list.
func TestNobodyChoosesAnAddress(t *testing.T) {
	names := []string{"Client-IP", "X-Client-IP", "True-Client-IP", "X-Cluster-Client-IP", "CF-Connecting-IP", "CF-Connecting-IPv6",
		"CF-Pseudo-IPv4", "Fastly-Client-IP", "Fly-Client-IP", "X-Azure-ClientIP", "X-Azure-SocketIP", "X-Appengine-User-IP", "X-Original-Forwarded-For"}
	for _, trusted := range []bool{false, true} {
		for _, name := range names {
			h := http.Header{}
			h.Set(name, "192.0.2.1")
			if StripForwarded(h, trusted); (len(h) == 1) != trusted {
				t.Errorf("%s, trusted %t: passed on %t", name, trusted, len(h) == 1)
			}
		}
		h := http.Header{"True_client_ip": {"192.0.2.1"}, "Client.ip": {"192.0.2.1"}, "X-Client-Id": {"kept"}, "Client": {"kept"}, "X-Real-Ip-Too": {"kept"}}
		if StripForwarded(h, trusted); len(h) != 3 {
			t.Errorf("trusted %t: %v", trusted, h)
		}
	}
}
