package proxy

import (
	"net/http"
	"strings"
)

// keepAltSvc removes from a response where the application says that it can be
// reached with another protocol at the same host. It means itself, as Caddy and nginx
// do when they speak HTTP/3. Bindii does not speak that, so browsers would leave it
// out if the port is open, and try in vain otherwise. An alternative at another host
// stays: that is somebody's intention.
func keepAltSvc(h http.Header, host string) {
	said, ok := h["Alt-Svc"]
	if !ok {
		return
	}
	var keep []string
	for _, line := range said {
		for alt := range strings.SplitSeq(line, ",") { // no comma can be in a host
			alt = strings.TrimSpace(alt)
			service, _, _ := strings.Cut(alt, ";")
			_, where, named := strings.Cut(service, "=")
			there := hostOnly(strings.Trim(where, `" `))
			if alt == "clear" || named && there != "" && hostName(there) != hostName(hostOnly(host)) {
				keep = append(keep, alt)
			}
		}
	}
	if len(keep) == 0 {
		delete(h, "Alt-Svc")
		return
	}
	h["Alt-Svc"] = []string{strings.Join(keep, ", ")}
}
