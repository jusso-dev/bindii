package identity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

const maxHeaderNames = 64

// indexHeaderEnd returns the index of the blank line ending HTTP/1 headers,
// or -1.
func indexHeaderEnd(b []byte) int {
	if i := bytes.Index(b, []byte("\r\n\r\n")); i >= 0 {
		return i
	}
	return -1
}

// parseHTTP1HeaderOrder extracts header names in wire order from the first
// HTTP/1.x request in b. Names are lower-cased. It returns nil when b does
// not hold a complete request head.
func parseHTTP1HeaderOrder(b []byte) ([]string, string) {
	end := indexHeaderEnd(b)
	if end < 0 {
		return nil, ""
	}
	lines := strings.Split(string(b[:end]), "\r\n")
	if len(lines) == 0 {
		return nil, ""
	}
	parts := strings.Fields(lines[0])
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return nil, ""
	}
	names := make([]string, 0, len(lines)-1)
	for _, l := range lines[1:] {
		if len(names) >= maxHeaderNames {
			break
		}
		name, _, ok := strings.Cut(l, ":")
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			continue
		}
		names = append(names, strings.ToLower(name))
	}
	return names, parts[2]
}

// HeaderFingerprint hashes the request's header names and HTTP version.
//
// For HTTP/1.x connections where the raw request head was captured, the
// names are hashed in wire order. Only the first request head on each
// connection is captured, and every request on the connection uses that
// order (later requests are not re-sniffed). Otherwise, including HTTP/2 where pseudo-header
// order is covered by the HTTP/2 fingerprint, Go's parsed header map is
// used: names are sorted and only their presence is hashed, because the
// map does not preserve order. Values are never included.
func HeaderFingerprint(r *http.Request, wireOrder []string) string {
	var sb strings.Builder
	sb.WriteString(r.Proto)
	sb.WriteByte('|')
	if len(wireOrder) > 0 && r.ProtoMajor == 1 {
		sb.WriteString("o:")
		sb.WriteString(strings.Join(wireOrder, ","))
	} else {
		names := make([]string, 0, len(r.Header))
		for k := range r.Header {
			names = append(names, strings.ToLower(k))
		}
		sort.Strings(names)
		if len(names) > maxHeaderNames {
			names = names[:maxHeaderNames]
		}
		sb.WriteString("s:")
		sb.WriteString(strings.Join(names, ","))
	}
	sum := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(sum[:6])
}

// stackHeaders is a fixed set of headers that browsers and HTTP libraries
// send on most requests. Their relative order reflects the client's HTTP
// stack rather than the request type. Cookies are not among them: whether
// there is one depends on what the site has set before.
var stackHeaders = map[string]bool{
	"host": true, "connection": true, "accept": true, "accept-encoding": true,
	"accept-language": true, "user-agent": true,
}

// StackFingerprint returns a header signal that stays constant for a client
// across request types: the HTTP major version plus the relative wire order
// of the stackHeaders it sends on the connection's captured request. Where
// wire order is not available (HTTP/2, behind a proxy, embedded middleware), only the
// version is used, so the key is driven by JA4, the HTTP/2 fingerprint,
// user agent and language. It feeds the correlation key; HeaderFP remains
// the per-request fingerprint for logs and detectors.
func StackFingerprint(r *http.Request, wireOrder []string) string {
	var sb strings.Builder
	sb.WriteString("v")
	sb.WriteString(strconv.Itoa(r.ProtoMajor))
	if r.ProtoMajor == 1 && len(wireOrder) > 0 {
		sb.WriteByte('|')
		n := 0
		for _, name := range wireOrder {
			if stackHeaders[name] {
				if n > 0 {
					sb.WriteByte(',')
				}
				sb.WriteString(name)
				n++
			}
		}
	}
	sum := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(sum[:6])
}
