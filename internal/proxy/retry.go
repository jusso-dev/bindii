package proxy

import (
	"context"
	"errors"
	"net/http"
)

// retryTransport sends a request again when it failed because of another
// one. http.Transport puts a connection back into its pool an instant before
// the request that used it has taken its response. When that request's client
// goes away in the instant, the transport closes the connection, and whoever
// has picked it up meanwhile gets "context canceled" for it.
type retryTransport struct{ next http.RoundTripper }

func (t retryTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(r)
	for range 2 {
		if err == nil || !errors.Is(err, context.Canceled) || r.Context().Err() != nil || !idempotent(r.Method) {
			break
		}
		again := r
		if r.Body != nil && r.Body != http.NoBody {
			if r.GetBody == nil {
				break
			}
			body, berr := r.GetBody()
			if berr != nil {
				break
			}
			again = r.WithContext(r.Context())
			again.Body = body
		}
		resp, err = t.next.RoundTrip(again)
	}
	return resp, err
}

// idempotent reports whether a request may be sent twice (RFC 9110, 9.2.2):
// the first one may have reached the upstream.
func idempotent(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace, http.MethodPut, http.MethodDelete:
		return true
	}
	return false
}
