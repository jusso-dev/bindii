package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"syscall"
	"time"
)

// retryTransport sends an idempotent request again, once, when it was not to
// blame for failing. Its connection was in use before, and
//
//   - the upstream closed it as the request arrived, which upstreams do with
//     idle connections, some without announcing it. http.Transport repeats a
//     GET then, but not a PUT or DELETE;
//   - or another request's client went away. The transport puts a connection
//     back into its pool an instant before the request that used it has taken
//     its response, and closes it when that request is cancelled in the
//     instant. Whoever has picked it up meanwhile gets "context canceled".
//
// The second attempt has a connection of its own, so the upstream gets a PUT
// or DELETE twice at most.
type retryTransport struct {
	next http.RoundTripper
	// fresh returns a transport that opens a connection for each request.
	fresh func() http.RoundTripper
	log   *slog.Logger
}

func newRetryTransport(tr *http.Transport, log *slog.Logger) retryTransport {
	return retryTransport{next: tr, log: log, fresh: sync.OnceValue(func() http.RoundTripper {
		fresh := tr.Clone()
		fresh.DisableKeepAlives = true
		return fresh
	})}
}

func (t retryTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	reused := false
	first := r
	if r.Method == http.MethodPut || r.Method == http.MethodDelete {
		first = r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
			GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused },
		}))
	}
	resp, err := t.next.RoundTrip(first)
	if err == nil || r.Context().Err() != nil || !idempotent(r.Method) {
		return resp, err
	}
	if !errors.Is(err, context.Canceled) && (!reused || !closedByUpstream(err)) {
		return nil, err
	}
	again := r
	if r.Body != nil && r.Body != http.NoBody {
		if r.GetBody == nil {
			return nil, err
		}
		body, berr := r.GetBody()
		if berr != nil {
			return nil, err
		}
		again = r.WithContext(r.Context())
		again.Body = body
	}
	t.log.Debug("upstream connection lost; sending the request again", "component", "proxy", "method", r.Method, "error", err.Error())
	return t.fresh().RoundTrip(again)
}

// closedByUpstream reports whether a connection ended before the response
// began. A timeout is not that: the upstream may be at work.
func closedByUpstream(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, net.ErrClosed) || // the transport saw it first, while the body was being sent
		strings.Contains(err.Error(), "server closed idle connection") // http.errServerClosedIdle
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

// dialAgainFor is how long after the first attempt dialAgain may begin another. An
// attempt takes ten seconds if a name has several addresses, of which the first
// resets the connection and another does not answer.
const dialAgainFor = time.Second

type dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// dialWaits is how long dialAgain waits before each further attempt.
var dialWaits = [...]time.Duration{10 * time.Millisecond, 50 * time.Millisecond, 200 * time.Millisecond}

// dialAgain dials again when the connection is reset before it is established.
// macOS and the BSDs do that when an application has more new connections waiting
// than it takes at the moment; Linux lets them wait. Nothing has been sent by then,
// so this is safe for every request.
func dialAgain(dial dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		start := time.Now()
		conn, err := dial(ctx, network, addr)
		for _, wait := range dialWaits {
			if err == nil || !errors.Is(err, syscall.ECONNRESET) || time.Since(start) > dialAgainFor {
				break
			}
			select {
			case <-ctx.Done():
				return nil, err
			case <-time.After(wait):
			}
			conn, err = dial(ctx, network, addr)
		}
		return conn, err
	}
}
