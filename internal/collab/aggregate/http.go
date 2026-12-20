package aggregate

import (
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strings"
)

// Handler is a reference HTTP front end for an aggregator, matching what
// the Bindii client expects:
//
//	POST /nodes    signed registration (201, or 409 if already registered)
//	POST /signals  signed batch (202, or 409 if already received)
//
// A revoked key is refused at registration with 403. Requests may be
// gzip-encoded. Errors map to 400 (malformed or bad
// signature), 401 (unknown or revoked node), 403 (quarantined), 409
// (replay or already registered), 422 (stale) and 429 (rate limited; a
// smaller batch may be sent later), and 503 when the aggregator is at
// capacity.
func Handler(a *Aggregator, o HandlerOptions) http.Handler {
	mux := http.NewServeMux()
	read := func(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
		var body io.Reader = http.MaxBytesReader(w, r.Body, 8<<20)
		if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
			zr, err := gzip.NewReader(body)
			if err != nil {
				http.Error(w, "invalid gzip body", http.StatusBadRequest)
				return nil, false
			}
			defer func() { _ = zr.Close() }()
			body = io.LimitReader(zr, 8<<20+1)
		}
		raw, err := io.ReadAll(body)
		if err != nil || len(raw) > 8<<20 {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return nil, false
		}
		return raw, true
	}
	mux.HandleFunc("POST /nodes", func(w http.ResponseWriter, r *http.Request) {
		raw, ok := read(w, r)
		if !ok {
			return
		}
		if o.AdmitRegistration != nil {
			if err := o.AdmitRegistration(r, raw); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
		}
		var asn uint32
		if o.ASNOf != nil {
			asn = o.ASNOf(r)
		}
		_, err := a.RegisterSigned(raw, asn)
		switch {
		case errors.Is(err, ErrRegistered):
			w.WriteHeader(http.StatusConflict)
		case errors.Is(err, ErrFull):
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
		case errors.Is(err, ErrRevoked):
			http.Error(w, err.Error(), http.StatusForbidden)
		case err != nil:
			http.Error(w, err.Error(), http.StatusBadRequest)
		default:
			w.WriteHeader(http.StatusCreated)
		}
	})
	mux.HandleFunc("POST /signals", func(w http.ResponseWriter, r *http.Request) {
		raw, ok := read(w, r)
		if !ok {
			return
		}
		_, err := a.Submit(raw)
		switch {
		case err == nil:
			w.WriteHeader(http.StatusAccepted)
		case errors.Is(err, ErrReplay):
			w.WriteHeader(http.StatusConflict)
		case errors.Is(err, ErrUnknownNode):
			http.Error(w, err.Error(), http.StatusUnauthorized)
		case errors.Is(err, ErrQuarantined):
			http.Error(w, err.Error(), http.StatusForbidden)
		case errors.Is(err, ErrStale):
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		case errors.Is(err, ErrRateLimited):
			http.Error(w, err.Error(), http.StatusTooManyRequests)
		case errors.Is(err, ErrFull):
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
		default:
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
	})
	// Revocation (for example a stolen node key) is an operator action:
	// it is only served when an Operator check is configured.
	if o.Operator != nil {
		mux.HandleFunc("POST /nodes/{id}/revoke", func(w http.ResponseWriter, r *http.Request) {
			if !o.Operator(r) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			id := r.PathValue("id")
			if _, ok := a.NodeInfo(id); !ok {
				http.Error(w, "unknown node", http.StatusNotFound)
				return
			}
			a.Revoke(id)
			w.WriteHeader(http.StatusNoContent)
		})
	}
	return mux
}

// HandlerOptions configure the reference handler.
type HandlerOptions struct {
	// ASNOf returns the network a request came from, used as the node's
	// independence bucket on registration.
	ASNOf func(*http.Request) uint32
	// AdmitRegistration adds registration friction (an invitation code,
	// proof of work, a rate limit per source network). A non-nil error
	// refuses the registration with 403.
	AdmitRegistration func(r *http.Request, raw []byte) error
	// Operator authenticates operator requests (revocation). Without it
	// the revoke route is not served.
	Operator func(*http.Request) bool
}
