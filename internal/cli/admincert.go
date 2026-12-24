package cli

import (
	"crypto/tls"
	"log/slog"
	"os"
	"sync"
	"time"
)

// certReloader serves the admin certificate from disk, reading it again when
// the files change, so that a renewal needs no restart. The CLI and the
// healthcheck trust the certificate on disk, and would otherwise refuse the
// one the daemon still held.
type certReloader struct {
	certFile, keyFile string
	log               *slog.Logger

	mu    sync.Mutex
	cert  *tls.Certificate
	stamp [2]time.Time
}

func newCertReloader(certFile, keyFile string, log *slog.Logger) (*certReloader, error) {
	r := &certReloader{certFile: certFile, keyFile: keyFile, log: log}
	stamp := r.stat()
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	r.cert, r.stamp = &cert, stamp
	return r, nil
}

func (r *certReloader) stat() (s [2]time.Time) {
	for i, f := range []string{r.certFile, r.keyFile} {
		if fi, err := os.Stat(f); err == nil {
			s[i] = fi.ModTime()
		}
	}
	return s
}

// get implements tls.Config.GetCertificate. A pair that does not load (half
// written, perhaps) leaves the previous one in use, and is tried again.
func (r *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.stat(); s != r.stamp {
		cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
		if err != nil {
			r.log.Warn("admin certificate not reloaded; the previous one stays in use", "error", err.Error())
			return r.cert, nil
		}
		r.cert, r.stamp = &cert, s
		r.log.Info("admin certificate reloaded")
	}
	return r.cert, nil
}
